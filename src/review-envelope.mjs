import {createHash} from 'node:crypto';
import {resolveReviewProfiles} from './review-profiles.mjs';
import schema from '../schemas/review-envelope.schema.json' with {type:'json'};

export const MAX_REVIEW_REQUEST_BYTES=3*1024*1024;
export const MAX_REVIEW_RESULT_BYTES=256*1024;
const MAX_PROFILE_BYTES=16384;
const bytes=value=>Buffer.byteLength(value,'utf8');
export class ReviewEnvelopeError extends Error {
  constructor(code){super(code);this.name='ReviewEnvelopeError';this.code=code;}
}
const fail=code=>{throw new ReviewEnvelopeError(code);};
const object=value=>value!==null&&typeof value==='object'&&
  (Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null);

/*
 * Interpreter for the deliberately small, closed structural vocabulary in our
 * checked-in schema, not a general JSON Schema validator. No external refs.
 * Semantic checks below are separate and do not trust a worker's echo.
 */
function conforms(value, rule){
  if(rule.$ref)return conforms(value,schema.$defs[rule.$ref.slice('#/$defs/'.length)]);
  if(rule.anyOf)return rule.anyOf.some(r=>conforms(value,r));
  if(rule.enum)return rule.enum.includes(value);
  switch(rule.type){
    case 'null':return value===null;
    case 'boolean':return typeof value==='boolean';
    case 'integer':return Number.isSafeInteger(value)&&value>=rule.minimum&&value<=rule.maximum;
    case 'string':{
      if(typeof value!=='string')return false;
      const length=[...value].length;
      return length>=(rule.minLength??0)&&length<=rule.maxLength&&
        (!rule.pattern||new RegExp(rule.pattern,'u').test(value));
    }
    case 'array':return Array.isArray(value)&&value.length>=(rule.minItems??0)&&value.length<=rule.maxItems&&
      // Iteration over indices rejects sparse arrays rather than skipping holes.
      Array.from(value).every(item=>conforms(item,rule.items));
    case 'object':return object(value)&&rule.required.every(k=>Object.hasOwn(value,k))&&
      Object.keys(value).every(k=>Object.hasOwn(rule.properties,k)&&conforms(value[k],rule.properties[k]));
    default:return false;
  }
}
function requireShape(value,name){
  if(!conforms(value,schema.$defs[name]))fail('ENVELOPE_INVALID');
}
function canonical(value){
  if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
  if(object(value))return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
  return JSON.stringify(value);
}
const digest=value=>createHash('sha256').update(canonical(value),'utf8').digest('hex');
const baseRecord=({version,sha256})=>({version,sha256});
const profileRecord=({id,version,sha256})=>({id,version,sha256});
const uniqueProfiles=profiles=>new Set(profiles.map(p=>p.id)).size===profiles.length;

function checkEvidence(e){
  if(bytes(JSON.stringify(e))>1024*1024||bytes(e.pr.title)+bytes(e.pr.body)>64*1024||
    e.baseGuidance&&(e.baseGuidance.baseSha!==e.pr.baseSha||bytes(e.baseGuidance.text)>32*1024)||
    e.files.length!==e.pr.changedFiles||
    new Set(e.files.map(f=>f.path)).size!==e.files.length||
    e.files.reduce((sum,f)=>sum+f.additions,0)!==e.pr.additions||
    e.files.reduce((sum,f)=>sum+f.deletions,0)!==e.pr.deletions||
    e.files.some(f=>f.patch!==undefined&&bytes(f.patch)>64*1024)||
    e.files.reduce((sum,f)=>sum+(f.patch===undefined?0:bytes(f.patch)),0)>512*1024||
    e.linkedIssues.some(i=>bytes(i.title)+bytes(i.body)>16*1024)||
    e.checkRuns.some(c=>c.headSha!==e.pr.headSha))fail('EVIDENCE_INVALID');
}

function freezeTree(value){
  if(value!==null&&typeof value==='object'){
    Object.values(value).forEach(freezeTree);
    Object.freeze(value);
  }
  return value;
}

/** Trusted host only. Use #21 preparation and resolve the admitted #23 selection here. */
export async function createReviewRequest({prepared,runId,workerId,trustedDirectory}={}){
  if(prepared?.status!=='prepared'||!object(prepared.request)||
    !Array.isArray(prepared.request.defaultProfiles)||!Array.isArray(prepared.request.requestedProfiles))fail('ENVELOPE_INVALID');
  // Snapshot before awaiting the trusted profile resolver, without forwarding host metadata.
  let e;
  try {e=structuredClone(prepared.evidence);} catch {fail('ENVELOPE_INVALID');}
  const admitted=prepared.request;
  if(!object(e)||!object(e.pr)||e.repositoryId!==admitted.repositoryId||
    e.repository!==admitted.repository||e.pr.number!==admitted.pullRequest)fail('TARGET_MISMATCH');
  const target={repository:e.repository,repositoryId:e.repositoryId,pullRequest:e.pr.number,
    baseSha:e.pr.baseSha,headSha:e.pr.headSha,headRepositoryId:e.pr.headRepositoryId};
  let profiles;
  try {
    profiles=await resolveReviewProfiles({trustedDirectory,
      defaults:[...admitted.defaultProfiles],requested:[...admitted.requestedProfiles]});
  }catch{fail('PROFILE_INVALID');}
  const instructions={base:{...baseRecord(profiles.base),body:profiles.base.body},
    profiles:profiles.profiles.map(p=>({...profileRecord(p),body:p.body}))};
  const request={schemaVersion:1,runId,workerId,target,instructions,evidence:e};
  requireShape(request,'request');
  checkEvidence(e);
  if(!uniqueProfiles(instructions.profiles)||bytes(instructions.base.body)>MAX_PROFILE_BYTES||
    instructions.profiles.some(p=>bytes(p.body)>MAX_PROFILE_BYTES))fail('PROFILE_INVALID');
  if(bytes(JSON.stringify(request))>MAX_REVIEW_REQUEST_BYTES)fail('REQUEST_LIMIT');
  const binding={runId,workerId,target,base:baseRecord(instructions.base),
    profiles:instructions.profiles.map(profileRecord),requestSha256:digest(request)};
  // Separately clone and freeze both trees; the worker carrier cannot alias host binding.
  return {request:freezeTree(structuredClone(request)),binding:freezeTree(structuredClone(binding))};
}

/** Strict worker submission boundary. expectedBinding comes from trusted host storage. */
export function validateReviewResult(raw,expectedBinding){
  if(typeof raw!=='string'||bytes(raw)>MAX_REVIEW_RESULT_BYTES)fail('RESULT_LIMIT');
  let result;
  try {result=JSON.parse(raw);} catch {fail('RESULT_JSON_INVALID');}
  requireShape(result,'result');
  requireShape(expectedBinding,'binding');
  if(!uniqueProfiles(expectedBinding.profiles)||canonical(result.binding)!==canonical(expectedBinding))fail('BINDING_MISMATCH');
  if(result.findings.some(f=>bytes(f.path)>1024))fail('FINDING_PATH_LIMIT');
  if(result.verdict==='APPROVE'&&result.findings.length!==0||
    result.verdict==='REQUEST_CHANGES'&&result.findings.length===0)fail('VERDICT_INVALID');
  return result;
}
