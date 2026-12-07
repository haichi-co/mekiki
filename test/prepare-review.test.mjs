import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHmac} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {prepareReview} from '../src/prepare-review.mjs';
import {initializeLedger,openLedger,REPLAY_WINDOW_MS} from '../src/request-ledger.mjs';
import {validatePolicy} from '../src/policy.ts';
const now=Date.parse('2026-01-01T00:00:00Z'),a='a'.repeat(40),b='b'.repeat(40);
const secret='synthetic-integration-secret';
const policy=validatePolicy({schemaVersion:1,enabled:true,accounts:[{id:'1001',enabled:true}],operators:[{id:'1002',enabled:true}]});
const payload=()=>({action:'created',issue:{number:42,pull_request:{}},comment:{id:1004,created_at:'2026-01-01T00:00:00Z',body:'/review',user:{id:1002,type:'User'}},sender:{id:1002,type:'User'},repository:{id:1003,full_name:'example/project',owner:{id:1001,login:'example'}},installation:{id:1005}});
const input=p=>{const raw=Buffer.from(JSON.stringify(p));return {raw,signature:'sha256='+createHmac('sha256',secret).update(raw).digest('hex'),event:'issue_comment',secret,policy};};
async function fixture(work){
  const dir=await mkdtemp(join(tmpdir(),'mekiki-prepare-')),path=join(dir,'claims.sqlite');
  let ledger;
  try {
    initializeLedger(path,{now:()=>now});ledger=openLedger(path,{now:()=>now});
    const calls={claim:0,read:0,failed:0};
    const wrapped={claim:r=>{calls.claim++;return ledger.claim(r);},markFailed:id=>{calls.failed++;return ledger.markFailed(id);}};
    const pr={number:42,state:'open',draft:false,title:'Synthetic PR',body:null,changed_files:0,additions:0,deletions:0,base:{sha:a,repo:{id:1003,owner:{id:1001},full_name:'example/project'}},head:{sha:b,repo:{id:1003}},token:'synthetic-never-forward'};
    const appClient={withReadAccess:async(req,p,callback)=>{
      calls.read++;assert.equal(req.repositoryId,'1003');assert.equal(p,policy);
      return callback({getPullRequest:async()=>pr,listFiles:()=>assert.fail('unexpected file call'),getContent:async()=>{throw Object.assign(Error('missing'),{code:'GITHUB_STATUS_404'});},getIssue:()=>assert.fail('unexpected issue call'),listCheckRuns:async()=>({total_count:0,check_runs:[]})});
    },withReviewAccess:()=>assert.fail('write lease must not be used')};
    await work({ledger,wrapped,calls,appClient,run:(p=payload(),overrides={})=>prepareReview({...input(p),ledger:wrapped,appClient,...overrides})});
  }finally{ledger?.close();await rm(dir,{recursive:true,force:true});}
}
test('real signed ingress, durable claim and scoped evidence handoff',()=>fixture(async({run,calls,ledger})=>{
  const result=await run();assert.equal(result.status,'prepared');
  assert.equal(result.evidence.pr.baseSha,a);assert.equal(result.evidence.pr.headSha,b);
  assert.equal(result.request.pullRequest,42);assert.equal(ledger.getStatus(result.claimId),'processing');
  assert.deepEqual(result.evidence.gaps.map(g=>g.code),['GUIDANCE_ABSENT','CHECKS_EMPTY']);
  const serialized=JSON.stringify(result);
  for(const value of [secret,'synthetic-never-forward','signature','"raw"','"policy"'])assert.equal(serialized.includes(value),false);
  assert.deepEqual(await run(),{status:'ignored',reason:'DUPLICATE_REQUEST'});
  assert.deepEqual(calls,{claim:2,read:1,failed:0});
}));
test('denied or ignored input never claims or reads',()=>fixture(async({run,calls})=>{
  assert.equal((await run(payload(),{signature:'invalid'})).reason,'SIGNATURE_INVALID');
  assert.equal((await run({...payload(),action:'edited'})).reason,'ACTION_IGNORED');
  assert.equal((await run(payload(),{policy:validatePolicy({...policy,enabled:false})})).reason,'POLICY_DISABLED');
  assert.deepEqual(calls,{claim:0,read:0,failed:0});
}));
test('expired or capacity-rejected claims never read',()=>fixture(async({run,calls})=>{
  const p=payload();p.comment.created_at=new Date(now-REPLAY_WINDOW_MS-1000).toISOString().replace('.000Z','Z');
  assert.deepEqual(await run(p),{status:'denied',reason:'EVENT_EXPIRED'});
  assert.deepEqual(await run(payload(),{ledger:{claim:()=>({status:'rejected',reason:'LEDGER_CAPACITY'})}}),{status:'denied',reason:'LEDGER_CAPACITY'});
  assert.equal(calls.read,0);
}));
test('preparation failure terminally claims without leaking error or retrying',()=>fixture(async({run,calls})=>{
  assert.deepEqual(await run(payload(),{appClient:{withReadAccess:async()=>{throw Error('private-error');}}}),{status:'failed',reason:'PREPARATION_FAILED'});
  assert.equal(calls.failed,1);
  assert.deepEqual(await run(),{status:'ignored',reason:'DUPLICATE_REQUEST'});assert.equal(calls.read,0);
}));
test('storage failure fails closed before read',()=>fixture(async({run,calls})=>{
  assert.deepEqual(await run(payload(),{ledger:{claim:()=>{throw Error('private-path');}}}),{status:'failed',reason:'CLAIM_FAILED'});
  assert.equal(calls.read,0);
}));
