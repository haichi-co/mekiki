// Read-only evidence capture. The trusted caller supplies the scoped read facade.
export const EVIDENCE_LIMITS=Object.freeze({
  files:200,page:100,patchBytes:64*1024,totalPatchBytes:512*1024,
  prTextBytes:64*1024,guidanceBytes:32*1024,issues:5,issueTextBytes:16*1024,
  checks:200,contextBytes:1024*1024
});
const L=EVIDENCE_LIMITS;
export class EvidenceError extends Error {
  constructor(code){super(code);this.name='EvidenceError';this.code=code;}
}
const fail=code=>{throw new EvidenceError(code);};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const count=v=>Number.isSafeInteger(v)&&v>=0;
const id=v=>Number.isSafeInteger(v)&&v>0?String(v):undefined;
const sha=v=>typeof v==='string'&&/^[0-9a-f]{40}$/u.test(v);
const bytes=v=>Buffer.byteLength(v,'utf8');
const text=(v,max)=>typeof v==='string'&&bytes(v)<=max;
const path=v=>text(v,1024)&&v.length>0&&!/[\\\u0000-\u001f]/u.test(v)&&v.split('/').every(p=>p&&p!=='.'&&p!=='..');

function snapshot(pr,request){
  if(!object(pr)||pr.number!==request.pullRequest||pr.state!=='open'||
    id(pr.base?.repo?.id)!==request.repositoryId||id(pr.base?.repo?.owner?.id)!==request.accountId||
    typeof pr.base?.repo?.full_name!=='string'||pr.base.repo.full_name.toLowerCase()!==request.repository.toLowerCase()||
    !sha(pr.base?.sha)||!sha(pr.head?.sha)||!count(pr.changed_files)||!count(pr.additions)||!count(pr.deletions)||
    typeof pr.draft!=='boolean'||typeof pr.title!=='string'||(pr.body!==null&&typeof pr.body!=='string')) fail('PR_INVALID');
  const body=pr.body??'';
  if(bytes(pr.title)+bytes(body)>L.prTextBytes) fail('PR_TEXT_LIMIT');
  if(pr.changed_files>L.files) fail('FILE_COUNT_LIMIT');
  const headRepoId=pr.head.repo===null?null:id(pr.head.repo?.id);
  if(headRepoId===undefined) fail('PR_INVALID');
  return {number:pr.number,title:pr.title,body,draft:pr.draft,baseSha:pr.base.sha,headSha:pr.head.sha,
    headRepositoryId:headRepoId,changedFiles:pr.changed_files,additions:pr.additions,deletions:pr.deletions};
}

/** Verify unified diff hunk and aggregate line counts; never present a partial patch as complete. */
export function completePatch(patch,additions,deletions){
  if(typeof patch!=='string'||!patch) return false;
  const lines=patch.split('\n');if(lines.at(-1)==='')lines.pop();
  let old=0,newer=0,oldExpected=0,newExpected=0,added=0,removed=0,hunks=0,previousLine=false;
  for(const line of lines){
    const header=/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$/u.exec(line);
    if(header){
      if(hunks&&(old!==oldExpected||newer!==newExpected))return false;
      const values=[Number(header[1]),Number(header[2]??1),Number(header[3]),Number(header[4]??1)];
      if(!values.every(count))return false;
      [,oldExpected,,newExpected]=values;
      old=0;newer=0;hunks++;previousLine=false;continue;
    }
    if(!hunks)return false;
    if(line==='\\ No newline at end of file'){
      if(!previousLine)return false;
      previousLine=false;continue;
    }
    if(line.startsWith(' ')){old++;newer++;}
    else if(line.startsWith('+')){newer++;added++;}
    else if(line.startsWith('-')){old++;removed++;}
    else return false;
    if(old>oldExpected||newer>newExpected)return false;
    previousLine=true;
  }
  return hunks>0&&old===oldExpected&&newer===newExpected&&added===additions&&removed===deletions;
}

async function fileEvidence(api,pr,gaps){
  const files=[],seen=new Set();let patchBytes=0,added=0,removed=0;
  for(let page=1;page<=Math.ceil(pr.changedFiles/L.page);page++){
    const rows=await api.listFiles(page);
    const expected=Math.min(L.page,pr.changedFiles-(page-1)*L.page);
    if(!Array.isArray(rows)||rows.length!==expected)fail('FILE_PAGE_MISMATCH');
    for(const row of rows){
      if(!object(row)||!path(row.filename)||seen.has(row.filename)||
        !['added','removed','modified','renamed','copied','changed','unchanged'].includes(row.status)||
        !count(row.additions)||!count(row.deletions)||!count(row.changes)||row.changes!==row.additions+row.deletions||
        (row.status==='renamed'&&!path(row.previous_filename))||
        (row.previous_filename!==undefined&&!path(row.previous_filename)))fail('FILE_METADATA_INVALID');
      seen.add(row.filename);added+=row.additions;removed+=row.deletions;
      const file={path:row.filename,status:row.status,additions:row.additions,deletions:row.deletions,
        ...(row.previous_filename===undefined?{}:{previousPath:row.previous_filename})};
      let gap;
      if(typeof row.patch!=='string'||!row.patch)gap='PATCH_UNAVAILABLE';
      else if(bytes(row.patch)>L.patchBytes||patchBytes+bytes(row.patch)>L.totalPatchBytes)gap='PATCH_LIMIT';
      else if(!completePatch(row.patch,row.additions,row.deletions))gap='PATCH_INCOMPLETE';
      else {file.patch=row.patch;patchBytes+=bytes(row.patch);}
      if(gap)gaps.push({code:gap,path:row.filename});
      files.push(file);
    }
  }
  if(files.length!==pr.changedFiles||added!==pr.additions||removed!==pr.deletions)fail('FILE_TOTAL_MISMATCH');
  return files;
}
async function guidance(api,pr,gaps){
  try{
    const v=await api.getContent('AGENTS.md',pr.baseSha);
    if(!object(v)||v.type!=='file'||v.path!=='AGENTS.md'||v.encoding!=='base64'||
      !sha(v.sha)||!count(v.size)||v.size>L.guidanceBytes||typeof v.content!=='string'||
      v.content.length>Math.ceil(L.guidanceBytes/3)*4+2048)fail('GUIDANCE_INVALID');
    const encoded=v.content.replace(/[\r\n]/g,'');
    if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(encoded))fail('GUIDANCE_INVALID');
    const raw=Buffer.from(encoded,'base64');
    if(raw.length!==v.size||raw.length>L.guidanceBytes||raw.toString('base64')!==encoded)fail('GUIDANCE_INVALID');
    return {path:'AGENTS.md',baseSha:pr.baseSha,blobSha:v.sha,text:new TextDecoder('utf-8',{fatal:true}).decode(raw)};
  }catch(e){gaps.push({code:e?.code==='GITHUB_STATUS_404'?'GUIDANCE_ABSENT':'GUIDANCE_UNAVAILABLE'});return null;}
}
async function issues(api,pr,gaps){
  const refs=new Set();let invalid=false;
  for(const match of pr.body.matchAll(/\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#([1-9][0-9]*)\b/gi)){
    const n=Number(match[1]);if(Number.isSafeInteger(n))refs.add(n);else invalid=true;
  }
  if(invalid)gaps.push({code:'ISSUE_REFERENCE_INVALID'});
  if(refs.size>L.issues)gaps.push({code:'ISSUE_REFERENCE_LIMIT'});
  const result=[];
  for(const n of [...refs].slice(0,L.issues)){
    try{
      const v=await api.getIssue(n);
      const body=v?.body??'';
      if(!object(v)||v.number!==n||v.pull_request!==undefined||!['open','closed'].includes(v.state)||
         typeof v.title!=='string'||typeof body!=='string'||bytes(v.title)+bytes(body)>L.issueTextBytes)fail('ISSUE_INVALID');
      result.push({number:n,title:v.title,body,state:v.state});
    }catch{gaps.push({code:'ISSUE_UNAVAILABLE',number:n});}
  }
  return result;
}
async function checks(api,pr,gaps){
  try{
    const result=[],seen=new Set();let expected;
    for(let page=1;page===1||page<=Math.ceil(expected/L.page);page++){
      const v=await api.listCheckRuns(pr.headSha,page);
      if(!object(v)||!count(v.total_count)||!Array.isArray(v.check_runs))fail('CHECKS_INVALID');
      if(page===1){
        expected=v.total_count;
        if(expected>L.checks){gaps.push({code:'CHECK_COUNT_LIMIT'});return [];}
      }
      if(v.total_count!==expected||v.check_runs.length!==Math.min(L.page,expected-(page-1)*L.page))fail('CHECKS_INVALID');
      for(const row of v.check_runs){
        const checkId=id(row?.id);
        if(!checkId||seen.has(checkId)||row.head_sha!==pr.headSha||!text(row.name,1024)||
          !text(row.status,128)||(row.conclusion!==null&&!text(row.conclusion,128)))fail('CHECKS_INVALID');
        seen.add(checkId);result.push({id:checkId,name:row.name,status:row.status,conclusion:row.conclusion,headSha:row.head_sha});
      }
    }
    if(result.length===0)gaps.push({code:'CHECKS_EMPTY'});
    return result;
  }catch{gaps.push({code:'CHECKS_UNAVAILABLE'});return [];}
}

/** Capture only explicit read evidence, never credentials, raw API objects or response URLs. */
export async function acquireEvidence(api,request){
  const target={repository:request.repository,repositoryId:request.repositoryId,accountId:request.accountId,pullRequest:request.pullRequest};
  const pr=snapshot(await api.getPullRequest(),target);
  const gaps=[];
  if(pr.headRepositoryId===null)gaps.push({code:'HEAD_REPOSITORY_UNAVAILABLE'});
  const files=await fileEvidence(api,pr,gaps);
  const baseGuidance=await guidance(api,pr,gaps);
  const linkedIssues=await issues(api,pr,gaps);
  const checkRuns=await checks(api,pr,gaps);
  const end=snapshot(await api.getPullRequest(),target);
  if(JSON.stringify(pr)!==JSON.stringify(end))fail('PR_CHANGED');
  const result={schemaVersion:1,repository:target.repository,repositoryId:target.repositoryId,pr,files,baseGuidance,linkedIssues,checkRuns,gaps,
    coverage:{fullFileContents:false,nestedGuidance:false,linkedIssues:'same-repository closing references only',checks:'head-SHA check-run summaries only',behavioralExecution:false,diff:'GitHub pull-request file patches; baseSha is target tip, not necessarily merge base'}};
  if(bytes(JSON.stringify(result))>L.contextBytes)fail('CONTEXT_LIMIT');
  return result;
}
