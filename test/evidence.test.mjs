import assert from 'node:assert/strict';
import {test} from 'node:test';
import {acquireEvidence,completePatch,EVIDENCE_LIMITS} from '../src/evidence.mjs';
const a='a'.repeat(40),b='b'.repeat(40),c='c'.repeat(40);
const request={repository:'example/project',repositoryId:'1003',accountId:'1001',pullRequest:42,token:'never-forward'};
const patch='@@ -1 +1 @@\n-old\n+new';
const file=(i=0)=>({filename:'src/file'+i+'.ts',status:'modified',additions:1,deletions:1,changes:2,patch,raw_url:'https://untrusted.invalid',token:'never-forward'});
const fixture=({n=1,pr={},files,content,checkRuns,issue,changed}={})=>{
  const calls=[];
  const base={number:42,state:'open',draft:false,title:'Synthetic PR',body:'Closes #7',changed_files:n,additions:n,deletions:n,
    base:{sha:a,repo:{id:1003,owner:{id:1001},full_name:'example/project'}},head:{sha:b,repo:{id:9999}},token:'never-forward',...pr};
  let reads=0;
  const api={
    getPullRequest:async()=>{calls.push(['pr']);return ++reads===2&&changed?{...base,...changed}:base;},
    listFiles:async page=>{calls.push(['files',page]);return files?.(page)??Array.from({length:Math.min(100,n-(page-1)*100)},(_,i)=>file((page-1)*100+i));},
    getContent:async(p,s)=>{calls.push(['content',p,s]);if(content instanceof Error)throw content;return content??{type:'file',path:'AGENTS.md',encoding:'base64',sha:c,size:4,content:Buffer.from('test').toString('base64'),download_url:'https://untrusted.invalid'};},
    getIssue:async n=>{calls.push(['issue',n]);if(issue instanceof Error)throw issue;return issue??{number:n,title:'Requirement',body:'Synthetic scope',state:'open',token:'never-forward'};},
    listCheckRuns:async(s,p)=>{calls.push(['checks',s,p]);return checkRuns?.(p)??{total_count:1,check_runs:[{id:1004,name:'verify',status:'completed',conclusion:'success',head_sha:b,output:{text:'never-forward'}}]};}
  };
  return {api,calls};
};
test('complete unified patch requires exact hunk and aggregate counts',()=>{
  assert.equal(completePatch(patch,1,1),true);
  assert.equal(completePatch('@@ -0,0 +1 @@\n+new\n\\ No newline at end of file',1,0),true);
  assert.equal(completePatch('@@ -1,2 +1,2 @@\n-old\n+new',1,1),false);
  assert.equal(completePatch(patch,2,1),false);
  assert.equal(completePatch(patch+'\n+extra',1,1),false);
  assert.equal(completePatch('unified garbage',0,0),false);
});
test('pinned read-only context handles fork and rename, excludes raw objects and URLs',async()=>{
  const f=fixture({files:()=>[{...file(),status:'renamed',previous_filename:'old.ts'}]});
  const result=await acquireEvidence(f.api,request);
  assert.equal(result.pr.baseSha,a);assert.equal(result.pr.headSha,b);assert.equal(result.pr.headRepositoryId,'9999');
  assert.equal(result.files[0].previousPath,'old.ts');assert.equal(result.files[0].patch,patch);
  assert.deepEqual(f.calls,[['pr'],['files',1],['content','AGENTS.md',a],['issue',7],['checks',b,1],['pr']]);
  assert.equal(result.baseGuidance.text,'test');assert.equal(result.linkedIssues[0].number,7);
  assert.equal(result.checkRuns[0].conclusion,'success');assert.deepEqual(result.gaps,[]);
  assert.equal(JSON.stringify(result).includes('never-forward'),false);
  assert.equal(JSON.stringify(result).includes('https://untrusted.invalid'),false);
  assert.equal(result.coverage.fullFileContents,false);
});
test('paging, strict counts, duplicate paths and size limits',async()=>{
  const f=fixture({n:101});const r=await acquireEvidence(f.api,request);
  assert.equal(r.files.length,101);assert.deepEqual(f.calls.filter(c=>c[0]==='files'),[['files',1],['files',2]]);
  for(const [options,code] of [[{n:201},'FILE_COUNT_LIMIT'],[{n:2,files:()=>[file()]},'FILE_PAGE_MISMATCH'],
    [{n:2,files:()=>[file(),file()]},'FILE_METADATA_INVALID'],[{pr:{additions:2}},'FILE_TOTAL_MISMATCH'],
    [{pr:{body:'a'.repeat(EVIDENCE_LIMITS.prTextBytes+1)}},'PR_TEXT_LIMIT']]){
    await assert.rejects(acquireEvidence(fixture(options).api,request),{message:code});
  }
});
test('missing, incomplete and oversized patches explicitly omitted',async()=>{
  const rows=[{...file(0),patch:undefined},{...file(1),patch:'@@ -1,2 +1,2 @@\n-old\n+new'},{...file(2),patch:'x'.repeat(EVIDENCE_LIMITS.patchBytes+1)}];
  const r=await acquireEvidence(fixture({n:3,files:()=>rows}).api,request);
  assert.deepEqual(r.gaps.map(g=>g.code),['PATCH_UNAVAILABLE','PATCH_INCOMPLETE','PATCH_LIMIT']);
  assert.equal(r.files.every(f=>f.patch===undefined),true);
});
test('optional evidence gaps do not imply success and references are bounded',async()=>{
  const f=fixture({pr:{body:'Closes #7. Fixes #8. Resolves #9. Closes #10. Closes #11. Closes #12. Closes other/repo#13.',head:{sha:b,repo:null}},
    content:Object.assign(Error('sensitive'),{code:'GITHUB_STATUS_404'}),issue:Error('sensitive'),checkRuns:()=>({total_count:201,check_runs:[]})});
  const r=await acquireEvidence(f.api,request);
  assert.equal(f.calls.filter(c=>c[0]==='issue').length,5);
  assert.deepEqual(r.gaps.map(g=>g.code),['HEAD_REPOSITORY_UNAVAILABLE','GUIDANCE_ABSENT','ISSUE_REFERENCE_LIMIT',...Array(5).fill('ISSUE_UNAVAILABLE'),'CHECK_COUNT_LIMIT']);
  assert.equal(r.baseGuidance,null);assert.deepEqual(r.checkRuns,[]);
  assert.equal(JSON.stringify(r).includes('sensitive'),false);
});
test('revision changes and wrong base identity rejected',async()=>{
  for(const changed of [{head:{sha:c,repo:{id:9999}}},{base:{sha:c,repo:{id:1003,owner:{id:1001},full_name:'example/project'}}},{title:'changed'}]){
    await assert.rejects(acquireEvidence(fixture({changed}).api,request),{message:'PR_CHANGED'});
  }
  const f=fixture({pr:{base:{sha:a,repo:{id:999,owner:{id:1001},full_name:'example/project'}}}});
  await assert.rejects(acquireEvidence(f.api,request),{message:'PR_INVALID'});assert.deepEqual(f.calls,[['pr']]);
});
