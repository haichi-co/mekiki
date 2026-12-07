import assert from 'node:assert/strict';
import {test} from 'node:test';
import {generateKeyPairSync,verify} from 'node:crypto';
import {createAppJwt,createGitHubAppClient} from '../src/github-auth.mjs';
import {validatePolicy} from '../src/policy.ts';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const pem=privateKey.export({type:'pkcs8',format:'pem'});
const now=()=>1800000000000;
const request={installationId:'1005',accountId:'1001',repositoryId:'1003',operatorId:'1002',repository:'example/project',pullRequest:42};
const policy=validatePolicy({schemaVersion:1,enabled:true,accounts:[{id:'1001',enabled:true}],operators:[{id:'1002',enabled:true}]});
const read={metadata:'read',contents:'read',pull_requests:'read',issues:'read',checks:'read'};
const write={metadata:'read',pull_requests:'write'};
const repo={id:1003,owner:{id:1001},full_name:'example/project',archived:false,disabled:false};
function fake({kind='read',installation={},grant={},inventory={},failure}={}) {
  const calls=[];
  const permissions=kind==='read'?read:write;
  const responses=[
    [200,{id:1005,app_id:1000,account:{id:1001,login:'example'},target_id:1001,target_type:'Organization',suspended_at:null,repository_selection:'all',permissions:{...read,pull_requests:'write'},...installation}],
    [201,{token:'synthetic-token',expires_at:new Date(now()+3600000).toISOString(),permissions,...grant}],
    [200,{total_count:1,repositories:[repo],...inventory}]
  ];
  const fetchImpl=async(url,init)=>{
    calls.push({url,method:init.method,headers:init.headers,body:init.body?JSON.parse(init.body):undefined,redirect:init.redirect});
    if(failure===calls.length) throw Error('private-error-value');
    if(init.method==='DELETE') return new Response(null,{status:204});
    const [status,data]=responses.shift()??[200,{ok:true}];
    return new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json'}});
  };
  return {calls,client:createGitHubAppClient({appId:'1000',privateKey:pem,now,fetchImpl})};
}
test('JWT is RS256 with bounded claims and real signature',()=>{
  const [header,payload,signature]=createAppJwt('1000',pem,now()).split('.');
  assert.deepEqual(JSON.parse(Buffer.from(header,'base64url')),{alg:'RS256',typ:'JWT'});
  assert.deepEqual(JSON.parse(Buffer.from(payload,'base64url')),{iat:now()/1000-60,exp:now()/1000+540,iss:'1000'});
  assert.equal(verify('RSA-SHA256',Buffer.from(header+'.'+payload),publicKey,Buffer.from(signature,'base64url')),true);
  assert.throws(()=>createAppJwt('1000','secret-invalid-key',now()),{message:'APP_KEY_INVALID'});
});
test('read token narrowed, inventory checked, fixed methods and revocation',async()=>{
  const {calls,client}=fake();
  let escaped;
  await client.withReadAccess(request,policy,async api=>{
    escaped=api;assert.equal(api.createReview,undefined);
    assert.deepEqual(await api.getPullRequest(),{ok:true});
    await api.listFiles(2);
    await api.getContent('docs/space name.md','a'.repeat(40));
    assert.throws(()=>api.getContent('../bad','a'.repeat(40)),{message:'INPUT_INVALID'});
    assert.throws(()=>api.listFiles(0),{message:'INPUT_INVALID'});
  });
  assert.deepEqual(calls[1].body,{repository_ids:[1003],permissions:read});
  assert.equal(calls[2].url,'https://api.github.com/installation/repositories?per_page=2');
  assert.equal(calls[3].url,'https://api.github.com/repos/example/project/pulls/42');
  assert.equal(calls[4].url,'https://api.github.com/repos/example/project/pulls/42/files?per_page=100&page=2');
  assert.equal(calls[5].url,'https://api.github.com/repos/example/project/contents/docs/space%20name.md?ref='+'a'.repeat(40));
  assert.equal(calls.at(-1).method,'DELETE');
  assert.equal(calls.every(c=>c.redirect==='error'&&c.url.startsWith('https://api.github.com/')),true);
  assert.throws(()=>escaped.getPullRequest(),{message:'TOKEN_INACTIVE'});
});
test('writer only exposes review endpoints and current policy disposition',async()=>{
  const {calls,client}=fake({kind:'write'});
  await client.withReviewAccess(request,policy,async api=>{
    assert.equal(api.getContent,undefined);
    assert.throws(()=>api.createReview({event:'APPROVE',commit_id:'a'.repeat(40),body:'x'}),{message:'REVIEW_NOT_ALLOWED'});
    assert.throws(()=>api.createReview({event:'COMMENT',commit_id:'a'.repeat(40),body:'x',merge:true}),{message:'REVIEW_NOT_ALLOWED'});
    await api.createReview({event:'COMMENT',commit_id:'a'.repeat(40),body:'x'});
    await api.listReviews();
  });
  assert.deepEqual(calls[1].body,{repository_ids:[1003],permissions:write});
  assert.equal(calls[3].url,'https://api.github.com/repos/example/project/pulls/42/reviews');
  assert.equal(calls[3].method,'POST');
  assert.equal(calls.at(-1).method,'DELETE');
});
test('admission denied before network and installation mismatch before token mint',async()=>{
  const deny=fake();
  await assert.rejects(deny.client.withReadAccess(request,{...policy,enabled:false},()=>assert.fail()),{message:'ADMISSION_DENIED'});
  assert.equal(deny.calls.length,0);
  for(const installation of [{id:999},{app_id:999},{target_id:999},{account:{id:999,login:'example'}},{suspended_at:'2026-01-01'},{permissions:{...read,pull_requests:'write',administration:'write'}}]){
    const f=fake({installation});
    await assert.rejects(f.client.withReadAccess(request,policy,()=>assert.fail()),{message:'INSTALLATION_MISMATCH'});
    assert.equal(f.calls.length,1);
  }
});
test('scope, expiry, repository or permission mismatch denied and token revoked',async()=>{
  for(const options of [
    {grant:{permissions:{...read,pull_requests:'write'}}},{grant:{expires_at:new Date(now()-1).toISOString()}},
    {grant:{expires_at:new Date(now()+7200000).toISOString()}},{grant:{repositories:[{id:999}]}},
    {inventory:{total_count:2,repositories:[repo,repo]}},{inventory:{repositories:[{...repo,owner:{id:999}}]}},
    {inventory:{repositories:[{...repo,full_name:'example/renamed'}]}},{inventory:{repositories:[{...repo,archived:true}]}}
  ]){
    const f=fake(options);
    await assert.rejects(f.client.withReadAccess(request,policy,()=>assert.fail()),{message:'TOKEN_SCOPE_INVALID'});
    assert.equal(f.calls.at(-1).method,'DELETE');
  }
});
test('transport errors redacted; callback failure still revokes',async()=>{
  const f=fake({failure:1});
  await assert.rejects(f.client.withReadAccess(request,policy,()=>assert.fail()),{message:'GITHUB_TRANSPORT_FAILED'});
  const g=fake();
  await assert.rejects(g.client.withReadAccess(request,policy,async()=>{throw new Error('test callback failure');}),{message:'test callback failure'});
  assert.equal(g.calls.at(-1).method,'DELETE');
  const h=fake({failure:4});
  await assert.rejects(h.client.withReadAccess(request,policy,async()=>{}),{message:'TOKEN_REVOKE_FAILED'});
});
