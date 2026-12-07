import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHmac } from 'node:crypto';
import { handleWebhook, MAX_WEBHOOK_BYTES } from '../src/webhook.mjs';
import { validatePolicy } from '../src/policy.ts';
import manifest from '../app/manifest.example.json' with {type:'json'};

const secret='synthetic-test-secret';
const policy=validatePolicy({schemaVersion:1,enabled:true,accounts:[{id:'1001',enabled:true,repositoryIds:['1003'],defaultProfiles:['strict']}],operators:[{id:'1002',enabled:true}]});
const fixture=()=>({action:'created',issue:{number:42,pull_request:{}},comment:{id:1004,created_at:'2026-01-01T00:00:00Z',body:'/review security',user:{id:1002,type:'User'}},sender:{id:1002,type:'User'},repository:{id:1003,full_name:'example/project',owner:{id:1001,login:'example'}},installation:{id:1005}});
const sign=raw=>'sha256='+createHmac('sha256',secret).update(raw).digest('hex');
function run(payload=fixture(),overrides={}) {
  const raw=Buffer.from(JSON.stringify(payload));
  return handleWebhook({raw,signature:sign(raw),event:'issue_comment',secret,policy,...overrides});
}
test('manifest grants only review-related capabilities and no OAuth',()=>{
  assert.equal(manifest.public,true);
  assert.equal(manifest.request_oauth_on_install,false);
  assert.deepEqual(manifest.default_events,['issue_comment']);
  assert.deepEqual(manifest.default_permissions,{contents:'read',pull_requests:'write',issues:'read',checks:'read'});
  assert.equal(manifest.hook_attributes.url,'https://example.invalid/github/webhook');
});
test('authenticate exact bytes before parsing, bounded input',()=>{
  const raw=Buffer.from(JSON.stringify(fixture()));
  for(const signature of [undefined,'sha256=bad',sign(Buffer.from('different')),sign(raw)+'\n']) assert.equal(run(fixture(),{signature}).reason,'SIGNATURE_INVALID');
  assert.equal(run(fixture(),{secret:''}).reason,'SIGNATURE_INVALID');
  assert.equal(run(fixture(),{raw:Buffer.concat([raw,Buffer.from(' ')])}).reason,'SIGNATURE_INVALID');
  for(const bad of [Buffer.from('not json'),Buffer.from([0xff]),Buffer.alloc(MAX_WEBHOOK_BYTES+1)]) assert.equal(run(fixture(),{raw:bad,signature:sign(bad)}).reason,'BODY_INVALID');
});
test('only exact created PR comments by users; bounded commands',()=>{
  assert.equal(run(fixture(),{event:'issues'}).status,'ignored');
  for(const action of ['edited','deleted']) assert.equal(run({...fixture(),action}).status,'ignored');
  assert.equal(run({...fixture(),issue:{number:42}}).reason,'NOT_PULL_REQUEST');
  const bot=fixture();bot.sender.type='Bot';assert.equal(run(bot).reason,'NON_USER');
  for(const body of ['please /review','/review\nstrict','/review  strict','/review STRICT','/review ../strict','/review strict strict','/review '+Array.from({length:9},(_,i)=>'p'+i).join(' '),'/review '+'a'.repeat(65)]) {
    const p=fixture();p.comment.body=body;assert.equal(run(p).reason,'COMMAND_IGNORED');
  }
  const p=fixture();p.comment.body='/review';assert.deepEqual(run(p).request.requestedProfiles,[]);
});
test('fail closed on malformed or mismatched identities and unsafe IDs',()=>{
  for(const mutate of [p=>p.installation.id=0,p=>delete p.comment.created_at,p=>p.comment.created_at='2026-02-30T00:00:00Z',p=>p.repository.id=9007199254740992,p=>p.repository.owner.id='1001',p=>p.comment.user.id=999,p=>p.issue.number=-1,p=>p.repository.full_name='example/..',p=>p.repository.owner.login='other']) {
    const p=fixture();mutate(p);assert.equal(run(p).reason,'PAYLOAD_INVALID');
  }
});
test('admission precedes downstream work; accepted data is minimal and replay key stable',()=>{
  const r=run();assert.equal(r.status,'accepted');
  assert.deepEqual(r.request,{installationId:'1005',accountId:'1001',repositoryId:'1003',repository:'example/project',operatorId:'1002',pullRequest:42,commentId:'1004',commentCreatedAt:'2026-01-01T00:00:00Z',replayKey:'issue_comment:1005:1003:1004',requestedProfiles:['security'],defaultProfiles:['strict'],allowedDispositions:['COMMENT']});
  assert.equal(run().request.replayKey,r.request.replayKey);
  const changed=fixture();changed.comment.id=1006;assert.notEqual(run(changed).request.replayKey,r.request.replayKey);
  for(const [p,reason] of [[{...policy,enabled:false},'POLICY_DISABLED'],[{...policy,accounts:[]},'ACCOUNT_DENIED'],[{...policy,operators:[]},'OPERATOR_DENIED'],[{...policy,accounts:[{id:'1001',enabled:true,repositoryIds:[]}]},'REPOSITORY_DENIED']]) assert.deepEqual(run(fixture(),{policy:validatePolicy(p)}),{status:'denied',reason});
});
