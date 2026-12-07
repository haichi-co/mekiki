import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validatePolicy, evaluateAdmission, PolicyError } from '../src/policy.ts';
import { loadPolicy } from '../src/load-policy.mjs';
import schema from '../schemas/deployment-policy.schema.json' with { type: 'json' };
import example from '../examples/deployment-policy.json' with { type: 'json' };

const base = () => ({schemaVersion:1,enabled:true,accounts:[{id:'1001',enabled:true}],operators:[{id:'1002',enabled:true}]});
const target = {accountId:'1001',operatorId:'1002',repositoryId:'1003'};
const evaluate = (p, t = target) => evaluateAdmission(validatePolicy(p), t);
test('inert example, deny precedence and explicit grants', () => {
  assert.deepEqual(evaluate(example), {allowed:false,reason:'POLICY_DISABLED'});
  assert.deepEqual(evaluate(base()), {allowed:true,defaultProfiles:[],allowedDispositions:['COMMENT']});
  assert.equal(evaluate(base(), {...target,accountId:'999'}).reason, 'ACCOUNT_DENIED');
  assert.equal(evaluate({...base(),accounts:[{id:'1001',enabled:false}]}).reason, 'ACCOUNT_DENIED');
  assert.equal(evaluate(base(), {...target,operatorId:'999'}).reason, 'OPERATOR_DENIED');
  assert.equal(evaluate({...base(),operators:[{id:'1002',enabled:false}]}).reason, 'OPERATOR_DENIED');
  for (const repositoryIds of [[], ['1004']]) assert.equal(evaluate({...base(),accounts:[{id:'1001',enabled:true,repositoryIds}]}).reason,'REPOSITORY_DENIED');
  const p={...base(), accounts:[{id:'1001',enabled:true,repositoryIds:['1003'],defaultProfiles:['strict','security']}],allowedDispositions:['APPROVE','REQUEST_CHANGES']};
  assert.deepEqual(evaluate(p), {allowed:true,defaultProfiles:['strict','security'],allowedDispositions:['APPROVE','REQUEST_CHANGES']});
  assert.deepEqual(evaluate({...base(),allowedDispositions:[]}).allowedDispositions, []);
  assert.deepEqual(evaluate(p),evaluate(p));
});
test('schema-derived structural rules: positive and negative fixture corpus', () => {
  assert.equal(schema.additionalProperties,false);
  const cases=[
    null, [], {}, {...base(),schemaVersion:2}, {...base(),schemaVersion:'1'},
    {...base(),enabled:'true'}, {...base(),extra:'private-value'}, {...base(),accounts:null},
    {...base(),operators:[{id:'1002'}]}, {...base(),operators:[{id:'1002',enabled:true,key:'private-value'}]},
    ...['0','01','-1','1.0','1e3','1\n','',1001].map(id=>({...base(),accounts:[{id,enabled:true}]})),
    {...base(),accounts:[{id:'1001',enabled:true,repositoryIds:['1003','1003']}]},
    {...base(),accounts:[{id:'1001',enabled:true,repositoryIds:['01']}]},
    {...base(),accounts:[{id:'1001',enabled:true,defaultProfiles:['strict','strict']}]},
    {...base(),accounts:[{id:'1001',enabled:true,defaultProfiles:['../bad']}]},
    {...base(),allowedDispositions:['MERGE']}, {...base(),allowedDispositions:['COMMENT','COMMENT']},
    {...base(),accounts:[{id:'1001',enabled:true},{id:'1001',enabled:true}]},
    JSON.parse('{"schemaVersion":1,"enabled":true,"accounts":[],"operators":[],"__proto__":{}}')
  ];
  for (const input of cases) assert.throws(()=>validatePolicy(input), {name:'PolicyError',message:'POLICY_INVALID'});
  assert.deepEqual(validatePolicy(base()),base());
  assert.deepEqual(validatePolicy({...base(),accounts:[],operators:[]}).accounts,[]);
  assert.equal(validatePolicy({...base(),accounts:[{id:'900719925474099312345',enabled:true}]}).accounts[0].id,'900719925474099312345');
  for (const key of ['accounts','operators']) {
    const p=base(); p[key].push({...p[key][0],enabled:false});
    assert.throws(()=>validatePolicy(p),{name:'PolicyError',message:'POLICY_DUPLICATE_ID'});
  }
});
test('loader rejects missing and invalid files without disclosing paths or values', async () => {
  const dir=await mkdtemp(join(tmpdir(),'mekiki-policy-'));
  const file=join(dir,'private-policy.json');
  try {
    await assert.rejects(loadPolicy(file),{name:'PolicyError',message:'POLICY_UNREADABLE'});
    await writeFile(file,'sensitive-invalid-json');
    await assert.rejects(loadPolicy(file),{name:'PolicyError',message:'POLICY_INVALID_JSON'});
    await writeFile(file,JSON.stringify({...base(),secret:'sensitive-value'}));
    await assert.rejects(loadPolicy(file),{name:'PolicyError',message:'POLICY_INVALID'});
    await writeFile(file,JSON.stringify(base()));
    assert.deepEqual(await loadPolicy(file),base());
  } finally { await rm(dir,{recursive:true,force:true}); }
  assert.equal(new PolicyError('POLICY_INVALID').code,'POLICY_INVALID');
});
