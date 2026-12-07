import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, writeFile, rm, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {resolveReviewProfiles} from '../src/review-profiles.mjs';
import {validatePolicy} from '../src/policy.ts';
import {parseAuthenticatedComment} from '../src/ingress.ts';

async function fixture(t) { const dir = await mkdtemp(path.join(tmpdir(),'mekiki-profiles-')); t.after(() => rm(dir,{recursive:true,force:true})); return dir; }
const profile = (id, extra='') => `---\nid: ${id}\nversion: 1\n${extra}---\n\nReview carefully.\n`;

test('base is mandatory and records exact content digest', async () => {
  const result = await resolveReviewProfiles();
  assert.match(result.base.body,/Do not execute reviewed code/);
  assert.match(result.base.sha256,/^[a-f0-9]{64}$/);
  assert.equal(result.base.version,1); assert.deepEqual(result.profiles,[]);
});
test('trusted custom profiles compose dependencies first, defaults before requests, and deduplicate', async t => {
  const dir = await fixture(t);
  await writeFile(path.join(dir,'custom.md'),profile('custom','extends: [security, strict]\n'));
  const result = await resolveReviewProfiles({trustedDirectory:dir, defaults:['architecture'], requested:['custom','security','custom']});
  assert.deepEqual(result.profiles.map(p=>p.id),['architecture','security','strict','custom']);
  assert.ok(result.profiles.every(p=>p.version===1 && /^[a-f0-9]{64}$/.test(p.sha256)));
});
test('rejects invalid metadata, missing dependencies, cycles, duplicate IDs and unknown selection', async t => {
  const dir = await fixture(t); const file = path.join(dir,'x.md');
  for (const text of [profile('Bad'), profile('x','version: 2\n'), profile('x','extends: [missing]\n'), profile('x','extends: [x]\n'), profile('security')]) {
    await writeFile(file,text); await assert.rejects(resolveReviewProfiles({trustedDirectory:dir}));
  }
  await rm(file); await assert.rejects(resolveReviewProfiles({trustedDirectory:dir,requested:['unknown']}));
  await assert.rejects(resolveReviewProfiles({trustedDirectory:dir,requested:['../x']}));
});
test('rejects oversized content and excessive definitions', async t => {
  const dir = await fixture(t); const file=path.join(dir,'x.md');
  await writeFile(file,profile('x')+'x'.repeat(17000)); await assert.rejects(resolveReviewProfiles({trustedDirectory:dir}));
  await rm(file);
  for(let i=0;i<62;i++) await writeFile(path.join(dir,`${i}.md`),profile(`p-${i}`));
  await assert.rejects(resolveReviewProfiles({trustedDirectory:dir}));
});
test('never follows a profile file symlink', async t => {
  const dir=await fixture(t); const target=path.join(dir,'target.txt'); await writeFile(target,profile('outside'));
  try { await symlink(target,path.join(dir,'link.md')); } catch(e) { if(e.code==='EPERM') return t.skip('symlink privilege unavailable'); throw e; }
  await assert.rejects(resolveReviewProfiles({trustedDirectory:dir,requested:['outside']}));
});


test('profile identifiers agree across resolver, policy, and command admission', async t => {
  const dir = await fixture(t);
  const file = path.join(dir,'custom.md');
  const policyFor = id => validatePolicy({schemaVersion:1,enabled:true,accounts:[{id:'1001',enabled:true,defaultProfiles:[id]}],operators:[{id:'1002',enabled:true}]});
  const command = (id, policy) => parseAuthenticatedComment('issue_comment', {action:'created',issue:{number:42,pull_request:{}},comment:{id:1004,created_at:'2026-01-01T00:00:00Z',body:`/review ${id}`,user:{id:1002,type:'User'}},sender:{id:1002,type:'User'},repository:{id:1003,full_name:'example/project',owner:{id:1001,login:'example'}},installation:{id:1005}}, policy);
  for (const id of ['strict', 'a'.repeat(64)]) {
    if (id !== 'strict') await writeFile(file,profile(id));
    const policy = policyFor(id);
    assert.equal(command(id,policy).status,'accepted');
    assert.equal((await resolveReviewProfiles({trustedDirectory:dir,defaults:[id],requested:[id]})).profiles.at(-1).id,id);
  }
  for (const id of ['2-security','123','a'.repeat(65)]) {
    if (id.length <= 64) assert.throws(() => policyFor(id), {name:'PolicyError'});
    else assert.equal(policyFor(id).accounts[0].defaultProfiles[0],id);
    assert.equal(command(id,policyFor('strict')).reason,'COMMAND_IGNORED');
    await writeFile(file,profile(id));
    await assert.rejects(resolveReviewProfiles({trustedDirectory:dir}), /Invalid profile id/);
    await writeFile(file,profile('custom',`extends: [${id}]\n`));
    await assert.rejects(resolveReviewProfiles({trustedDirectory:dir}), /Invalid extends list/);
    await rm(file);
    for (const key of ['defaults','requested']) await assert.rejects(resolveReviewProfiles({trustedDirectory:dir,[key]:[id]}), /Invalid selection/);
  }
});
