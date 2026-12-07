import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, writeFile, rm, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {resolveReviewProfiles} from '../src/review-profiles.mjs';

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
