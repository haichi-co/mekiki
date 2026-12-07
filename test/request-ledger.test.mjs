import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtemp,rm,writeFile,chmod} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {initializeLedger,openLedger,REPLAY_WINDOW_MS,FUTURE_SKEW_MS,MAX_CLAIMS} from '../src/request-ledger.mjs';
const START=Date.parse('2026-01-01T00:00:00Z');
const iso=ms=>new Date(ms).toISOString().replace('.000Z','Z');
const request=(id='1004',ms=START)=>({installationId:'1005',repositoryId:'1003',commentId:id,replayKey:'issue_comment:1005:1003:'+id,commentCreatedAt:iso(ms)});
async function fixture(work){
  const dir=await mkdtemp(join(tmpdir(),'mekiki-ledger-'));
  try{await work(join(dir,'requests.sqlite'));}finally{await rm(dir,{recursive:true,force:true});}
}
function child(script,args){
  return new Promise((resolve,reject)=>{
    const p=spawn(process.execPath,['--experimental-strip-types','--input-type=module','-e',script,...args],{stdio:['ignore','pipe','pipe']});
    let stdout='',stderr='';p.stdout.on('data',d=>stdout+=d);p.stderr.on('data',d=>stderr+=d);
    p.on('error',reject);p.on('close',code=>code===0?resolve(stdout):reject(new Error('child failed: '+stderr)));
  });
}
const moduleUrl=new URL('../src/request-ledger.mjs',import.meta.url).href;
test('explicit init, duplicate claims, state transitions and restart',()=>fixture(async path=>{
  const now=()=>START;
  assert.throws(()=>openLedger(path,{now}),{message:'LEDGER_STORAGE_ERROR'});
  initializeLedger(path,{now});assert.throws(()=>initializeLedger(path,{now}),{message:'LEDGER_STORAGE_ERROR'});
  let ledger=openLedger(path,{now});
  const first=ledger.claim(request());assert.equal(first.status,'claimed');
  assert.match(first.claimId,/^[0-9a-f]{64}$/);
  assert.deepEqual(ledger.claim(request()),{status:'duplicate',claimId:first.claimId,state:'processing'});
  assert.throws(()=>ledger.claim(request('1004',START+1000)),{message:'CLAIM_CONFLICT'});
  ledger.markPublishing(first.claimId);
  assert.throws(()=>ledger.markFailed(first.claimId),{message:'STATE_TRANSITION_INVALID'});
  ledger.close();ledger=openLedger(path,{now});
  assert.equal(ledger.claim(request()).state,'publishing');
  ledger.markAmbiguous(first.claimId);
  assert.equal(ledger.claim(request()).state,'ambiguous');
  ledger.markCompleted(first.claimId);
  assert.equal(ledger.claim(request()).state,'completed');
  assert.throws(()=>ledger.markPublishing(first.claimId),{message:'STATE_TRANSITION_INVALID'});
  const second=ledger.claim(request('1006'));ledger.markFailed(second.claimId);assert.equal(ledger.claim(request('1006')).state,'failed');
  ledger.close();assert.throws(()=>ledger.getStatus(first.claimId),{message:'LEDGER_CLOSED'});
}));
test('age, future skew, pruning and clock rollback fail closed',()=>fixture(async path=>{
  let clock=START;const now=()=>clock;
  initializeLedger(path,{now});const ledger=openLedger(path,{now});
  const first=ledger.claim(request());ledger.markCompleted(first.claimId);
  const pending=ledger.claim(request('1006'));ledger.markPublishing(pending.claimId);ledger.markAmbiguous(pending.claimId);
  assert.equal(ledger.claim(request('1007',START+FUTURE_SKEW_MS+1000)).reason,'EVENT_FUTURE');
  assert.equal(ledger.claim(request('1008',START-REPLAY_WINDOW_MS-1000)).reason,'EVENT_EXPIRED');
  clock=START+REPLAY_WINDOW_MS+1000;
  assert.equal(ledger.claim(request('1009',clock)).status,'claimed');
  assert.equal(ledger.getStatus(first.claimId),null);
  assert.equal(ledger.getStatus(pending.claimId),'ambiguous');
  assert.equal(ledger.claim(request()).reason,'EVENT_EXPIRED');
  clock=START;
  assert.throws(()=>ledger.claim(request()),{message:'CLOCK_REGRESSION'});
  ledger.close();
}));
test('cross-process concurrent claims commit only one winner; abrupt process exit preserves state',()=>fixture(async path=>{
  initializeLedger(path,{now:()=>START});
  const script=`import {openLedger} from ${JSON.stringify(moduleUrl)};
const db=openLedger(process.argv[1],{now:()=>${START}});
const result=db.claim(JSON.parse(process.argv[2]));
console.log(JSON.stringify(result));
process.exit(0);`;
  const outputs=await Promise.all([child(script,[path,JSON.stringify(request())]),child(script,[path,JSON.stringify(request())])]);
  assert.deepEqual(outputs.map(x=>JSON.parse(x).status).sort(),['claimed','duplicate']);
  const ledger=openLedger(path,{now:()=>START});assert.equal(ledger.claim(request()).state,'processing');ledger.close();
}));
test('interrupted uncommitted transaction rolls back without silent recreation',()=>fixture(async path=>{
  initializeLedger(path,{now:()=>START});
  const script=`import {DatabaseSync} from 'node:sqlite';const db=new DatabaseSync(process.argv[1]);
db.exec('BEGIN IMMEDIATE');db.prepare('INSERT INTO claims VALUES (?,?,?,?)').run('a'.repeat(64),${START},'processing',${START});
process.exit(0);`;
  await child(script,[path]);
  const ledger=openLedger(path,{now:()=>START});assert.equal(ledger.getStatus('a'.repeat(64)),null);assert.equal(ledger.claim(request()).status,'claimed');ledger.close();
}));
test('capacity fails closed, invalid storage and file permission rejected',()=>fixture(async path=>{
  initializeLedger(path,{now:()=>START});
  const db=new DatabaseSync(path);db.exec('BEGIN IMMEDIATE');
  const insert=db.prepare('INSERT INTO claims VALUES (?,?,?,?)');
  for(let i=0;i<MAX_CLAIMS;i++)insert.run(i.toString(16).padStart(64,'0'),START,'processing',START);
  db.exec('COMMIT');db.close();
  const ledger=openLedger(path,{now:()=>START});assert.deepEqual(ledger.claim(request()),{status:'rejected',reason:'LEDGER_CAPACITY'});ledger.close();
  if(process.platform!=='win32'){await chmod(path,0o644);assert.throws(()=>openLedger(path),{message:'LEDGER_PATH_INVALID'});await chmod(path,0o600);}
  const corrupt=new DatabaseSync(path);corrupt.exec('PRAGMA user_version=2');corrupt.close();
  assert.throws(()=>openLedger(path),{message:'LEDGER_INVALID'});
  await writeFile(path,'not a ledger');assert.throws(()=>openLedger(path),{message:'LEDGER_STORAGE_ERROR'});
}));
