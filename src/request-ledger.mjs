import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { lstatSync, openSync, closeSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';
import { parseCommentTime } from './ingress.ts';

export const REPLAY_WINDOW_MS=7*24*60*60*1000;
export const FUTURE_SKEW_MS=5*60*1000;
export const MAX_CLAIMS=10000;
const STATES=['processing','publishing','completed','failed','ambiguous'];
const digestPattern=/^[0-9a-f]{64}$/u;
export class LedgerError extends Error {
  constructor(code){super(code);this.name='LedgerError';this.code=code;}
}
const fail=code=>{throw new LedgerError(code);};
const epoch=v=>Number.isSafeInteger(v)&&v>=0;
function timestamp(now){
  const v=now();if(!epoch(v))fail('CLOCK_INVALID');return v;
}
function privatePath(path,existing){
  if(typeof path!=='string'||!isAbsolute(path))fail('LEDGER_PATH_INVALID');
  const dir=lstatSync(dirname(path));
  if(!dir.isDirectory()||(process.platform!=='win32'&&(dir.mode&0o077)!==0))fail('LEDGER_PATH_INVALID');
  if(existing){
    const file=lstatSync(path);
    if(!file.isFile()||(process.platform!=='win32'&&(file.mode&0o077)!==0))fail('LEDGER_PATH_INVALID');
  }
}
function connect(path){
  const db=new DatabaseSync(path,{timeout:5000,allowExtension:false});
  try {db.exec('PRAGMA synchronous=FULL;');return db;}
  catch(e){try{db.close();}catch{}throw e;}
}
function cleanError(e){if(e instanceof LedgerError)throw e;fail('LEDGER_STORAGE_ERROR');}
function closeQuietly(db){try{db?.close();}catch{}}

/** Explicit provisioning only. Never call this as a fallback for missing state. */
export function initializeLedger(path,{now=Date.now}={}){
  let db;
  try{
    privatePath(path,false);
    const fd=openSync(path,'wx',0o600);closeSync(fd);
    db=connect(path);
    db.exec('PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE;');
    db.exec(`CREATE TABLE meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1),clock_ms INTEGER NOT NULL CHECK(clock_ms>=0)) STRICT;
CREATE TABLE claims(key TEXT PRIMARY KEY CHECK(length(key)=64 AND key NOT GLOB '*[^0-9a-f]*'),created_ms INTEGER NOT NULL CHECK(created_ms>=0),state TEXT NOT NULL CHECK(state IN ('processing','publishing','completed','failed','ambiguous')),updated_ms INTEGER NOT NULL CHECK(updated_ms>=0)) STRICT;
PRAGMA user_version=1;`);
    db.prepare('INSERT INTO meta VALUES (1,1,?)').run(timestamp(now));
    db.exec('COMMIT;');
    db.close();db=undefined;
  }catch(e){closeQuietly(db);cleanError(e);}
}

/** Open an existing private ledger, never create or migrate it implicitly. */
export function openLedger(path,{now=Date.now}={}){
  let db;
  try{
    privatePath(path,true);db=connect(path);
    const meta=db.prepare('SELECT singleton,version,clock_ms FROM meta').all();
    const integrity=db.prepare('PRAGMA quick_check').all();
    const version=db.prepare('PRAGMA user_version').get()?.user_version;
    const size=db.prepare('SELECT COUNT(*) AS n FROM claims').get()?.n;
    if(version!==1||meta.length!==1||meta[0].singleton!==1||meta[0].version!==1||!epoch(meta[0].clock_ms)||
      integrity.length!==1||integrity[0].quick_check!=='ok'||!epoch(size)||size>MAX_CLAIMS)fail('LEDGER_INVALID');
    for(const row of db.prepare('SELECT key,created_ms,state,updated_ms FROM claims').iterate()){
      if(!digestPattern.test(row.key)||!epoch(row.created_ms)||!epoch(row.updated_ms)||!STATES.includes(row.state)||
         row.updated_ms>meta[0].clock_ms)fail('LEDGER_INVALID');
    }
  }catch(e){closeQuietly(db);cleanError(e);}
  let closed=false;
  function transaction(work){
    if(closed)fail('LEDGER_CLOSED');
    let begun=false;
    try{
      db.exec('BEGIN IMMEDIATE;');begun=true;
      const clock=timestamp(now),last=db.prepare('SELECT clock_ms FROM meta WHERE singleton=1').get()?.clock_ms;
      if(!epoch(last))fail('LEDGER_INVALID');
      if(clock<last)fail('CLOCK_REGRESSION');
      db.prepare('UPDATE meta SET clock_ms=? WHERE singleton=1').run(clock);
      const result=work(clock);
      db.exec('COMMIT;');begun=false;return result;
    }catch(e){
      if(begun)try{db.exec('ROLLBACK;');}catch{fail('LEDGER_STORAGE_ERROR');}
      cleanError(e);
    }
  }
  function claim(request){
    const {installationId,repositoryId,commentId,replayKey,commentCreatedAt}=request??{};
    if(![installationId,repositoryId,commentId].every(v=>typeof v==='string'&&/^[1-9][0-9]*$/u.test(v))||
      replayKey!==`issue_comment:${installationId}:${repositoryId}:${commentId}`)fail('CLAIM_INVALID');
    const created=parseCommentTime(commentCreatedAt);
    if(created===undefined)fail('CLAIM_INVALID');
    const claimId=createHash('sha256').update(replayKey).digest('hex');
    return transaction(clock=>{
      if(created<clock-REPLAY_WINDOW_MS)return {status:'rejected',reason:'EVENT_EXPIRED'};
      if(created>clock+FUTURE_SKEW_MS)return {status:'rejected',reason:'EVENT_FUTURE'};
      db.prepare("DELETE FROM claims WHERE created_ms<? AND state IN ('completed','failed')").run(clock-REPLAY_WINDOW_MS);
      const existing=db.prepare('SELECT created_ms,state FROM claims WHERE key=?').get(claimId);
      if(existing){
        if(existing.created_ms!==created||!STATES.includes(existing.state))fail('CLAIM_CONFLICT');
        return {status:'duplicate',claimId,state:existing.state};
      }
      if(db.prepare('SELECT COUNT(*) AS n FROM claims').get().n>=MAX_CLAIMS)return {status:'rejected',reason:'LEDGER_CAPACITY'};
      db.prepare('INSERT INTO claims VALUES (?,?,?,?)').run(claimId,created,'processing',clock);
      return {status:'claimed',claimId,state:'processing'};
    });
  }
  function checkedId(claimId){if(typeof claimId!=='string'||!digestPattern.test(claimId))fail('CLAIM_INVALID');return claimId;}
  function transition(claimId,from,to){
    checkedId(claimId);
    return transaction(clock=>{
      const row=db.prepare('SELECT created_ms,state FROM claims WHERE key=?').get(claimId);
      if(!row||!from.includes(row.state))fail('STATE_TRANSITION_INVALID');
      if(to==='publishing'&&row.created_ms<clock-REPLAY_WINDOW_MS)fail('EVENT_EXPIRED');
      const changed=db.prepare('UPDATE claims SET state=?,updated_ms=? WHERE key=? AND state=?').run(to,clock,claimId,row.state);
      if(changed.changes!==1)fail('STATE_TRANSITION_INVALID');
      return {claimId,state:to};
    });
  }
  return Object.freeze({
    claim,
    markPublishing:id=>transition(id,['processing'],'publishing'),
    markFailed:id=>transition(id,['processing'],'failed'),
    markAmbiguous:id=>transition(id,['publishing'],'ambiguous'),
    // Caller must independently reconcile a publishing/ambiguous result before marking completed.
    markCompleted:id=>transition(id,['processing','publishing','ambiguous'],'completed'),
    getStatus(claimId){
      checkedId(claimId);if(closed)fail('LEDGER_CLOSED');
      try{return db.prepare('SELECT state FROM claims WHERE key=?').get(claimId)?.state??null;}catch(e){cleanError(e);}
    },
    close(){
      if(closed)return;closed=true;try{db.close();}catch(e){cleanError(e);}
    }
  });
}
