import { createPrivateKey, sign } from 'node:crypto';
import { evaluateAdmission } from './policy.ts';

const ORIGIN = 'https://api.github.com';
const API_VERSION = '2026-03-10';
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const READ = Object.freeze({metadata:'read',contents:'read',pull_requests:'read',issues:'read',checks:'read'});
const WRITE = Object.freeze({metadata:'read',pull_requests:'write'});
const INSTALLATION = Object.freeze({...READ,pull_requests:'write'});

export class GitHubAuthError extends Error {
  constructor(code) { super(code); this.name='GitHubAuthError'; this.code=code; }
}
const fail = code => { throw new GitHubAuthError(code); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const id = value => Number.isSafeInteger(value) && value > 0 ? String(value) : undefined;
const numberId = value => typeof value === 'string' && id(Number(value)) === value ? Number(value) : fail('IDENTITY_INVALID');
const exactPermissions = (actual, expected) => object(actual) &&
  Object.keys(actual).length === Object.keys(expected).length &&
  Object.entries(expected).every(([key,value]) => Object.hasOwn(actual,key) && actual[key] === value);
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

export function createAppJwt(appId, pem, nowMs = Date.now()) {
  numberId(appId);
  if (!Number.isSafeInteger(nowMs) || nowMs < 60000) fail('CLOCK_INVALID');
  const now = Math.floor(nowMs/1000);
  try {
    const key = createPrivateKey(pem);
    if (key.asymmetricKeyType !== 'rsa') fail('APP_KEY_INVALID');
    const unsigned = encode({alg:'RS256',typ:'JWT'})+'.'+encode({iat:now-60,exp:now+540,iss:appId});
    return unsigned+'.'+sign('RSA-SHA256',Buffer.from(unsigned),key).toString('base64url');
  } catch { fail('APP_KEY_INVALID'); }
}

async function boundedJson(response) {
  const reader = response.body?.getReader();
  if (!reader) fail('RESPONSE_INVALID');
  try {
    let count=0;
    const chunks=[];
    for (;;) {
      const {done,value}=await reader.read();
      if(done) break;
      count+=value.byteLength;
      if(count>MAX_RESPONSE_BYTES) { await reader.cancel(); fail('RESPONSE_TOO_LARGE'); }
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
  } catch (e) {
    if(e instanceof GitHubAuthError) throw e;
    fail('RESPONSE_INVALID');
  } finally { reader.releaseLock(); }
}
function targetOf(request) {
  if (!object(request)) fail('IDENTITY_INVALID');
  const {installationId,accountId,repositoryId,operatorId,repository,pullRequest}=request;
  for (const value of [installationId,accountId,repositoryId,operatorId]) numberId(value);
  if (typeof repository!=='string' || !/^[A-Za-z0-9][A-Za-z0-9-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/u.test(repository) ||
      ['.','..'].includes(repository.split('/')[1]) || !id(pullRequest)) fail('IDENTITY_INVALID');
  const [owner,name]=repository.split('/');
  return {installationId,accountId,repositoryId,operatorId,repository,pullRequest,owner,repoPath:'/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(name)};
}
function repositoryMatches(repo,t) {
  return object(repo) && id(repo.id)===t.repositoryId && id(repo.owner?.id)===t.accountId &&
    typeof repo.full_name==='string' && repo.full_name.toLowerCase()===t.repository.toLowerCase() &&
    repo.archived===false && repo.disabled===false;
}
function installationMatches(installation,t,appId) {
  return object(installation) && id(installation.id)===t.installationId && id(installation.app_id)===appId &&
    id(installation.account?.id)===t.accountId && id(installation.target_id)===t.accountId &&
    typeof installation.account?.login==='string' && installation.account.login.toLowerCase()===t.owner.toLowerCase() &&
    ['User','Organization'].includes(installation.target_type) &&
    installation.suspended_at===null && ['all','selected'].includes(installation.repository_selection) &&
    exactPermissions(installation.permissions,INSTALLATION);
}
const page = value => Number.isSafeInteger(value) && value>0 && value<=100 ? value : fail('INPUT_INVALID');
const sha = value => typeof value==='string' && /^[0-9a-f]{40}$/u.test(value) ? value : fail('INPUT_INVALID');
function contentPath(value) {
  if(typeof value!=='string' || !value || value.length>1024 || /[\\\u0000-\u001f]/u.test(value)) fail('INPUT_INVALID');
  const parts=value.split('/');
  if(parts.some(part=>!part || part==='.' || part==='..')) fail('INPUT_INVALID');
  return parts.map(encodeURIComponent).join('/');
}

/**
 * Trusted host boundary. The injected fetch/clock are for tests or trusted deployment,
 * never supplied by a review request or inference worker. No token is returned.
 */
export function createGitHubAppClient({appId, privateKey, fetchImpl=globalThis.fetch, now=Date.now}) {
  numberId(appId);
  async function api(method,path,credential,expected,body) {
    let response;
    try {
      response=await fetchImpl(ORIGIN+path,{
        method,redirect:'error',signal:AbortSignal.timeout(15000),
        headers:{Accept:'application/vnd.github+json',Authorization:'Bearer '+credential,
          'X-GitHub-Api-Version':API_VERSION,'Content-Type':'application/json'},
        ...(body===undefined?{}:{body:JSON.stringify(body)})
      });
    } catch { fail('GITHUB_TRANSPORT_FAILED'); }
    if(response.status!==expected || response.redirected) {
      // Do not expose server bodies, URLs, credentials or private repository names.
      try { await response.body?.cancel(); } catch {}
      fail('GITHUB_STATUS_'+response.status);
    }
    if(expected===204) return undefined;
    return boundedJson(response);
  }
  async function withAccess(kind,request,policy,work) {
    const t=targetOf(request);
    const admission=evaluateAdmission(policy,t);
    if(!admission.allowed || (kind==='write' && admission.allowedDispositions.length===0)) fail('ADMISSION_DENIED');
    const allowed=new Set(admission.allowedDispositions);
    const jwt=createAppJwt(appId,privateKey,now());
    const installation=await api('GET',t.repoPath+'/installation',jwt,200);
    if(!installationMatches(installation,t,appId)) fail('INSTALLATION_MISMATCH');
    const permissions=kind==='read'?READ:WRITE;
    const grant=await api('POST','/app/installations/'+t.installationId+'/access_tokens',jwt,201,
      {repository_ids:[numberId(t.repositoryId)],permissions});
    const token=grant?.token;
    if(typeof token!=='string' || !token) fail('TOKEN_INVALID');
    let active=true;
    try {
      const expiry=typeof grant.expires_at==='string'?Date.parse(grant.expires_at):NaN;
      const current=now();
      if(!Number.isFinite(expiry) || expiry<=current || expiry>current+3660000 ||
          !exactPermissions(grant.permissions,permissions)) fail('TOKEN_SCOPE_INVALID');
      if(grant.repositories!==undefined && (!Array.isArray(grant.repositories) || grant.repositories.length!==1 ||
          id(grant.repositories[0]?.id)!==t.repositoryId)) fail('TOKEN_SCOPE_INVALID');
      const inventory=await api('GET','/installation/repositories?per_page=2',token,200);
      if(inventory?.total_count!==1 || !Array.isArray(inventory.repositories) ||
          inventory.repositories.length!==1 || !repositoryMatches(inventory.repositories[0],t)) fail('TOKEN_SCOPE_INVALID');
      const pr=t.repoPath+'/pulls/'+t.pullRequest;
      const call=(method,path,status,body)=>{
        if(!active || now()>=expiry) fail('TOKEN_INACTIVE');
        return api(method,path,token,status,body);
      };
      const common={getPullRequest:()=>call('GET',pr,200)};
      const client=kind==='read'?{
        ...common,
        listFiles:(p=1)=>call('GET',pr+'/files?per_page=100&page='+page(p),200),
        getContent:(path,ref)=>call('GET',t.repoPath+'/contents/'+contentPath(path)+'?ref='+sha(ref),200),
        getIssue:(n)=>call('GET',t.repoPath+'/issues/'+numberId(String(n)),200),
        listCheckRuns:(ref,p=1)=>call('GET',t.repoPath+'/commits/'+sha(ref)+'/check-runs?per_page=100&page='+page(p),200)
      }:{
        ...common,
        listReviews:(p=1)=>call('GET',pr+'/reviews?per_page=100&page='+page(p),200),
        createReview:(review)=>{
          if(!object(review) || !allowed.has(review.event) ||
             Object.keys(review).some(k=>!['event','commit_id','body','comments'].includes(k)) ||
             typeof review.body!=='string' || (review.comments!==undefined && !Array.isArray(review.comments))) fail('REVIEW_NOT_ALLOWED');
          sha(review.commit_id);
          return call('POST',pr+'/reviews',200,review);
        }
      };
      return await work(Object.freeze(client));
    } finally {
      active=false;
      // Revoke even if the scope proof or callback fails. A failed cleanup is
      // explicit, never a reason to retry an ambiguous review mutation.
      try { await api('DELETE','/installation/token',token,204); }
      catch { fail('TOKEN_REVOKE_FAILED'); }
    }
  }
  return Object.freeze({
    withReadAccess:(request,policy,work)=>withAccess('read',request,policy,work),
    withReviewAccess:(request,policy,work)=>withAccess('write',request,policy,work)
  });
}
