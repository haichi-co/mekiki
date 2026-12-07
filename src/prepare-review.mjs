import {handleWebhook} from './webhook.mjs';
import {acquireEvidence} from './evidence.mjs';

/**
 * Trusted host operation; caller owns a currently validated fresh policy, secret,
 * open durable ledger and scoped App client. No inference or publication here.
 */
export async function prepareReview({raw,signature,event,secret,policy,ledger,appClient}){
  let ingress;
  try {ingress=handleWebhook({raw,signature,event,secret,policy});}
  catch {return {status:'failed',reason:'INGRESS_FAILED'};}
  if(ingress.status!=='accepted')return ingress;
  const request=ingress.request;
  let claim;
  try {claim=ledger.claim(request);}
  catch {return {status:'failed',reason:'CLAIM_FAILED'};}
  if(claim.status==='duplicate')return {status:'ignored',reason:'DUPLICATE_REQUEST'};
  if(claim.status==='rejected')return {status:'denied',reason:claim.reason};
  if(claim.status!=='claimed')return {status:'failed',reason:'CLAIM_FAILED'};
  try{
    const evidence=await appClient.withReadAccess(request,policy,api=>acquireEvidence(api,request));
    return {status:'prepared',claimId:claim.claimId,request,evidence};
  }catch{
    try{ledger.markFailed(claim.claimId);}
    catch{return {status:'failed',reason:'PREPARATION_STATE_FAILED'};}
    return {status:'failed',reason:'PREPARATION_FAILED'};
  }
}
