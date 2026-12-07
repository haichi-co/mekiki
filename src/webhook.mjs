import { createHmac, timingSafeEqual } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { parseAuthenticatedComment } from './ingress.ts';

export const MAX_WEBHOOK_BYTES = 1024 * 1024;
const denied = reason => ({status:'denied',reason});

/** Raw bytes only; authenticate before decoding or parsing. No network effects. */
export function handleWebhook({raw, signature, event, secret, policy}) {
  if (!(raw instanceof Uint8Array) || raw.byteLength > MAX_WEBHOOK_BYTES) return denied('BODY_INVALID');
  if (typeof secret !== 'string' || !secret || typeof signature !== 'string' ||
      !/^sha256=[0-9a-f]{64}$/.test(signature)) return denied('SIGNATURE_INVALID');
  const expected = createHmac('sha256', secret).update(raw).digest();
  const actual = Buffer.from(signature.slice(7), 'hex');
  if (!timingSafeEqual(expected, actual)) return denied('SIGNATURE_INVALID');
  let payload;
  try { payload = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(raw)); }
  catch { return denied('BODY_INVALID'); }
  return parseAuthenticatedComment(event, payload, policy);
}
