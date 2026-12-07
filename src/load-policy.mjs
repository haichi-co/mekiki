import { readFile } from 'node:fs/promises';
import { PolicyError, validatePolicy } from './policy.ts';

// The small filesystem boundary needs no Node type dependency.
export async function loadPolicy(path) {
  let raw;
  try { raw = await readFile(path, 'utf8'); }
  catch { throw new PolicyError('POLICY_UNREADABLE'); }
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch { throw new PolicyError('POLICY_INVALID_JSON'); }
  return validatePolicy(parsed);
}
