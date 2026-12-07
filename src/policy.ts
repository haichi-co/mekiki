import policySchema from '../schemas/deployment-policy.schema.json' with { type: 'json' };

export type Disposition = 'COMMENT' | 'APPROVE' | 'REQUEST_CHANGES';
export interface AccountPolicy {
  readonly id: string;
  readonly enabled: boolean;
  readonly repositoryIds?: readonly string[];
  readonly defaultProfiles?: readonly string[];
}
export interface OperatorPolicy {
  readonly id: string;
  readonly enabled: boolean;
}
export interface DeploymentPolicy {
  readonly schemaVersion: 1;
  readonly enabled: boolean;
  readonly accounts: readonly AccountPolicy[];
  readonly operators: readonly OperatorPolicy[];
  readonly allowedDispositions?: readonly Disposition[];
}
export type PolicyErrorCode = 'POLICY_UNREADABLE' | 'POLICY_INVALID_JSON' | 'POLICY_INVALID' | 'POLICY_DUPLICATE_ID';
export class PolicyError extends Error {
  readonly code: PolicyErrorCode;
  constructor(code: PolicyErrorCode) {
    super(code);
    this.name = 'PolicyError';
    this.code = code;
  }
}

// The checked-in schema is the sole source of structural constraints.
// This intentionally supports only the vocabulary used by that schema.
interface Schema {
  type: string;
  enum?: readonly unknown[];
  pattern?: string;
  items?: Schema;
  uniqueItems?: boolean;
  properties?: Record<string, Schema>;
  required?: readonly string[];
  additionalProperties?: boolean;
}
const supported = new Set(['$schema', 'title', 'description', 'type', 'enum', 'pattern', 'items', 'uniqueItems', 'properties', 'required', 'additionalProperties']);
function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}
function equal(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((v, i) => equal(v, b[i]));
  if (record(a) && record(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(k => Object.hasOwn(b, k) && equal(a[k], b[k]));
  }
  return false;
}
function matches(value: unknown, schema: Schema): boolean {
  if (Object.keys(schema).some(key => !supported.has(key))) return false;
  if (schema.enum && !schema.enum.some(item => equal(item, value))) return false;
  switch (schema.type) {
    case 'boolean': return typeof value === 'boolean';
    case 'integer': return typeof value === 'number' && Number.isInteger(value);
    case 'string': return typeof value === 'string' && (!schema.pattern || new RegExp(schema.pattern, 'u').test(value));
    case 'array': {
      if (!Array.isArray(value) || !schema.items) return false;
      const item = schema.items;
      if (!value.every(v => matches(v, item))) return false;
      return !schema.uniqueItems || value.every((v, i) => !value.slice(0, i).some(previous => equal(previous, v)));
    }
    case 'object': {
      if (!record(value) || !schema.properties || schema.additionalProperties !== false) return false;
      const props = schema.properties;
      return (schema.required ?? []).every(k => Object.hasOwn(value, k)) &&
        Object.keys(value).every(k => Object.hasOwn(props, k) && matches(value[k], props[k]!));
    }
    default: return false;
  }
}
function distinctIds(entries: readonly { readonly id: string }[]): boolean {
  return new Set(entries.map(entry => entry.id)).size === entries.length;
}
/** Validate JSON-compatible input; never reflect private input in errors. */
export function validatePolicy(value: unknown): DeploymentPolicy {
  if (!matches(value, policySchema)) throw new PolicyError('POLICY_INVALID');
  const policy = value as DeploymentPolicy;
  if (!distinctIds(policy.accounts) || !distinctIds(policy.operators)) throw new PolicyError('POLICY_DUPLICATE_ID');
  return policy;
}

export type Admission =
  | { readonly allowed: false; readonly reason: 'POLICY_DISABLED' | 'ACCOUNT_DENIED' | 'OPERATOR_DENIED' | 'REPOSITORY_DENIED' }
  | { readonly allowed: true; readonly defaultProfiles: readonly string[]; readonly allowedDispositions: readonly Disposition[] };
/** Pure policy decision. Callers must establish verified identities and actual installation scope separately. */
export function evaluateAdmission(policy: DeploymentPolicy, target: { readonly accountId: string; readonly operatorId: string; readonly repositoryId: string }): Admission {
  if (!policy.enabled) return { allowed: false, reason: 'POLICY_DISABLED' };
  const account = policy.accounts.find(a => a.id === target.accountId);
  if (!account?.enabled) return { allowed: false, reason: 'ACCOUNT_DENIED' };
  if (!policy.operators.some(o => o.id === target.operatorId && o.enabled)) return { allowed: false, reason: 'OPERATOR_DENIED' };
  if (account.repositoryIds !== undefined && !account.repositoryIds.includes(target.repositoryId)) return { allowed: false, reason: 'REPOSITORY_DENIED' };
  return { allowed: true, defaultProfiles: [...(account.defaultProfiles ?? [])], allowedDispositions: [...(policy.allowedDispositions ?? ['COMMENT'])] };
}
