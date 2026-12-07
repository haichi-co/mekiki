import { evaluateAdmission } from './policy.ts';
import type { DeploymentPolicy, Disposition } from './policy.ts';

export interface ReviewRequest {
  readonly installationId: string;
  readonly accountId: string;
  readonly repositoryId: string;
  readonly repository: string;
  readonly operatorId: string;
  readonly pullRequest: number;
  readonly commentId: string;
  readonly commentCreatedAt: string;
  readonly replayKey: string;
  readonly requestedProfiles: readonly string[];
  readonly defaultProfiles: readonly string[];
  readonly allowedDispositions: readonly Disposition[];
}
export type IngressResult =
  | { readonly status: 'ignored' | 'denied'; readonly reason: string }
  | { readonly status: 'accepted'; readonly request: ReviewRequest };

function object(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}
function positive(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
function id(value: unknown): string | undefined { return positive(value) ? String(value) : undefined; }
/** GitHub comment creation time: canonical, signed, UTC, second precision. */
export function parseCommentTime(value: unknown): number | undefined {
  if(typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(value)) return undefined;
  const ms=Date.parse(value);
  return Number.isSafeInteger(ms) && ms>=0 && new Date(ms).toISOString().replace('.000Z','Z')===value ? ms : undefined;
}
const ignored = (reason: string): IngressResult => ({status:'ignored',reason});
const denied = (reason: string): IngressResult => ({status:'denied',reason});

function profiles(body: unknown): string[] | undefined {
  if (typeof body !== 'string' || body.length > 527) return undefined;
  if (body === '/review') return [];
  const parts = body.split(' ');
  if (parts.shift() !== '/review' || parts.length < 1 || parts.length > 8) return undefined;
  if (parts.some(p => p.length > 64 || !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/u.test(p))) return undefined;
  return new Set(parts).size === parts.length ? parts : undefined;
}

/** Internal parsing boundary: only call with authenticated and decoded webhook bytes. */
export function parseAuthenticatedComment(event: string, value: unknown, policy: DeploymentPolicy): IngressResult {
  if (event !== 'issue_comment') return ignored('EVENT_IGNORED');
  const payload = object(value);
  if (!payload) return denied('PAYLOAD_INVALID');
  if (payload.action !== 'created') return ignored('ACTION_IGNORED');
  const issue = object(payload.issue);
  if (!issue || !object(issue.pull_request)) return ignored('NOT_PULL_REQUEST');
  const comment = object(payload.comment);
  const sender = object(payload.sender);
  const author = object(comment?.user);
  if (!comment || !sender || !author) return denied('PAYLOAD_INVALID');
  if (sender.type !== 'User' || author.type !== 'User') return ignored('NON_USER');
  const requestedProfiles = profiles(comment.body);
  if (!requestedProfiles) return ignored('COMMAND_IGNORED');
  const repo = object(payload.repository);
  const owner = object(repo?.owner);
  const installation = object(payload.installation);
  const installationId = id(installation?.id), accountId = id(owner?.id),
    repositoryId = id(repo?.id), operatorId = id(sender.id), authorId = id(author.id), commentId = id(comment.id);
  const repository = repo?.full_name;
  const commentCreatedAt = comment.created_at;
  if (!installationId || !accountId || !repositoryId || !operatorId || !authorId || !commentId ||
      typeof commentCreatedAt !== 'string' || parseCommentTime(commentCreatedAt) === undefined ||
      !positive(issue.number) || typeof repository !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/u.test(repository) ||
      repository.split('/')[1] === '.' || repository.split('/')[1] === '..' ||
      typeof owner?.login !== 'string' || repository.split('/')[0]?.toLowerCase() !== owner.login.toLowerCase() ||
      operatorId !== authorId) return denied('PAYLOAD_INVALID');
  const admission = evaluateAdmission(policy,{accountId,operatorId,repositoryId});
  if (!admission.allowed) return denied(admission.reason);
  return {status:'accepted',request:{
    installationId, accountId, repositoryId, repository, operatorId, pullRequest:issue.number,
    commentId, commentCreatedAt, replayKey:`issue_comment:${installationId}:${repositoryId}:${commentId}`,
    requestedProfiles, defaultProfiles:admission.defaultProfiles, allowedDispositions:admission.allowedDispositions
  }};
}
