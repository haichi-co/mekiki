import {createHash} from 'node:crypto';
import {readdir, open, realpath} from 'node:fs/promises';
import {constants} from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const bundled = fileURLToPath(new URL('../profiles/', import.meta.url));
const ID = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
const validId = id => typeof id === 'string' && id.length <= 64 && ID.test(id);
const MAX_FILES = 64, MAX_BYTES = 16384, MAX_DEPTH = 64;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function readFileBounded(filename) {
  const handle = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error('Invalid or oversized profile file');
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    const {bytesRead} = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > MAX_BYTES) throw new Error('Oversized profile file');
    const bytes = buffer.subarray(0, bytesRead);
    const content = new TextDecoder('utf-8', {fatal:true}).decode(bytes);
    return {content, sha256:digest(bytes)};
  } finally { await handle.close(); }
}

function parseProfile(file) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(file.content);
  if (!match || !match[2].trim()) throw new Error('Invalid profile frontmatter or body');
  const fields = Object.create(null);
  for (const line of match[1].split(/\r?\n/)) {
    const entry = /^(id|version|description|extends): (.+)$/.exec(line);
    if (!entry || Object.hasOwn(fields, entry[1])) throw new Error('Invalid profile metadata');
    fields[entry[1]] = entry[2];
  }
  if (!validId(fields.id) || !/^[1-9][0-9]*$/.test(fields.version || '') || !Number.isSafeInteger(Number(fields.version))) throw new Error('Invalid profile id or version');
  if (fields.description && /[\[\]{}#"']/.test(fields.description)) throw new Error('Invalid description');
  let dependencies = [];
  if (fields.extends !== undefined) {
    if (!/^\[(?:[a-z0-9-]+(?:, [a-z0-9-]+)*)?\]$/.test(fields.extends)) throw new Error('Invalid extends list');
    dependencies = fields.extends.slice(1,-1) ? fields.extends.slice(1,-1).split(', ') : [];
    if (dependencies.some(id => !validId(id)) || new Set(dependencies).size !== dependencies.length) throw new Error('Invalid extends list');
  }
  return {id:fields.id, version:Number(fields.version), ...(fields.description ? {description:fields.description} : {}), extends:dependencies, body:match[2], sha256:file.sha256};
}

/** Host supplies the trusted directory; profile names never become filesystem paths. */
export async function resolveReviewProfiles({trustedDirectory, defaults = [], requested = []} = {}) {
  if (!Array.isArray(defaults) || !Array.isArray(requested) || defaults.length + requested.length > MAX_FILES || [...defaults,...requested].some(id => !validId(id))) throw new Error('Invalid selection');
  const base = await readFileBounded(path.join(bundled,'base.md'));
  const profiles = new Map();
  let count = 0;
  for (const directory of [bundled, ...(trustedDirectory === undefined ? [] : [await realpath(trustedDirectory)])]) {
    const entries = await readdir(directory, {withFileTypes:true});
    for (const entry of entries.sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
      if (!entry.name.endsWith('.md') || (directory === bundled && entry.name === 'base.md')) continue;
      if (++count > MAX_FILES || !entry.isFile() || entry.isSymbolicLink()) throw new Error('Invalid profile directory');
      const profile = parseProfile(await readFileBounded(path.join(directory,entry.name)));
      if (profiles.has(profile.id)) throw new Error('Duplicate profile id');
      profiles.set(profile.id,profile);
    }
  }
  const result = [], visited = new Set(), active = new Set();
  function visit(id, depth) {
    if (visited.has(id)) return;
    if (active.has(id) || depth > MAX_DEPTH) throw new Error('Profile dependency cycle or depth exceeded');
    const profile = profiles.get(id);
    if (!profile) throw new Error('Unknown profile or dependency');
    active.add(id);
    for (const dependency of profile.extends) visit(dependency,depth+1);
    active.delete(id); visited.add(id); result.push(profile);
  }
  // Validate all definitions, including unused ones, before composing the selection.
  for (const id of profiles.keys()) visit(id,1);
  visited.clear(); result.length = 0;
  for (const id of [...defaults,...requested]) visit(id,1);
  return {base:{version:1, body:base.content, sha256:base.sha256}, profiles:result};
}
