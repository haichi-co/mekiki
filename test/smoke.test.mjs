import assert from 'node:assert/strict';
import { test } from 'node:test';
import { baseline } from '../src/baseline.ts';

test('loads native TypeScript as ESM without transpilation', () => {
  assert.equal(baseline, 'mekiki');
});
