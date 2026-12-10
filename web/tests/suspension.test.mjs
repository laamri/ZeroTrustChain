import assert from 'node:assert/strict';
import { test } from 'node:test';
import { needsFollowUp, statusUrl, suspensionRequest, SUSPENSION_STATES } from '../src/suspension.js';

const ORG = '0x' + 'e'.repeat(64);
const KEY = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

test('suspension needs a reason and targets one organisation', () => {
  assert.equal(suspensionRequest(KEY, '   '), null);
  assert.equal(suspensionRequest(KEY, 'x'.repeat(501)), null);
  const req = suspensionRequest(KEY, ' Manquement à la charte ');
  assert.deepEqual(JSON.parse(req.body), { status: 'suspended', reason: 'Manquement à la charte' });
  assert.equal(req.headers['Idempotency-Key'], KEY);
  assert.equal(statusUrl(ORG), `/api/v1/admin/organizations/${ORG}/status`);
  assert.throws(() => statusUrl('../x'));
});

test('a decision is followed until it is effective or failed', () => {
  assert.equal(needsFollowUp({ state: 'submitted' }), true);
  assert.equal(needsFollowUp({ state: 'unknown' }), true);
  assert.equal(needsFollowUp({ state: 'effective' }), false);
  assert.equal(needsFollowUp({ state: 'failed' }), false);
  assert.match(SUSPENSION_STATES.failed, /inchangé/);
});
