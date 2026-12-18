import test from 'node:test';
import assert from 'node:assert/strict';
import { assessmentConfirmed, assessmentError, assessmentLabel, assessmentPending, assessmentRequest, ownAssessmentUrl } from '../src/assessment.js';
const operation = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const body = { publication_id: '0x' + '12'.repeat(32), version: 1, verdict: 'doubtful', confidence: 0,
  justification: '  Observation synthétique encore indéterminée.  ' };
test('unknown, pending and reverted tasks never look confirmed', () => {
  for (const state of ['preparing', 'pending', 'submitted', 'reverted', 'failed']) {
    assert.equal(assessmentConfirmed({ state }), false);
    assert.notEqual(assessmentLabel({ state }), 'Avis confirmé');
  }
  assert.equal(assessmentConfirmed({ state: 'confirmed' }), false);
  assert.equal(assessmentPending({ state: 'confirmed' }), true);
  assert.equal(assessmentLabel({ state: 'confirmed' }), 'Confirmation à vérifier');
  assert.equal(assessmentConfirmed({ state: 'confirmed', tx: { tx_hash: '0xabc', block_number: 12, confirmed_at: '2026-12-18T12:00:00Z' } }), true);
});
test('validation refuses blank justifications, unsupported verdicts and invalid confidence', () => {
  assert.equal(assessmentError(body), null);
  for (const mutation of [{ justification: '' }, { justification: ' '.repeat(50) }, { verdict: 'certain' },
    { confidence: '' }, { confidence: true }, { confidence: 101 }, { confidence: -1 }, { version: 0 }])
    assert.ok(assessmentError({ ...body, ...mutation }));
});
test('retry uses the same key and bounded body with trimmed justification', () => {
  const first = assessmentRequest(operation, body);
  assert.deepEqual(first, assessmentRequest(operation, body));
  assert.equal(first.headers['Idempotency-Key'], operation);
  assert.equal(JSON.parse(first.body).justification, body.justification.trim());
  assert.throws(() => assessmentRequest('bad', body));
  assert.ok(ownAssessmentUrl(body.publication_id, 1).endsWith('&version=1'));
  assert.throws(() => ownAssessmentUrl('../', 1));
});
