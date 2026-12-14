import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canImport, canPreview, describeImportProblem, describeReceptionProblem, importRequest, importUrl, previewUrl,
  receptionRequest, REJECTION_TEXT, comparisonUrl, attributeSummary,
} from '../src/reception.js';

const OP = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const PUB = '0x' + '4'.repeat(64);

test('reception request carries only the reference and an idempotency key', () => {
  const req = receptionRequest(OP, PUB, 2);
  assert.deepEqual(JSON.parse(req.body), { publication_id: PUB, version: 2 });
  assert.equal(req.headers['Idempotency-Key'], OP);
  assert.throws(() => receptionRequest('x', PUB, 1));
  assert.throws(() => receptionRequest(OP, 'x', 1));
});

test('update agreement names the reviewed imported version and keeps the idempotency key', () => {
  const previous = '9a1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
  const request = importRequest(OP, previous);
  assert.equal(request.headers['Idempotency-Key'], OP);
  assert.deepEqual(JSON.parse(request.body), { accept_update: true, previous_import_id: previous });
  assert.equal(importRequest(OP).body, undefined);
  assert.match(comparisonUrl(OP), /\/comparison$/);
  assert.throws(() => comparisonUrl('../x'));
  assert.throws(() => importRequest(OP, 'bad'));
});

test('comparison describes IDS, category and comment changes as well as IOC values', () => {
  const text = attributeSummary({ type: 'domain', value: 'example.org', category: 'Network activity', to_ids: false, comment: 'revised' });
  assert.match(text, /IDS non/);
  assert.match(text, /Network activity/);
  assert.match(text, /revised/);
});

test('content is previewable only after a successful verification', () => {
  assert.equal(canPreview({ state: 'verified', verification: { match: true } }), true);
  assert.equal(canPreview({ state: 'verified', verification: { match: false } }), false);
  assert.equal(canPreview({ state: 'rejected', verification: { match: true } }), false);
  assert.equal(canPreview({ state: 'fetched' }), false);
  assert.match(previewUrl(OP), /\/preview$/);
  assert.throws(() => previewUrl('../x'));
});

test('rejections and producer errors are explained', () => {
  assert.match(REJECTION_TEXT.HASH_MISMATCH, /altéré/);
  assert.match(describeReceptionProblem(503, 'PRODUCER_UNAVAILABLE'), /Producteur injoignable/);
  assert.match(describeReceptionProblem(404, 'NOT_FOUND'), /preuve/);
});

test('import is offered only for a verified reception', () => {
  assert.equal(canImport({ state: 'verified', verification: { match: true } }), true);
  assert.equal(canImport({ state: 'imported', verification: { match: true } }), false);
  assert.equal(canImport({ state: 'rejected' }), false);
  assert.match(importUrl(OP), /\/import$/);
  assert.equal(importRequest(OP).headers['Idempotency-Key'], OP);
  assert.match(describeImportProblem(503, 'MISP_UNREACHABLE'), /rien n’a été importé/);
});
