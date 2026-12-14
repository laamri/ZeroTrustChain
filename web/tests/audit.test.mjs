import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AUDIT_PATH, auditUrl, auditProblem, OUTCOME_LABELS } from '../src/audit.js';

test('audit query supports pagination and filters, with no tenant override', () => {
  const url = new URL(auditUrl({ action: 'publishDraft', outcome: 'denied', before: 45, org_id: 'other' }), 'https://app.test');
  assert.equal(url.pathname, AUDIT_PATH);
  assert.equal(url.searchParams.get('before'), '45');
  assert.equal(url.searchParams.get('action'), 'publishDraft');
  assert.equal(url.searchParams.get('outcome'), 'denied');
  assert.equal(url.searchParams.has('org_id'), false);
  assert.equal(auditUrl().includes('before'), false);
});

test('unknown, accepted and HTTP success do not claim chain confirmation', () => {
  assert.match(OUTCOME_LABELS.started, /inconnu/);
  assert.match(OUTCOME_LABELS.accepted, /en cours/);
  assert.equal(OUTCOME_LABELS.succeeded, 'Requête réussie');
  assert.match(auditProblem(403), /administrateurs/);
  assert.match(auditProblem(422), /UUID/);
});
