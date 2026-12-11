import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  WITHDRAWAL_STATES, canRetry, describeWithdrawProblem, latestVersion, normalizeReason, reasonError, withdrawUrl,
  withdrawalUrl,
} from '../src/withdrawal.js';

const PUB = `0x${'ab'.repeat(32)}`;

test('URLs de retrait : identifiant et version validés, sinon aucune requête', () => {
  assert.equal(withdrawUrl(PUB, 2), `/api/v1/sharing/publications/${PUB}/versions/2/withdraw`);
  assert.equal(withdrawUrl(PUB, 0), null);
  assert.equal(withdrawUrl('0x12', 1), null);
  assert.equal(withdrawalUrl(PUB), `/api/v1/sharing/publications/${PUB}/withdrawal`);
  assert.equal(withdrawalUrl('x'), null);
});

test('dernière version publiée citée (le registre retire la publication entière)', () => {
  assert.equal(latestVersion([{ kind: 'published', version: 1 }, { kind: 'assessed', version: 3 },
    { kind: 'published', version: 2 }]), 2);
  assert.equal(latestVersion([]), null);
  assert.equal(latestVersion(undefined), null);
});

test('motif obligatoire et borné, normalisé comme le service', () => {
  assert.equal(normalizeReason('  a\n\tb  '), 'a b');
  assert.match(reasonError(' x '), /motif/);
  assert.match(reasonError('a'.repeat(281)), /trop long/);
  assert.equal(reasonError('IOC obsolètes'), null);
});

test('seul un reçu confirmé affiche la publication comme retirée', () => {
  assert.equal(Object.entries(WITHDRAWAL_STATES).filter(([, s]) => s.tone === 'up').map(([k]) => k).join(), 'confirmed');
  assert.match(WITHDRAWAL_STATES.reverted.label, /reste active/);
  assert.equal(canRetry(null), true);
  assert.equal(canRetry({ state: 'submitted' }), false);
  assert.equal(canRetry({ state: 'confirmed' }), false);
  assert.equal(canRetry({ state: 'failed' }), true);
});

test('erreurs expliquées sans détail technique', () => {
  assert.match(describeWithdrawProblem(403, 'ACCESS_DENIED'), /autrice/);
  assert.match(describeWithdrawProblem(403, 'ORG_NOT_ACTIVE'), /suspendue/);
  assert.match(describeWithdrawProblem(409, 'CONFLICT'), /déjà/);
  assert.match(describeWithdrawProblem(503), /rien n’a été envoyé/);
});
