import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ACCESS_STATES, accessPending, accessRequest, describeAccessProblem, publishedVersions, recipientError, recipientsUrl, sameRecipients,
} from '../src/recipientAccess.js';

const PUB = `0x${'ab'.repeat(32)}`;
const B = `0x${'bb'.repeat(32)}`;
const C = `0x${'cc'.repeat(32)}`;
const OP = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

test('publication et version valides avant toute requête', () => {
  assert.equal(recipientsUrl(PUB, 2), `/api/v1/sharing/publications/${PUB}/versions/2/recipients`);
  for (const version of [0, -1, 65536, 1.5, '1/path']) assert.equal(recipientsUrl(PUB, version), null);
  assert.equal(recipientsUrl('0x12', 1), null);
  assert.deepEqual(publishedVersions([{ kind: 'published', version: 2 }, { kind: 'assessed', version: 3 },
    { kind: 'published', version: 1 }, { kind: 'published', version: 2 }]), [1, 2]);
});

test('liste bornée, sans doublon, et retrait complet expliqué', () => {
  assert.match(recipientError([]), /retirez la publication/);
  for (const list of [null, [B, B], ['0x12'], [null], Array(33).fill(B)]) assert.ok(recipientError(list));
  assert.equal(recipientError([B, C]), null);
});

test('reprise conserve la clé et le corps canonique sans modifier la sélection', () => {
  const choice = [C, B];
  const request = accessRequest(OP, choice);
  assert.equal(request.method, 'PUT');
  assert.equal(request.headers['Idempotency-Key'], OP);
  assert.deepEqual(JSON.parse(request.body), { recipients: [B, C] });
  assert.deepEqual(choice, [C, B]);
  assert.deepEqual(accessRequest(OP, [B, C]), request);
  assert.equal(accessRequest('bad-key', [B]), null);
});

test('le choix actuel ne soumet aucune modification et son ordre ne compte pas', () => {
  assert.equal(sameRecipients([C, B], [B, C]), true);
  assert.equal(sameRecipients([B], [B, C]), false);
  assert.equal(sameRecipients(null, [B]), false);
});

test('succès uniquement après confirmation, modification concurrente bloquée', () => {
  assert.deepEqual(Object.entries(ACCESS_STATES).filter(([, s]) => s.tone === 'up').map(([key]) => key), ['confirmed']);
  assert.equal(accessPending({ state: 'submitted' }), true);
  assert.equal(accessPending({ state: 'pending' }), true);
  assert.equal(accessPending({ state: 'unknown' }), true);
  assert.equal(accessPending({ state: 'reverted' }), false);
  assert.equal(accessPending(null), false);
});

test('refus et préparation impossible expliqués', () => {
  assert.match(describeAccessProblem(403), /producteur/);
  assert.match(describeAccessProblem(410), /aucun droit envoyé/);
  assert.match(describeAccessProblem(409), /Actualisez/);
});
