import test from 'node:test';
import assert from 'node:assert/strict';
import { STATE_LABELS, describePublishProblem, failureText, isFinal, isSuccess, publishUrl, steps } from '../src/publication.js';

const ID = '3f2b8c1e-5d4a-4b6c-9e8f-7a6b5c4d3e2f';
const status = (draft) => steps(draft).map((s) => s.status);

test('adresse de publication seulement pour un identifiant de brouillon valide', () => {
  assert.equal(publishUrl(ID), `/api/v1/sharing/drafts/${ID}/publish`);
  assert.equal(publishUrl('../admin'), null);
});

test('étapes suivies dans l’ordre du cycle', () => {
  assert.deepEqual(status({ state: 'draft' }), ['todo', 'todo', 'todo', 'todo']);
  assert.deepEqual(status({ state: 'prepared' }), ['done', 'current', 'todo', 'todo']);
  assert.deepEqual(status({ state: 'submitted' }), ['done', 'done', 'current', 'todo']);
  assert.deepEqual(status({ state: 'confirmed' }), ['done', 'done', 'done', 'current']);
  assert.deepEqual(status({ state: 'available' }), ['done', 'done', 'done', 'done']);
});

test('un échec est placé sur l’étape non atteinte, jamais affiché comme un succès', () => {
  const revert = { state: 'failed', failure: { code: 'TX_FAILED', message: 'Transaction non confirmée.', retryable: false, at_state: 'submitted' } };
  assert.deepEqual(status(revert), ['done', 'done', 'failed', 'todo']);
  assert.deepEqual(status({ state: 'failed', failure: { at_state: 'draft', message: 'x' } }), ['failed', 'todo', 'todo', 'todo']);
  assert.deepEqual(status({ state: 'unavailable', tx: { block_number: 1 } }), ['done', 'done', 'done', 'failed']);
  assert.equal(isSuccess(revert), false);
  assert.equal(isSuccess({ state: 'unavailable', tx: { block_number: 1 } }), false);
  assert.equal(isSuccess({ state: 'available', tx: { tx_hash: '0x1', block_number: 7 } }), true);
  assert.equal(failureText(revert), 'Transaction non confirmée.');
  assert.match(failureText({ state: 'failed', failure: { message: 'Annuaire injoignable.', retryable: true } }), /nouveau brouillon/);
  assert.match(failureText({ state: 'unavailable' }), /introuvable/);
  assert.equal(failureText({ state: 'available' }), null);
});

test('suivi arrêté sur les états terminaux uniquement', () => {
  for (const state of ['available', 'failed', 'unavailable']) assert.equal(isFinal(state), true, state);
  for (const state of ['draft', 'prepared', 'submitted', 'confirmed']) assert.equal(isFinal(state), false, state);
  for (const state of Object.keys(STATE_LABELS)) assert.ok(STATE_LABELS[state]);
});

test('messages d’erreur de la demande de publication', () => {
  assert.match(describePublishProblem(403), /rôle/);
  assert.match(describePublishProblem(409), /autre brouillon/);
  assert.equal(describePublishProblem(422, { detail: 'En-tête Idempotency-Key absent.' }), 'En-tête Idempotency-Key absent.');
  assert.match(describePublishProblem(500), /état réel/);
});

test('a failed or unavailable publication can be retried (US-037)', async () => {
  const { canRetry, retryLabel, retryUrl, publishUrl } = await import('../src/publication.js');
  const id = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
  assert.equal(retryUrl(id), publishUrl(id).replace('/publish', '/retry'));
  assert.equal(canRetry({ state: 'failed', failure: { code: 'TX_FAILED', at_state: 'submitted' } }), true);
  assert.equal(canRetry({ state: 'unavailable' }), true);
  assert.equal(canRetry({ state: 'available' }), false);
  assert.equal(canRetry({ state: 'submitted' }), false);
  assert.match(retryLabel({ state: 'unavailable' }), /Revérifier/);
});
