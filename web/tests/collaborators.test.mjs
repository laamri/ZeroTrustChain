// US-016 : collaborateurs, lien d'activation et messages.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ASSIGNABLE_ROLES, activationLink, canReinvite, describeActivationProblem, describeUsersProblem, readActivationToken,
  usernameError,
} from '../src/collaborators.js';

const TOKEN = 'A'.repeat(20) + '_-' + 'b'.repeat(21);

test('le coordinateur n’est jamais proposé', () => {
  assert.deepEqual(ASSIGNABLE_ROLES.map((r) => r.value), ['reader', 'contributor', 'org_admin']);
});

test('le lien porte le jeton dans le fragment, relu tel quel', () => {
  const link = activationLink('https://org-a.localhost:5173', TOKEN);
  assert.equal(link, `https://org-a.localhost:5173/#activation=${TOKEN}`);
  const url = new URL(link);
  assert.equal(url.search, '');
  assert.equal(readActivationToken(url.hash), TOKEN);
});

test('fragment absent ou mal formé ignoré', () => {
  assert.equal(readActivationToken(''), null);
  assert.equal(readActivationToken('#activation=court'), null);
  assert.equal(readActivationToken(`#autre=${TOKEN}`), null);
  assert.equal(readActivationToken(`#activation=${TOKEN}&x=1`), null);
});

test('identifiant contrôlé comme côté serveur', () => {
  assert.equal(usernameError(' Alice.Martin '), null);
  assert.ok(usernameError('ab'));
  assert.ok(usernameError('nom avec espace'));
  assert.ok(usernameError('-tiret'));
});

test('renvoi d’invitation proposé hors comptes actifs', () => {
  assert.equal(canReinvite({ status: 'active' }), false);
  assert.equal(canReinvite({ status: 'invitation_expired' }), true);
});

test('messages', () => {
  assert.match(describeActivationProblem(401), /nouvelle invitation/);
  assert.match(describeActivationProblem(429, null, '120'), /2 min/);
  assert.equal(describeUsersProblem(409, { code: 'CONFLICT', detail: 'Compte jamais activé.' }), 'Compte jamais activé.');
  assert.match(describeUsersProblem(403), /administrateur/);
});
