// US-014 : corps de demande conforme au contrat, empreinte de clé, suivi par jeton, messages d'erreur.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  buildMembershipRequest, describeProblem, spkiFingerprint, trackingRequest, utcSeconds,
} from '../src/membership.js';

const here = path.dirname(fileURLToPath(import.meta.url));
// Clé de test A du contrat v1 et son empreinte normative (vérifiée par tools/contracts/validate.py).
const example = process.env.ORGANIZATION_EXAMPLE_FILE
  ?? path.resolve(here, '../../Docs/contracts/v1/examples/valid/organization.json');
const fixture = JSON.parse(readFileSync(example, 'utf-8')).encryption_keys[0];

const form = {
  legalName: '  Entreprise Exemple SAS ',
  contactEmail: 'securite@exemple.test',
  displayName: 'Exemple',
  exchangeEndpoint: 'https://exchange.exemple.test',
  encryptionKid: 'exemple-enc-v1',
  encryptionPem: fixture.public_key_pem.replace(/\n/g, '\r\n'),
  signingKid: 'exemple-sig-v1',
  signingPublicKey: 'A'.repeat(42) + 'Q',
  publisherAccount: '0x' + '1'.repeat(40),
};

test("l'empreinte calculée dans le navigateur est l'empreinte normative DER/SPKI", async () => {
  assert.equal(await spkiFingerprint(fixture.public_key_pem), fixture.fingerprint_sha256);
  assert.equal(await spkiFingerprint(fixture.public_key_pem.replace(/\n/g, '\r\n')), fixture.fingerprint_sha256);
});

test('le corps de demande a exactement les champs du contrat', async () => {
  const body = await buildMembershipRequest(form, new Date('2026-12-09T10:00:00.123Z'));
  assert.deepEqual(Object.keys(body).sort(), ['contact_email', 'display_name', 'encryption_key', 'exchange_endpoint',
    'legal_name', 'publisher_account', 'request_signing_key']);
  assert.equal(body.legal_name, 'Entreprise Exemple SAS');
  assert.equal(body.encryption_key.alg, 'RSA-OAEP-256');
  assert.equal(body.encryption_key.fingerprint_sha256, fixture.fingerprint_sha256);
  assert.ok(body.encryption_key.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----\n'));
  assert.ok(!body.encryption_key.public_key_pem.includes('\r'));
  assert.equal(body.request_signing_key.alg, 'Ed25519');
  assert.equal(body.request_signing_key.not_before, '2026-12-09T10:00:00Z');
});

test('date UTC à la seconde', () => {
  assert.equal(utcSeconds(new Date('2026-01-02T03:04:05.678Z')), '2026-01-02T03:04:05Z');
});

test('le jeton de suivi part dans Authorization, jamais dans l’URL', () => {
  const token = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJ_-01234';
  const id = '5d07e0b6-c64c-4b2e-a218-65c860fbb112';
  const request = trackingRequest(` ${id.toUpperCase()} `, token);
  assert.equal(request.url, `/api/v1/admin/membership-requests/${id}/status`);
  assert.ok(!request.url.includes(token));
  assert.equal(request.headers.Authorization, `Bearer ${token}`);
  assert.equal(trackingRequest('pas-un-uuid', token), null);
  assert.equal(trackingRequest(id, 'court'), null);
});

test('les messages d’erreur nomment les champs sans reprendre les valeurs', () => {
  const invalid = describeProblem(422, { errors: [{ pointer: '/encryption_key/public_key_pem' },
    { pointer: '/encryption_key/fingerprint_sha256' }, { pointer: '/contact_email' }] });
  assert.equal(invalid, 'Champs à corriger : Clé de chiffrement, E-mail de contact.');
  assert.match(describeProblem(409, { errors: [{ pointer: '/publisher_account' }] }), /Compte de publication/);
  assert.match(describeProblem(429, null, '3600'), /60 min/);
  assert.match(describeProblem(401, null), /jeton de suivi/);
});
