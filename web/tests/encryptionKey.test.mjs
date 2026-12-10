// US-020 : clé de chiffrement de l'organisation et annuaire.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canPublish, describeKeyProblem, groupFingerprint, keyStateLabel, sortDirectory,
} from '../src/encryptionKey.js';
import { makeCan } from '../src/authz.js';

const FP = '0x' + '0123456789abcdef'.repeat(4);

test('empreinte groupée par 4, rien si mal formée', () => {
  assert.equal(groupFingerprint(FP), '0123 4567 89ab cdef '.repeat(4).trim());
  assert.equal(groupFingerprint('0x12'), '');
  assert.equal(groupFingerprint(undefined), '');
});

test('publication proposée une seule fois', () => {
  assert.equal(canPublish({ published: false, fingerprint_sha256: FP }), true);
  assert.equal(canPublish({ published: true, fingerprint_sha256: FP }), false);
  assert.equal(canPublish({ published: false, fingerprint_sha256: 'x' }), false);
  assert.equal(canPublish(null), false);
  assert.match(keyStateLabel({ published: false }), /Non publiée/);
  assert.match(keyStateLabel({ published: true }), /Publiée/);
});

test('refus traduits', () => {
  assert.match(describeKeyProblem(403, { code: 'ORG_NOT_ACTIVE' }), /pas active/);
  assert.match(describeKeyProblem(409, { code: 'CONFLICT' }), /rotation/);
  assert.match(describeKeyProblem(422, { code: 'VALIDATION_FAILED' }), /approuvée/);
  assert.match(describeKeyProblem(403, { code: 'ROLE_FORBIDDEN' }), /administrateur/);
  assert.match(describeKeyProblem(401), /reconnectez/);
  assert.match(describeKeyProblem(503, { code: 'CHAIN_UNREACHABLE' }), /indisponible/);
  assert.equal(describeKeyProblem(503, { code: 'CHAIN_UNREACHABLE', detail: 'Annuaire des clés : injoignable.' }),
    'Annuaire des clés : injoignable.');
});

test('annuaire : votre organisation en premier', () => {
  const items = [{ display_name: 'Zeta', own: false }, { display_name: 'Alpha', own: false }, { display_name: 'Moi', own: true }];
  assert.deepEqual(sortDirectory(items).map((i) => i.display_name), ['Moi', 'Alpha', 'Zeta']);
  assert.deepEqual(sortDirectory(undefined), []);
});

test('matrice : clé réservée à l’admin-org, annuaire aux membres', () => {
  const can = makeCan({
    roles: ['reader', 'contributor', 'org_admin', 'coordinator'],
    operations: [
      { operation_id: 'getOwnEncryptionKey', roles: ['org_admin'] },
      { operation_id: 'declareOwnEncryptionKey', roles: ['org_admin'] },
      { operation_id: 'listSharingDirectory', roles: ['reader', 'contributor', 'org_admin'] },
    ],
  });
  assert.equal(can('org_admin', 'declareOwnEncryptionKey'), true);
  assert.equal(can('contributor', 'declareOwnEncryptionKey'), false);
  assert.equal(can('reader', 'listSharingDirectory'), true);
  assert.equal(can('coordinator', 'listSharingDirectory'), false);
});
