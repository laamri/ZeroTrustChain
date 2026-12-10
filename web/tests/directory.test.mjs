import assert from 'node:assert/strict';
import { test } from 'node:test';
import { directoryReadPath, publicationRequest, sameDirectoryEntry, directoryProblem } from '../src/directory.js';

test('publication sends only a stable operation id and no key, role, identity or delegation', () => {
  const id = '1a0f4c11-c55a-4445-8a44-34ec21973df9';
  assert.deepEqual(publicationRequest(id), publicationRequest(id));
  assert.deepEqual(JSON.parse(publicationRequest(id).body), { operation_id: id });
  assert.deepEqual(Object.keys(publicationRequest(id).headers).sort(), ['Content-Type', 'Idempotency-Key']);
  assert.throws(() => publicationRequest('invalid'));
});
test('immutable references are validated and results must match all public fields', () => {
  assert.match(directoryReadPath('0x' + 'a'.repeat(64), 'enc-old-kid'), /enc-old-kid$/);
  assert.throws(() => directoryReadPath('0x' + 'a'.repeat(64), '../private'));
  const entry = { org_id: 'a', publisher_account: 'b', kid: 'enc-old-kid', alg: 'RSA-OAEP-256', modulus_bits: 3072,
    public_key_pem: 'public', fingerprint_sha256: 'hash', not_before: 'date' };
  assert.equal(sameDirectoryEntry(entry, { ...entry }), true);
  for (const field of Object.keys(entry)) assert.equal(sameDirectoryEntry(entry, { ...entry, [field]: 'different' }), false);
  assert.equal(sameDirectoryEntry({}, {}), false);
});
test('errors distinguish inactive members and retry/conflict without reflecting upstream secrets', () => {
  assert.match(directoryProblem(403, 'ORG_NOT_ACTIVE'), /active/);
  assert.match(directoryProblem(409, 'CONFLICT'), /remplacement/);
  assert.match(directoryProblem(401, 'UNAUTHENTICATED'), /expirée/);
  assert.match(directoryProblem(500, 'arbitrary-upstream-payload'), /configuration/);
});
