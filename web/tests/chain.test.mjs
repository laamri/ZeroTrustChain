import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  ageLabel, blocksUrl, describeChainProblem, faultTolerance, networkHealth, proofUrl, sha256Hex, shortHash, verdict,
} from '../src/chain.js';

const PUB = `0x${'ab'.repeat(32)}`;
const HASH = `0x${'cd'.repeat(32)}`;

test('proofUrl : identifiant bytes32 et version bornée, sinon aucune requête', () => {
  assert.equal(proofUrl(PUB, 2), `/api/v1/chain/proofs/${PUB}/versions/2`);
  assert.equal(proofUrl(` ${PUB.toUpperCase().replace('0X', '0x')} `, '1'), `/api/v1/chain/proofs/${PUB}/versions/1`);
  assert.equal(proofUrl('0x12', 1), null);
  assert.equal(proofUrl(PUB, 0), null);
  assert.equal(proofUrl(PUB, 70000), null);
  assert.equal(proofUrl(`${PUB}/../x`, 1), null);
});

test('blocksUrl borne la limite', () => {
  assert.equal(blocksUrl(), '/api/v1/chain/blocks?limit=8');
  assert.equal(blocksUrl(50), '/api/v1/chain/blocks?limit=20');
  assert.equal(blocksUrl(0), '/api/v1/chain/blocks?limit=8');
});

test('sha256Hex calcule l’empreinte localement', async () => {
  const digest = await sha256Hex(new TextEncoder().encode('abc'), webcrypto.subtle);
  assert.equal(digest, '0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('verdict : conforme, non conforme, retiré, introuvable, jamais positif par défaut', () => {
  assert.equal(verdict(HASH, { ciphertext_hash: HASH, status: 'active' }).state, 'match');
  assert.equal(verdict(HASH, { ciphertext_hash: HASH.toUpperCase().replace('0X', '0x'), status: 'active' }).state, 'match');
  assert.equal(verdict(`0x${'ee'.repeat(32)}`, { ciphertext_hash: HASH, status: 'active' }).state, 'mismatch');
  assert.equal(verdict(HASH, { ciphertext_hash: HASH, status: 'withdrawn' }).state, 'withdrawn');
  assert.equal(verdict(HASH, null).state, 'not_found');
  assert.equal(verdict(HASH, { ciphertext_hash: '', status: 'active' }).state, 'error');
  assert.equal(verdict(undefined, { ciphertext_hash: HASH, status: 'active' }).state, 'error');
});

test('santé du réseau et tolérance QBFT', () => {
  assert.equal(networkHealth({ block_age_seconds: 2, index: { degraded: false } }), 'live');
  assert.equal(networkHealth({ block_age_seconds: 300, index: null }), 'stalled');
  assert.equal(networkHealth({ block_age_seconds: 2, index: { degraded: true } }), 'degraded');
  assert.equal(networkHealth(null), 'unknown');
  assert.equal(faultTolerance(['a', 'b', 'c', 'd']), 1);
  assert.equal(faultTolerance(['a']), 0);
  assert.equal(faultTolerance(null), null);
});

test('formats et messages', () => {
  assert.equal(shortHash(HASH), '0xcdcdcdcd…cdcdcd');
  assert.equal(shortHash('0x12'), '0x12');
  assert.equal(ageLabel(4), 'il y a 4 s');
  assert.equal(ageLabel(125), 'il y a 2 min');
  assert.equal(ageLabel(-1), '—');
  assert.match(describeChainProblem(503), /injoignable/);
  assert.equal(describeChainProblem(404), null);
});
