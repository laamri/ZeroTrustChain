import test from 'node:test';
import assert from 'node:assert/strict';
import { hasDisagreement, validOpinionList, matchesVerifiedDetail, localOpinionNotice, partnerJustificationUrl } from '../src/partnerAssessments.js';
const pub = '0x' + '12'.repeat(32), org = '0x' + 'ab'.repeat(32), hash = '0x' + '34'.repeat(32);
const opinion = { publication_id: pub, version: 1, assessor_org_id: org, justification_sha256: hash,
  verdict: 'doubtful', confidence: 30, created_at: '2026-12-18T12:00:00Z' };
const item = assessment => ({ assessment, display_name: null, justification_access: 'eligible' });
test('contradictory opinions retain both authors and never calculate a truth verdict', () => {
  const items = [item(opinion), item({ ...opinion, assessor_org_id: '0x' + 'cd'.repeat(32), verdict: 'corroborated' })];
  assert.equal(hasDisagreement(items), true);
  assert.equal(validOpinionList({ source: 'registry', publication_id: pub, version: 1, items }, pub, 1), true);
  assert.deepEqual(items.map(row => row.assessment.verdict), ['doubtful', 'corroborated']);
});
test('pending data or a different version never enters the confirmed list', () => {
  for (const invalid of [{ ...opinion, state: 'pending' }, { ...opinion, version: 2 }, { ...opinion, verdict: 'certain' }])
    assert.equal(validOpinionList({ source: 'registry', publication_id: pub, version: 1, items: [item(invalid)] }, pub, 1), false);
});
test('plaintext requires concordant identity, version, verdict and both hash checks', () => {
  const detail = { assessment: opinion, justification: 'Observation synthétique protégée.',
    integrity: { match: true, expected_sha256: hash, computed_sha256: hash } };
  assert.equal(matchesVerifiedDetail(detail, opinion), true);
  for (const wrong of [{ ...detail, integrity: { ...detail.integrity, match: false } },
    { ...detail, assessment: { ...opinion, version: 2 } }, { ...detail, assessment: { ...opinion, verdict: 'corroborated' } },
    { ...detail, integrity: { ...detail.integrity, computed_sha256: '0x' + '99'.repeat(32) } }])
    assert.equal(matchesVerifiedDetail(wrong, opinion), false);
});
test('local pending and awaiting-registry states are distinct from confirmed records', () => {
  assert.equal(localOpinionNotice({ ...opinion, state: 'submitted' }, []), 'Transaction en attente');
  const confirmed = { ...opinion, state: 'confirmed', tx: { tx_hash: hash, block_number: 12, confirmed_at: opinion.created_at } };
  assert.match(localOpinionNotice(confirmed, []), /en attente/);
  assert.equal(localOpinionNotice(confirmed, [item(opinion)]), null);
  assert.throws(() => partnerJustificationUrl(pub, 1, '../unsafe'));
});
