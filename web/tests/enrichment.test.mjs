import assert from 'node:assert/strict';
import test from 'node:test';

import { EMPTY_ENRICHMENT, buildEnrichment, confidenceSummary, describeEnrichmentProblem, enrichmentsUrl } from '../src/enrichment.js';

const TODAY = '2026-12-09';
const UUID = '558c4f1b-9203-5dcf-bc6f-d6a0d1e86275';

test('corps conforme au contrat Enrichment', () => {
  const { body, errors } = buildEnrichment({
    ...EMPTY_ENRICHMENT, observation: ' Vu chez 14 employés ', observedOn: '2026-12-01', level: 'moderee',
    justification: 'Deux signalements concordants', reference: 'https://intranet.example/42',
    techniqueId: 'T1566.002', techniqueWhy: 'Lien vers un faux portail',
  }, TODAY);
  assert.deepEqual(errors, {});
  assert.deepEqual(body, {
    observations: [{ text: 'Vu chez 14 employés', observed_on: '2026-12-01' }],
    confidence: { level: 'moderee', justification: 'Deux signalements concordants' },
    references: ['https://intranet.example/42'],
    techniques: [{ id: 'T1566.002', justification: 'Lien vers un faux portail' }],
  });
  assert.ok(!('distribution' in body));
});

test('justification obligatoire pour une technique et une confiance', () => {
  const { errors } = buildEnrichment({ ...EMPTY_ENRICHMENT, techniqueId: 'T1566', level: 'elevee' }, TODAY);
  assert.ok(errors['/techniques/0/justification'] && errors['/confidence/justification']);
});

test('formulaire vide, URL et date invalides', () => {
  assert.ok(buildEnrichment(EMPTY_ENRICHMENT, TODAY).errors['']);
  const { errors } = buildEnrichment({ ...EMPTY_ENRICHMENT, observation: 'x', observedOn: '2027-01-01', reference: 'javascript:x' }, TODAY);
  assert.ok(errors['/observations/0/observed_on'] && errors['/references/0']);
});

test('confiance jamais présentée comme une certitude', () => {
  assert.match(confidenceSummary(null), /non évaluée/);
  assert.match(confidenceSummary({ level: 'faible' }), /à confirmer/);
  assert.match(confidenceSummary({ level: 'elevee' }), /pas une certitude/);
});

test('URL et messages', () => {
  assert.equal(enrichmentsUrl(UUID), `/api/v1/cti/events/${UUID}/enrichments`);
  assert.equal(enrichmentsUrl('../x'), null);
  assert.match(describeEnrichmentProblem(403, { code: 'ACCESS_DENIED' }), /autre organisation/);
});
