import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolve } from '../src/nav.js';
import {
  describeTimelineProblem, entrySummary, entryTitle, indexNotice, publicationFromHash, timelineHref, timelineUrl,
} from '../src/timeline.js';

const PUB = `0x${'ab'.repeat(32)}`;

test('timelineUrl : identifiant bytes32 uniquement, sinon aucune requête', () => {
  assert.equal(timelineUrl(PUB), `/api/v1/chain/proofs/${PUB}/timeline`);
  assert.equal(timelineUrl(` ${PUB.toUpperCase().replace('0X', '0x')} `), `/api/v1/chain/proofs/${PUB}/timeline`);
  assert.equal(timelineUrl('0x12'), null);
  assert.equal(timelineUrl(`${PUB}/../x`), null);
  assert.equal(timelineUrl(undefined), null);
});

test('lien partageable : ?p= lu dans le fragment, valeur invalide ignorée', () => {
  assert.equal(timelineHref(PUB), `#/chronologie?p=${PUB}`);
  assert.equal(timelineHref('nope'), '#/chronologie');
  assert.equal(publicationFromHash(`#/chronologie?p=${PUB}`), PUB);
  assert.equal(publicationFromHash('#/chronologie?p=0xzz'), null);
  assert.equal(publicationFromHash('#/chronologie'), null);
  assert.equal(publicationFromHash(null), null);
});

test('la route avec paramètre reste la page Chronologie, réservée aux rôles autorisés', () => {
  const can = (role, op) => op === 'getPublicationTimeline' && ['reader', 'contributor', 'org_admin'].includes(role);
  assert.equal(resolve(`#/chronologie?p=${PUB}`, 'reader', can).route.id, 'timeline');
  assert.equal(resolve('#/chronologie', 'coordinator', can).state, 'forbidden');
});

test('titres et résumés des entrées confirmées', () => {
  assert.equal(entryTitle({ kind: 'published', version: 2 }), 'Version publiée — v2');
  assert.equal(entryTitle({ kind: 'withdrawn' }), 'Publication retirée');
  assert.equal(entrySummary({ kind: 'published', version: 2, previous_version: 1, recipients_count: 3, includes_you: true }),
    'remplace la v1 · 3 destinataires · vous inclut');
  assert.equal(entrySummary({ kind: 'recipients_updated', previous_count: 1, recipients_count: 2 }), '1 → 2 destinataires');
  assert.equal(entrySummary({ kind: 'assessed', verdict: 'corroborated', confidence: 80 }), 'Corroborée · confiance 80 %');
});

test('détail masqué par le service : jamais de valeur inventée', () => {
  assert.equal(entrySummary({ kind: 'assessed', version: 1 }), 'Détail réservé au producteur et aux destinataires de cette version.');
  assert.equal(entrySummary({ kind: 'published', version: 1 }), '');
});

test('état de l’index signalé quand la chronologie peut être incomplète', () => {
  assert.equal(indexNotice({ degraded: false, up_to_date: true, lag_blocks: 0 }), null);
  assert.match(indexNotice({ degraded: true }), /dégradé/);
  assert.match(indexNotice({ degraded: false, up_to_date: false, lag_blocks: 5 }), /5 blocs/);
  assert.match(indexNotice({ degraded: false, up_to_date: false, lag_blocks: null }), /inconnu/);
});

test('erreurs traduites sans détail technique', () => {
  assert.match(describeTimelineProblem(404), /Aucune entrée/);
  assert.match(describeTimelineProblem(503), /injoignable/);
  assert.match(describeTimelineProblem(500, 'CHAIN_UNREACHABLE'), /injoignable/);
  assert.match(describeTimelineProblem(403), /rôle/);
});
