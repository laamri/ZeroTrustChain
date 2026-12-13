import { test } from 'node:test';
import assert from 'node:assert/strict';
import { correctionUrl, describeCorrectionProblem, initialCorrectionSelection } from '../src/corrections.js';
import { attributeBlock, buildDraft } from '../src/drafts.js';

const PUB = `0x${'ab'.repeat(32)}`, B = `0x${'b'.repeat(64)}`;
const input = { eventUuid: '5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11', selected: ['attr'],
  recipientsText: B, includeTags: true, includeAttack: false, previous: { publication_id: PUB, version: 1 } };

test('correction d’une version valide uniquement', () => {
  assert.equal(correctionUrl(PUB, 1), `/api/v1/sharing/publications/${PUB}/versions/1/correction`);
  for (const v of [0, -1, 65536, '2/path']) assert.equal(correctionUrl(PUB, v), null);
  assert.equal(correctionUrl('bad', 1), null);
});

test('confirmation explicite obligatoire avant la préparation du nouvel instantané', () => {
  assert.ok(buildDraft(input).errors['/confirm_recipients']);
  const { body, errors } = buildDraft({ ...input, confirmRecipients: true });
  assert.deepEqual(errors, {});
  assert.deepEqual(body.previous, { publication_id: PUB, version: 1 });
  assert.equal(body.confirm_recipients, true);
  assert.deepEqual(body.recipients, [B]);
});

test('séquence précédente bornée et aucun lien implicite pour V1', () => {
  assert.ok(buildDraft({ ...input, previous: { publication_id: PUB, version: 65535 } }).errors['/previous']);
  const { body } = buildDraft({ ...input, previous: null });
  assert.equal('previous' in body, false);
  assert.equal('confirm_recipients' in body, false);
});

test('la sélection reprend seulement les attributs encore présents et partageables', () => {
  const attributes = [{ uuid: 'kept', type: 'domain' }, { uuid: 'restricted', type: 'url', distribution: '0' },
    { uuid: 'new', type: 'domain' }];
  assert.deepEqual(initialCorrectionSelection({ attributes }, { selected_attribute_uuids: ['gone', 'kept', 'restricted'] }, attributeBlock), ['kept']);
});

test('erreurs de propriété et séquence expliquées sans présenter V2 comme confirmée', () => {
  assert.match(describeCorrectionProblem(403), /producteur/);
  assert.match(describeCorrectionProblem(409), /plus récente/);
  assert.match(describeCorrectionProblem(503), /aucune correction/);
});
