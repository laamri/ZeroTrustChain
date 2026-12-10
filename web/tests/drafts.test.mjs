import assert from 'node:assert/strict';
import test from 'node:test';

import {
  attributeBlock, buildDraft, describeDraftProblem, draftUrl, errorTarget, eventBlock, parseRecipients, previewUrl,
} from '../src/drafts.js';

const EVENT = '3d6f0c1e-5b2a-4c3d-9e8f-1a2b3c4d5e6f';
const ORG_B = `0x${'b'.repeat(64)}`;
const ORG_C = `0x${'c'.repeat(64)}`;

test('corps conforme à createDraft', () => {
  const { body, errors } = buildDraft({
    eventUuid: EVENT, selected: ['a1'], recipientsText: ` ${ORG_B.toUpperCase().replace('0X', '0x')}\n${ORG_C}, ${ORG_B}`,
    includeTags: true, includeAttack: false,
  });
  assert.deepEqual(errors, {});
  assert.deepEqual(body, {
    source_event_uuid: EVENT, selected_attribute_uuids: ['a1'], include_tags: true, include_attack: false,
    recipients: [ORG_B, ORG_C],
  });
});

test('sélection et destinataires obligatoires', () => {
  const { errors } = buildDraft({ eventUuid: EVENT, selected: [], recipientsText: '  ', includeTags: true, includeAttack: true });
  assert.ok(errors['/selected_attribute_uuids'] && errors['/recipients']);
  const bad = buildDraft({ eventUuid: EVENT, selected: ['a'], recipientsText: `0x12\n${ORG_B}`, includeTags: 1, includeAttack: 0 }, ORG_B);
  assert.ok(bad.errors['/recipients/0'] && bad.errors['/recipients/1']);
  assert.equal(bad.body.include_tags, true);
  const many = Array.from({ length: 33 }, (_, i) => `0x${i.toString(16).padStart(64, '0')}`).join('\n');
  assert.ok(buildDraft({ eventUuid: EVENT, selected: ['a'], recipientsText: many }).errors['/recipients']);
});

test('attributs non partageables signalés', () => {
  assert.equal(attributeBlock({ type: 'domain', distribution: '5', comment: null }), null);
  assert.equal(attributeBlock({ type: 'domain', distribution: '0' }), 'diffusion restreinte');
  assert.equal(attributeBlock({ type: 'url', distribution: '4' }), 'diffusion restreinte');
  assert.equal(attributeBlock({ type: 'sha512', distribution: '5' }), 'type non partagé');
  assert.equal(attributeBlock({ type: 'text', distribution: '5', comment: 'ztc:observation' }), 'note interne');
});

test('événement non partageable expliqué', () => {
  assert.equal(eventBlock({ editable: true, restrictions: { shareable: true } }), null);
  assert.match(eventBlock({ editable: true, restrictions: { shareable: false } }), /TLP:RED/);
  assert.match(eventBlock({ editable: false, restrictions: { shareable: true } }), /autre organisation/);
});

test('URL de brouillon limitées aux UUID v4', () => {
  const id = '0f8c2a1e-3b4d-4c5e-9f60-718293a4b5c6';
  assert.equal(draftUrl(id), `/api/v1/sharing/drafts/${id}`);
  assert.equal(previewUrl(id), `/api/v1/sharing/drafts/${id}/preview`);
  assert.equal(draftUrl('../x'), null);
  assert.equal(previewUrl(undefined), null);
});

test('messages et pointeurs serveur', () => {
  assert.match(describeDraftProblem(422, { code: 'DISTRIBUTION_VIOLATION', detail: 'TLP:RED' }), /TLP:RED/);
  assert.match(describeDraftProblem(403), /rôle/);
  assert.match(describeDraftProblem(503), /aucun brouillon/);
  const body = { selected_attribute_uuids: ['u1', 'u2'], recipients: [ORG_B] };
  assert.deepEqual(errorTarget('/selected_attribute_uuids/1', body), { kind: 'attribute', uuid: 'u2' });
  assert.deepEqual(errorTarget('/recipients/0', body), { kind: 'recipient', org: ORG_B });
  assert.deepEqual(errorTarget('/source_event_uuid', body), { kind: 'form' });
  assert.deepEqual(parseRecipients('a; b ,a'), ['a', 'b']);
});
