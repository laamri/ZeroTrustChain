import assert from 'node:assert/strict';
import test from 'node:test';

import { buildNewEvent, describeCreationProblem, emptyEvent, formRowOf, iocError, keyFor } from '../src/creation.js';

const TODAY = '2026-12-09';
const form = (patch = {}) => ({ ...emptyEvent(TODAY), info: 'Hameçonnage paie', ...patch });

test('corps conforme au contrat NewEvent', () => {
  const { body, errors } = buildNewEvent(form({
    source: ' Signalement ', iocs: [{ type: 'sha256', value: ` ${'A'.repeat(64)} `, comment: '' }],
  }), TODAY);
  assert.deepEqual(errors, {});
  assert.deepEqual(body, {
    info: 'Hameçonnage paie', date: TODAY, threat_level_id: '4', source: 'Signalement',
    attributes: [{ type: 'sha256', value: 'A'.repeat(64) }],
  });
  assert.ok(!('org_id' in body) && !('distribution' in body));
});

test('champs obligatoires et date future', () => {
  const { errors } = buildNewEvent(form({ info: ' ', date: '2027-01-01', iocs: [{ type: 'domain', value: '', comment: '' }] }), TODAY);
  assert.deepEqual(Object.keys(errors).sort(), ['/attributes', '/date', '/info']);
});

test('lignes vides ignorées, erreurs ramenées à la bonne ligne', () => {
  const f = form({ iocs: [
    { type: 'domain', value: '', comment: '' },
    { type: 'ip-dst', value: '999.1.1.1', comment: '' },
  ] });
  const { body, errors } = buildNewEvent(f, TODAY);
  assert.equal(body.attributes.length, 1);
  assert.equal(formRowOf(f, Object.keys(errors)[0]), 1);
});

test('formats IOC', () => {
  for (const [type, value] of [['domain', 'paie-rh.example'], ['domain', 'bücher.example'], ['ip-dst', '2001:db8::1'],
    ['url', 'https://198.51.100.4/x'], ['md5', 'd41d8cd98f00b204e9800998ecf8427e'], ['AS', 'AS64500'],
    ['email-src', 'rh@paie.example'], ['text', 'libre']]) {
    assert.equal(iocError(type, value), null, `${type} ${value}`);
  }
  for (const [type, value] of [['domain', 'localhost'], ['domain', 'pas un domaine'], ['ip-src', '10.0.0'],
    ['sha1', 'a'.repeat(41)], ['url', 'javascript:alert(1)'], ['filename', '../x'], ['email-src', 'bob@']]) {
    assert.notEqual(iocError(type, value), null, `${type} ${value}`);
  }
});

test('doublon détecté sans tenir compte de la casse des empreintes', () => {
  const { errors } = buildNewEvent(form({ iocs: [
    { type: 'md5', value: 'd41d8cd98f00b204e9800998ecf8427e', comment: '' },
    { type: 'md5', value: 'D41D8CD98F00B204E9800998ECF8427E', comment: '' },
  ] }), TODAY);
  assert.ok(errors['/attributes/1/value']);
});

test('même corps, même clé ; corps modifié, nouvelle clé', () => {
  let n = 0;
  const next = () => `k${++n}`;
  const a = keyFor(null, { info: 'x' }, next);
  assert.equal(keyFor(a, { info: 'x' }, next).key, 'k1');
  assert.equal(keyFor(a, { info: 'y' }, next).key, 'k2');
});

test('messages d’erreur', () => {
  assert.match(describeCreationProblem(409, { code: 'IDEMPOTENCY_CONFLICT' }), /autre contenu/);
  assert.match(describeCreationProblem(409, { code: 'CONFLICT' }), /MISP/);
  assert.match(describeCreationProblem(503), /doublon/);
  assert.match(describeCreationProblem(403), /rôle/);
});
