// US-018 : construction des requêtes et messages de l'écran Événements.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  EMPTY_FILTERS, EVENTS_PATH, IOC_TYPES, describeEventsProblem, eventUrl, eventsUrl, filtersError, restrictionSummary,
} from '../src/events.js';

const here = path.dirname(fileURLToPath(import.meta.url));

test('URL sans filtre : seule la taille de page est envoyée', () => {
  assert.equal(eventsUrl(EMPTY_FILTERS), `${EVENTS_PATH}?limit=20`);
});

test('filtres et curseur sont encodés, jamais l’organisation', () => {
  const url = eventsUrl({ q: ' phishing & co ', dateFrom: '2026-11-01', dateTo: '2026-11-30', iocType: 'ip-dst' }, 'abc_-', 10);
  const params = new URL(url, 'https://org-a.localhost').searchParams;
  assert.equal(params.get('q'), 'phishing & co');
  assert.equal(params.get('date_from'), '2026-11-01');
  assert.equal(params.get('date_to'), '2026-11-30');
  assert.equal(params.get('ioc_type'), 'ip-dst');
  assert.equal(params.get('limit'), '10');
  assert.equal(params.get('cursor'), 'abc_-');
  assert.ok(![...params.keys()].some((k) => k.startsWith('org')));
});

test('le détail n’accepte qu’un UUID', () => {
  assert.equal(eventUrl('558C4F1B-9203-5DCF-BC6F-D6A0D1E86275'), `${EVENTS_PATH}/558c4f1b-9203-5dcf-bc6f-d6a0d1e86275`);
  assert.equal(eventUrl('../admin'), null);
  assert.equal(eventUrl(undefined), null);
});

test('filtres incohérents refusés avant l’appel', () => {
  assert.equal(filtersError(EMPTY_FILTERS), null);
  assert.match(filtersError({ ...EMPTY_FILTERS, dateFrom: '2026-12-01', dateTo: '2026-11-01' }), /précéder/);
  assert.match(filtersError({ ...EMPTY_FILTERS, iocType: 'bitcoin' }), /IOC/);
  assert.match(filtersError({ ...EMPTY_FILTERS, q: 'x'.repeat(129) }), /128/);
});

test('types d’IOC identiques au contrat', () => {
  const file = process.env.CTI_CONTRACT_FILE ?? path.resolve(here, '../../Docs/contracts/v1/openapi/cti.openapi.yaml');
  const yaml = readFileSync(file, 'utf-8');
  const block = yaml.slice(yaml.indexOf('- name: ioc_type'), yaml.indexOf('post:', yaml.indexOf('- name: ioc_type')));
  const fromContract = [...block.matchAll(/^\s+- ([A-Za-z0-9-]+)\r?$/gm)].map((m) => m[1]);
  assert.deepEqual(fromContract, IOC_TYPES);
});

test('erreurs MISP : message clair, aucun faux succès', () => {
  assert.match(describeEventsProblem(503, { code: 'MISP_UNREACHABLE' }), /indisponible/);
  assert.match(describeEventsProblem(502, { code: 'MISP_AUTHENTICATION_FAILED' }), /refusé/);
  assert.match(describeEventsProblem(409, { code: 'CONFLICT' }), /configuré/);
  assert.match(describeEventsProblem(404, null), /introuvable/);
  assert.match(describeEventsProblem(500, null), /impossible/);
  assert.equal(describeEventsProblem(422, { code: 'VALIDATION_FAILED', detail: 'limit invalide' }), 'limit invalide');
});

test('résumé des restrictions', () => {
  assert.equal(restrictionSummary({ tlp: 'green', distribution: '0', shareable: false }),
    'TLP:GREEN · Organisation seulement · non partageable');
  assert.equal(restrictionSummary({ tlp: null, distribution: null, shareable: false }), 'TLP absent · non partageable');
});
