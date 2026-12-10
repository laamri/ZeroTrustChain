import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CATALOG_PATH, catalogUrl, describeCatalogProblem, entryUrl, producersOf } from '../src/catalog.js';

const ORG = '0x' + 'b'.repeat(64);
const PUB = '0x' + '1'.repeat(64);

test('catalog URL never carries the requesting organisation', () => {
  assert.equal(catalogUrl(), CATALOG_PATH);
  const url = new URL(catalogUrl({ producer: ORG, status: 'active', cursor: 20, limit: 10 }), 'http://x');
  assert.deepEqual(Object.fromEntries(url.searchParams), { producer: ORG, status: 'active', cursor: '20', limit: '10' });
  for (const name of ['org_id', 'recipient', 'org']) assert.equal(url.searchParams.has(name), false);
});

test('invalid filters and references are rejected before any request', () => {
  assert.throws(() => catalogUrl({ producer: 'B' }));
  assert.throws(() => catalogUrl({ status: 'draft' }));
  assert.throws(() => catalogUrl({ cursor: '../x' }));
  assert.equal(entryUrl(PUB, 2), `${CATALOG_PATH}/${PUB}/versions/2`);
  assert.throws(() => entryUrl('../x', 1));
  assert.throws(() => entryUrl(PUB, 0));
});

test('producer choices come from displayed items only', () => {
  const items = [ORG, '0x' + 'c'.repeat(64), ORG].map((author) => ({ publication: { author_org_id: author } }));
  assert.deepEqual(producersOf(items), [ORG, '0x' + 'c'.repeat(64)]);
});

test('degraded and refusal messages', () => {
  assert.match(describeCatalogProblem(503, 'CHAIN_UNREACHABLE'), /indisponible/);
  assert.match(describeCatalogProblem(404, 'NOT_FOUND'), /non destinée/);
  assert.match(describeCatalogProblem(422, 'VALIDATION_FAILED'), /Filtre/);
});
