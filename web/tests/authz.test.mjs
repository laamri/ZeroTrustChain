// US-009 : le front masque les actions interdites selon la matrice versionnée (pas de copie).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { ACTIONS, makeCan, makeVisibleActions } from '../src/authz.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const file = process.env.ROLE_MATRIX_FILE ?? path.resolve(here, '../../Docs/contracts/v1/role-matrix.v1.json');
const matrix = JSON.parse(readFileSync(file, 'utf-8'));
const can = makeCan(matrix);
const visible = makeVisibleActions(matrix);
const ids = (role) => visible(role).map((a) => a.id);

test('chaque action affichée existe dans la matrice', () => {
  const known = new Set(matrix.operations.map((o) => o.operation_id));
  for (const { id } of ACTIONS) assert.ok(known.has(id), id);
});

test('le lecteur consulte mais ne voit pas la publication', () => {
  assert.ok(ids('reader').includes('listCatalog'));
  assert.ok(!ids('reader').includes('publishDraft'));
  assert.ok(!ids('reader').includes('createUser'));
});

test('analyste (contributor) publie mais ne gère pas les utilisateurs', () => {
  assert.ok(ids('contributor').includes('publishDraft'));
  assert.ok(!ids('contributor').includes('updateUserRole'));
});

test('admin-org gère ses utilisateurs ; coordinateur gère les organisations', () => {
  assert.ok(ids('org_admin').includes('createUser'));
  assert.ok(!ids('org_admin').includes('setOrgStatus'));
  assert.ok(ids('coordinator').includes('setOrgStatus'));
  assert.ok(!ids('coordinator').includes('publishDraft'));
});

test('rôle inconnu ou absent : aucune action', () => {
  for (const role of ['superadmin', '', undefined, null, 'ORG_ADMIN']) {
    assert.deepEqual(ids(role), []);
    assert.equal(can(role, 'listCatalog'), false);
  }
});

test('visibilité = matrice pour chaque rôle et chaque action', () => {
  for (const role of matrix.roles) {
    for (const { id } of ACTIONS) {
      const op = matrix.operations.find((o) => o.operation_id === id);
      assert.equal(can(role, id), op.roles.includes(role), `${role} ${id}`);
    }
  }
});
