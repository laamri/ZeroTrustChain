import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ROUTES, groupedRoutes, initials, isAllowed, parsePath, resolve, routeHref, visibleRoutes } from '../src/nav.js';

// Matrice réduite : mêmes règles que la matrice versionnée pour les opérations utilisées par la navigation.
const RULES = {
  listEvents: ['reader', 'contributor', 'org_admin'],
  listCatalog: ['reader', 'contributor', 'org_admin'],
  listSharingDirectory: ['reader', 'contributor', 'org_admin'],
  getOwnEncryptionKey: ['org_admin'],
  getChainNetwork: ['reader', 'contributor', 'org_admin'],
  getPublicationTimeline: ['reader', 'contributor', 'org_admin'],
  listUsers: ['org_admin'],
  listUserAudit: ['org_admin'],
  listMembershipRequests: ['coordinator'],
};
const can = (role, op) => (RULES[op] ?? []).includes(role);
const ids = (routes) => routes.map((r) => r.id);

test('parsePath : seuls les fragments #/… sont des routes', () => {
  assert.equal(parsePath(''), '/');
  assert.equal(parsePath('#/'), '/');
  assert.equal(parsePath('#/catalogue'), '/catalogue');
  assert.equal(parsePath('#/catalogue/'), '/catalogue');
  assert.equal(parsePath('#/catalogue?x=1'), '/catalogue');
  assert.equal(parsePath('#activation=abc'), '/'); // jeton d'activation US-016, jamais une route
  assert.equal(parsePath(undefined), '/');
});

test('chaque route a un identifiant, un chemin et un lien uniques', () => {
  assert.equal(new Set(ROUTES.map((r) => r.id)).size, ROUTES.length);
  assert.equal(new Set(ROUTES.map((r) => r.path)).size, ROUTES.length);
  assert.equal(routeHref(ROUTES[0]), '#/');
});

test('un lecteur voit la consultation, pas l’administration', () => {
  assert.deepEqual(ids(visibleRoutes('reader', can)), ['dashboard', 'intel', 'catalog', 'directory', 'blockchain', 'timeline', 'status']);
});

test('un administrateur voit aussi son équipe ; le coordinateur voit les adhésions', () => {
  assert.ok(ids(visibleRoutes('org_admin', can)).includes('team'));
  assert.ok(ids(visibleRoutes('org_admin', can)).includes('audit'));
  assert.equal(resolve('#/audit', 'reader', can).state, 'forbidden');
  assert.ok(!ids(visibleRoutes('org_admin', can)).includes('consortium'));
  assert.deepEqual(ids(visibleRoutes('coordinator', can)), ['dashboard', 'consortium', 'status']);
});

test('rôle inconnu : seules les pages sans opération requise', () => {
  assert.deepEqual(ids(visibleRoutes('intrus', can)), ['dashboard', 'status']);
});

test('resolve : autorisée, interdite ou inconnue, jamais une substitution silencieuse', () => {
  assert.deepEqual(resolve('#/catalogue', 'reader', can), { route: ROUTES.find((r) => r.id === 'catalog'), state: 'ok' });
  assert.equal(resolve('#/equipe', 'reader', can).state, 'forbidden');
  assert.equal(resolve('#/nimporte', 'org_admin', can).state, 'not_found');
  assert.equal(resolve('#activation=x', 'reader', can).route.id, 'dashboard');
});

test('isAllowed : une seule opération suffisante parmi celles requises', () => {
  const directory = ROUTES.find((r) => r.id === 'directory');
  assert.ok(isAllowed(directory, 'org_admin', (role, op) => op === 'getOwnEncryptionKey'));
  assert.ok(!isAllowed(null, 'org_admin', can));
});

test('groupedRoutes : sections vides masquées', () => {
  const sections = groupedRoutes('coordinator', can);
  assert.deepEqual(sections.map((s) => s.id), ['main', 'admin']);
  assert.deepEqual(ids(sections[0].routes), ['dashboard']);
});

test('initials', () => {
  assert.equal(initials('alice.martin'), 'AM');
  assert.equal(initials('bob'), 'B');
  assert.equal(initials(''), '?');
});
