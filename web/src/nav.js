// Navigation de l'application (US-061) : routes par fragment d'URL (#/…), filtrées par la matrice des rôles.
// Module pur (sans React ni matrice) : testable avec `node --test`.
// Masquer une entrée n'est qu'un confort : chaque service refuse lui-même une action non autorisée.

// `requires` : au moins une de ces opérations doit être permise au rôle ; [] = tout utilisateur connecté.
export const ROUTES = [
  { id: 'dashboard', path: '/', label: 'Tableau de bord', icon: 'grid', section: 'main', requires: [] },
  { id: 'intel', path: '/renseignements', label: 'Renseignements', icon: 'radar', section: 'main', requires: ['listEvents'] },
  { id: 'catalog', path: '/catalogue', label: 'Catalogue partagé', icon: 'inbox', section: 'main', requires: ['listCatalog'] },
  { id: 'directory', path: '/annuaire', label: 'Annuaire et clés', icon: 'key', section: 'main', requires: ['listSharingDirectory', 'getOwnEncryptionKey'] },
  { id: 'blockchain', path: '/blockchain', label: 'Blockchain', icon: 'chain', section: 'trust', requires: ['getChainNetwork'] },
  { id: 'timeline', path: '/chronologie', label: 'Chronologie', icon: 'clock', section: 'trust', requires: ['getPublicationTimeline'] },
  { id: 'team', path: '/equipe', label: 'Équipe', icon: 'users', section: 'admin', requires: ['listUsers'] },
  { id: 'audit', path: '/audit', label: 'Audit utilisateur', icon: 'shield', section: 'admin', requires: ['listUserAudit'] },
  { id: 'operations', path: '/exploitation', label: 'Exploitation', icon: 'pulse', section: 'admin', requires: ['getCtiOperations', 'getSharingOperations', 'getChainOperations'] },
  { id: 'consortium', path: '/consortium', label: 'Adhésions', icon: 'shield', section: 'admin', requires: ['listMembershipRequests'] },
  { id: 'status', path: '/etat', label: 'État des services', icon: 'pulse', section: 'admin', requires: [] },
];

export const SECTIONS = [
  { id: 'main', label: 'Partage CTI' },
  { id: 'trust', label: 'Confiance' },
  { id: 'admin', label: 'Administration' },
];

const BY_PATH = Object.fromEntries(ROUTES.map((r) => [r.path, r]));

// Seuls les fragments « #/… » sont des routes : « #activation=… » (US-016) reste un jeton d'activation.
export function parsePath(hash) {
  if (typeof hash !== 'string' || !hash.startsWith('#/')) return '/';
  const path = hash.slice(1).split('?')[0].replace(/\/+$/, '') || '/';
  return path;
}

export const routeHref = (route) => `#${route.path}`;

export function isAllowed(route, role, can) {
  if (!route) return false;
  return route.requires.length === 0 || route.requires.some((op) => can(role, op));
}

export function visibleRoutes(role, can) {
  return ROUTES.filter((route) => isAllowed(route, role, can));
}

// { route, state } : state = 'ok' | 'forbidden' | 'not_found'. Une route inconnue n'est jamais
// remplacée silencieusement par une autre : l'utilisateur voit qu'elle n'existe pas.
export function resolve(hash, role, can) {
  const route = BY_PATH[parsePath(hash)];
  if (!route) return { route: null, state: 'not_found' };
  return { route, state: isAllowed(route, role, can) ? 'ok' : 'forbidden' };
}

export function groupedRoutes(role, can) {
  const visible = visibleRoutes(role, can);
  return SECTIONS.map((section) => ({ ...section, routes: visible.filter((r) => r.section === section.id) }))
    .filter((section) => section.routes.length > 0);
}

export function initials(name) {
  const parts = String(name ?? '').trim().split(/[\s._-]+/).filter(Boolean);
  if (parts.length === 0) return '?';
  return (parts[0][0] + (parts[1]?.[0] ?? '')).toUpperCase();
}
