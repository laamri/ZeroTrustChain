// Consultation des événements du MISP local (US-018).
// Module pur (sans React ni fetch) : testable avec `node --test`.
// L'organisation n'est jamais envoyée : le service CTI la tire de la session validée.

export const EVENTS_PATH = '/api/v1/cti/events';
export const PAGE_SIZE = 20;

// Mêmes valeurs que le paramètre ioc_type du contrat cti.openapi.yaml.
export const IOC_TYPES = [
  'ip-src', 'ip-dst', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256', 'sha512',
  'email-src', 'filename', 'user-agent', 'AS', 'text',
];

export const TLP_LABELS = {
  clear: 'TLP:CLEAR', green: 'TLP:GREEN', amber: 'TLP:AMBER', 'amber+strict': 'TLP:AMBER+STRICT', red: 'TLP:RED',
};

export const DISTRIBUTION_LABELS = {
  0: 'Organisation seulement', 1: 'Communauté', 2: 'Communautés connectées', 3: 'Toutes les communautés',
  4: 'Groupe de partage', 5: 'Hérité de l’événement',
};

export const THREAT_LEVEL_LABELS = { 1: 'Élevé', 2: 'Moyen', 3: 'Faible', 4: 'Non défini' };
export const ANALYSIS_LABELS = { 0: 'Initiale', 1: 'En cours', 2: 'Terminée' };

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const EMPTY_FILTERS = { q: '', dateFrom: '', dateTo: '', iocType: '' };

// Retourne un message si les filtres sont incohérents (vérifié aussi par le serveur).
export function filtersError(filters) {
  if (filters.q.trim().length > 128) return 'La recherche est limitée à 128 caractères.';
  if (filters.dateFrom && !DATE.test(filters.dateFrom)) return 'Date de début invalide.';
  if (filters.dateTo && !DATE.test(filters.dateTo)) return 'Date de fin invalide.';
  if (filters.dateFrom && filters.dateTo && filters.dateFrom > filters.dateTo) {
    return 'La date de début doit précéder la date de fin.';
  }
  if (filters.iocType && !IOC_TYPES.includes(filters.iocType)) return 'Type d’IOC non pris en charge.';
  return null;
}

// URL de la page demandée. Le curseur n'est valable qu'avec les mêmes filtres et la même taille.
export function eventsUrl(filters, cursor = null, limit = PAGE_SIZE) {
  const params = new URLSearchParams();
  const q = filters.q.trim();
  if (q) params.set('q', q);
  if (filters.dateFrom) params.set('date_from', filters.dateFrom);
  if (filters.dateTo) params.set('date_to', filters.dateTo);
  if (filters.iocType) params.set('ioc_type', filters.iocType);
  params.set('limit', String(limit));
  if (cursor) params.set('cursor', cursor);
  return `${EVENTS_PATH}?${params}`;
}

export function eventUrl(uuid) {
  if (!UUID.test(uuid ?? '')) return null;
  return `${EVENTS_PATH}/${uuid.toLowerCase()}`;
}

// Messages compréhensibles, sans faux succès ni détail technique (jamais de secret dans la réponse).
export function describeEventsProblem(status, problem = null) {
  switch (problem?.code) {
    case 'MISP_UNREACHABLE': return 'Le MISP de votre organisation est indisponible. Réessayez plus tard.';
    case 'MISP_AUTHENTICATION_FAILED': return 'Le MISP de votre organisation a refusé la connexion. Prévenez votre administrateur.';
    case 'MISP_INVALID_RESPONSE': return 'Le MISP de votre organisation a renvoyé une réponse inattendue.';
    case 'CONFLICT': return 'Aucun MISP n’est encore configuré pour votre organisation.';
    case 'NOT_FOUND': return 'Événement introuvable dans le MISP de votre organisation.';
    case 'VALIDATION_FAILED': return problem.detail ?? 'Filtres invalides.';
    default: break;
  }
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de consulter les événements.';
  if (status === 404) return 'Événement introuvable dans le MISP de votre organisation.';
  if (status === 503) return 'Le MISP de votre organisation est indisponible. Réessayez plus tard.';
  return 'Consultation impossible pour le moment.';
}

export function restrictionSummary(item) {
  const parts = [];
  parts.push(item.tlp ? TLP_LABELS[item.tlp] : 'TLP absent');
  if (item.distribution !== null && item.distribution !== undefined) {
    parts.push(DISTRIBUTION_LABELS[item.distribution] ?? `Distribution ${item.distribution}`);
  }
  parts.push(item.shareable ? 'partageable' : 'non partageable');
  return parts.join(' · ');
}
