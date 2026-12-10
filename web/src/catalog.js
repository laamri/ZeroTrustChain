// Catalogue des publications accessibles à l'organisation (US-030). Module pur, testable avec node --test.
// L'organisation n'est jamais un paramètre : le serveur filtre sur celle du jeton de session.

export const CATALOG_PATH = '/api/v1/sharing/catalog';
const ORG_ID = /^0x[0-9a-f]{64}$/;
const BYTES32 = ORG_ID;
export const STATUS_LABELS = { active: 'Active', withdrawn: 'Retirée' };

export function catalogUrl({ producer = '', status = '', cursor = null, limit = 20 } = {}) {
  const params = new URLSearchParams();
  if (producer) {
    if (!ORG_ID.test(producer)) throw new Error('Producteur invalide');
    params.set('producer', producer);
  }
  if (status) {
    if (!(status in STATUS_LABELS)) throw new Error('Statut invalide');
    params.set('status', status);
  }
  if (cursor !== null && cursor !== undefined) {
    if (!/^[0-9]{1,6}$/.test(String(cursor))) throw new Error('Curseur invalide');
    params.set('cursor', String(cursor));
  }
  if (limit !== 20) params.set('limit', String(limit));
  const query = params.toString();
  return query ? `${CATALOG_PATH}?${query}` : CATALOG_PATH;
}

export function entryUrl(publicationId, version) {
  if (!BYTES32.test(publicationId) || !Number.isInteger(version) || version < 1 || version > 65535) {
    throw new Error('Référence invalide');
  }
  return `${CATALOG_PATH}/${publicationId}/versions/${version}`;
}

export const shortRef = (value) => (typeof value === 'string' && value.length > 14 ? `${value.slice(0, 10)}…` : value);

export function confirmedAt(publication) {
  const when = publication?.tx?.confirmed_at ?? publication?.recorded_at;
  return when ? new Date(when).toLocaleString('fr-FR') : '—';
}

// Producteurs proposés au filtre : ceux des éléments déjà affichés (rien d'autre n'est connu du navigateur).
export function producersOf(items) {
  return [...new Set(items.map((item) => item.publication.author_org_id))].sort();
}

export function describeCatalogProblem(status, code) {
  if (code === 'CHAIN_UNREACHABLE' || status === 503) {
    return 'Registre ou index indisponible : le catalogue ne peut pas être vérifié pour le moment.';
  }
  if (code === 'VALIDATION_FAILED' || status === 422) return 'Filtre invalide.';
  if (status === 404) return 'Publication introuvable ou non destinée à votre organisation.';
  if (status === 401) return 'Session expirée. Reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de consulter le catalogue.';
  return 'Catalogue indisponible.';
}
