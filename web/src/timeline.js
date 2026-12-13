// Chronologie d'une publication (US-041). Module pur : testable avec `node --test`.
// L'écran n'interprète rien : il présente ce que renvoie GET /api/v1/chain/proofs/{id}/timeline,
// déjà filtré par le service selon les droits courants de l'organisation appelante.
const BYTES32 = /^0x[0-9a-f]{64}$/;

export function normalizeId(value) {
  const id = String(value ?? '').trim().toLowerCase();
  return BYTES32.test(id) ? id : null;
}

export function timelineUrl(publicationId) {
  const id = normalizeId(publicationId);
  return id ? `/api/v1/chain/proofs/${id}/timeline` : null;
}

// Lien partageable vers l'écran : #/chronologie?p=0x…
export function timelineHref(publicationId) {
  const id = normalizeId(publicationId);
  return id ? `#/chronologie?p=${id}` : '#/chronologie';
}

// Lit ?p= dans le fragment ; une valeur invalide est ignorée (jamais transmise au service).
export function publicationFromHash(hash) {
  if (typeof hash !== 'string') return null;
  const query = hash.split('?')[1];
  if (!query) return null;
  return normalizeId(new URLSearchParams(query).get('p'));
}

export const KIND_LABELS = {
  published: 'Version publiée',
  recipients_updated: 'Destinataires modifiés',
  withdrawn: 'Publication retirée',
  assessed: 'Évaluation enregistrée',
};

export const TASK_LABELS = {
  pending: 'En attente de confirmation',
  awaiting_index: 'Confirmée, en attente d’indexation',
  reverted: 'Rejetée par le registre',
  failed: 'Échec d’envoi',
};

export const ACTION_LABELS = { publish: 'Publication', withdraw: 'Retrait', assess: 'Évaluation', update_recipients: 'Destinataires' };

export const ACCESS_LABELS = {
  producer: 'Vous êtes le producteur : détail complet, destinataires compris.',
  recipient: 'Vous êtes destinataire d’au moins une version : empreintes et évaluations visibles pour ces versions.',
  metadata: 'Vous n’êtes ni producteur ni destinataire courant : seule la structure de la chronologie est visible.',
};

export const STATUS_LABELS = { active: 'Active', withdrawn: 'Retirée' };

export const VERDICT_LABELS = {
  corroborated: 'Corroborée', plausible: 'Plausible', doubtful: 'Douteuse', false_positive: 'Faux positif',
};

// Titre d'une entrée confirmée, sans rien supposer au-delà des champs reçus.
export function entryTitle(entry) {
  const base = KIND_LABELS[entry?.kind] ?? 'Événement';
  return Number.isInteger(entry?.version) ? `${base} — v${entry.version}` : base;
}

// Résumé lisible ; les champs absents (masqués par le service) ne sont jamais remplacés par une valeur inventée.
export function entrySummary(entry) {
  if (!entry) return '';
  switch (entry.kind) {
    case 'published': {
      const parts = [];
      if (entry.previous_version) parts.push(`remplace la v${entry.previous_version}`);
      if (Number.isInteger(entry.recipients_count)) parts.push(plural(entry.recipients_count, 'destinataire'));
      if (entry.includes_you) parts.push('vous inclut');
      return parts.join(' · ');
    }
    case 'recipients_updated': {
      const parts = [];
      if (Number.isInteger(entry.previous_count) && Number.isInteger(entry.recipients_count)) {
        parts.push(`${entry.previous_count} → ${entry.recipients_count} destinataire${entry.recipients_count > 1 ? 's' : ''}`);
      }
      if (entry.includes_you) parts.push('vous inclut');
      return parts.join(' · ');
    }
    case 'assessed':
      if (!entry.verdict) return 'Détail réservé au producteur et aux destinataires de cette version.';
      return `${VERDICT_LABELS[entry.verdict] ?? entry.verdict}${Number.isInteger(entry.confidence) ? ` · confiance ${entry.confidence} %` : ''}`;
    case 'withdrawn':
      return 'Plus aucune nouvelle réception possible.';
    default:
      return '';
  }
}

const plural = (n, word) => `${n} ${word}${n > 1 ? 's' : ''}`;

// État de l'index : la chronologie confirmée peut être incomplète si l'index est en retard ou dégradé.
export function indexNotice(index) {
  if (!index) return null;
  if (index.degraded) return 'Index dégradé : des entrées confirmées peuvent manquer.';
  if (!index.up_to_date) {
    return Number.isInteger(index.lag_blocks)
      ? `Index en retard de ${plural(index.lag_blocks, 'bloc')} : les dernières entrées peuvent manquer.`
      : 'État de l’index inconnu : la chronologie peut être incomplète.';
  }
  return null;
}

export function describeTimelineProblem(status, code) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de consulter une chronologie.';
  if (status === 404) return 'Aucune entrée confirmée ni opération en cours pour cette publication.';
  if (status === 422) return 'Identifiant de publication invalide (0x + 64 hexadécimaux).';
  if (status === 503 || code === 'CHAIN_UNREACHABLE') return 'Registre ou index injoignable : aucune chronologie affichée.';
  return 'Lecture de la chronologie impossible pour le moment.';
}
