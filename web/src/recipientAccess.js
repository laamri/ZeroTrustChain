import { normalizeId } from './timeline.js';

export const ACCESS_STATES = {
  pending: { label: 'Demande enregistrée, confirmation à vérifier', tone: 'pending' },
  submitted: { label: 'Modification envoyée, en attente de confirmation', tone: 'pending' },
  confirmed: { label: 'Modification confirmée dans le registre', tone: 'up' },
  reverted: { label: 'Transaction rejetée : droits précédents conservés', tone: 'down' },
  failed: { label: 'Modification échouée : droits précédents conservés', tone: 'down' },
};

export const accessPending = (operation) => Boolean(operation && !['confirmed', 'reverted', 'failed'].includes(operation.state));

export function recipientsUrl(publicationId, version) {
  const id = normalizeId(publicationId);
  const v = Number(version);
  return id && Number.isInteger(v) && v >= 1 && v <= 65535
    ? `/api/v1/sharing/publications/${id}/versions/${v}/recipients` : null;
}

export function publishedVersions(entries = []) {
  return [...new Set(entries.filter((e) => e?.kind === 'published' && Number.isInteger(e.version)
    && e.version >= 1 && e.version <= 65535).map((e) => e.version))].sort((a, b) => a - b);
}

export function recipientError(recipients) {
  if (!Array.isArray(recipients) || recipients.length < 1) {
    return 'Conservez au moins un destinataire. Pour arrêter tout partage, retirez la publication.';
  }
  if (recipients.length > 32) return '32 destinataires au maximum.';
  if (recipients.some((r) => typeof r !== 'string' || normalizeId(r) !== r)
    || new Set(recipients).size !== recipients.length) return 'Liste de destinataires invalide.';
  return null;
}

export function sameRecipients(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
  const expected = [...b].sort();
  return [...a].sort().every((r, i) => r === expected[i]);
}

export function accessRequest(operationId, recipients) {
  if (recipientError(recipients) || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(operationId)) return null;
  return { method: 'PUT', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operationId },
    body: JSON.stringify({ recipients: [...recipients].sort() }) };
}

export function describeAccessProblem(status, code) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (code === 'ORG_NOT_ACTIVE') return 'Organisation suspendue : modification impossible.';
  if (status === 403) return 'Seul le producteur, avec un rôle d’analyste ou d’administrateur, peut modifier les destinataires.';
  if (status === 404) return 'Publication ou version inconnue.';
  if (status === 409) return 'Une modification est déjà en cours, les droits sont identiques ou la publication est retirée. Actualisez les droits.';
  if (status === 410) return 'Impossible de préparer une enveloppe compatible : aucun droit envoyé.';
  if (status === 422) return 'Vérifiez les destinataires et leurs clés dans l’annuaire.';
  if (status === 503) return 'Registre ou annuaire indisponible. Vérifiez la demande avant de la reprendre.';
  return 'Modification indisponible. Vérifiez la demande avant de la reprendre.';
}
