// Retrait d'une publication par son producteur (US-039). Module pur : testable avec `node --test`.
// L'écran ne déclare jamais une publication retirée de lui-même : seul l'état `confirmed` renvoyé par le
// service (reçu confirmé du registre) l'affiche comme retirée.
import { normalizeId } from './timeline.js';

export const MAX_REASON = 280;

export function withdrawUrl(publicationId, version) {
  const id = normalizeId(publicationId);
  const v = Number(version);
  if (!id || !Number.isInteger(v) || v < 1 || v > 65535) return null;
  return `/api/v1/sharing/publications/${id}/versions/${v}/withdraw`;
}

export function withdrawalUrl(publicationId) {
  const id = normalizeId(publicationId);
  return id ? `/api/v1/sharing/publications/${id}/withdrawal` : null;
}

// Le registre retire la publication entière : on cite sa dernière version confirmée.
export function latestVersion(entries) {
  const versions = (entries ?? []).filter((e) => e?.kind === 'published' && Number.isInteger(e.version)).map((e) => e.version);
  return versions.length ? Math.max(...versions) : null;
}

export function normalizeReason(text) {
  return String(text ?? '').split(/\s+/).filter(Boolean).join(' ');
}

export function reasonError(text) {
  const reason = normalizeReason(text);
  if (reason.length < 3) return 'Indiquez le motif du retrait (3 caractères minimum).';
  if (reason.length > MAX_REASON) return `Motif trop long (${MAX_REASON} caractères maximum).`;
  return null;
}

export const WITHDRAWAL_STATES = {
  pending: { label: 'Envoi en cours : issue encore inconnue', tone: 'pending', final: false },
  submitted: { label: 'Transaction envoyée, en attente de confirmation', tone: 'pending', final: false },
  confirmed: { label: 'Retrait confirmé dans le registre', tone: 'up', final: true },
  reverted: { label: 'Transaction rejetée : la publication reste active', tone: 'down', final: true },
  failed: { label: 'Retrait non envoyé : la publication reste active', tone: 'down', final: true },
};

// Un nouvel essai n'est proposé qu'après un échec définitif (jamais pendant qu'un retrait est en cours).
export const canRetry = (task) => !task || task.state === 'reverted' || task.state === 'failed';

export function describeWithdrawProblem(status, code) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (code === 'ORG_NOT_ACTIVE') return 'Organisation suspendue dans le registre : retrait impossible.';
  if (status === 403) return 'Seule l’organisation autrice, avec un rôle d’analyste ou d’administrateur, peut retirer cette publication.';
  if (status === 404) return 'Publication inconnue du registre.';
  if (code === 'IDEMPOTENCY_CONFLICT') return 'Demande déjà envoyée avec un autre motif.';
  if (status === 409) return 'Publication déjà retirée, ou retrait déjà en cours.';
  if (status === 422) return 'Motif ou version invalide.';
  if (status === 503) return 'Registre blockchain injoignable : rien n’a été envoyé.';
  return 'Retrait impossible pour le moment.';
}
