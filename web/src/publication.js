// Publication d'un brouillon et suivi de son état (US-026).
// Module pur (sans React ni fetch) : testable avec `node --test`.

import { draftUrl } from './drafts.js';

export const STEPS = [
  { state: 'prepared', label: 'Paquet chiffré et stocké' },
  { state: 'submitted', label: 'Transaction soumise au registre' },
  { state: 'confirmed', label: 'Preuve confirmée' },
  { state: 'available', label: 'Disponible pour les destinataires' },
];
const ORDER = ['draft', 'prepared', 'submitted', 'confirmed', 'available'];

export const STATE_LABELS = {
  draft: 'Brouillon (non publié)',
  prepared: 'Chiffrement terminé, transaction en préparation',
  submitted: 'Transaction soumise, confirmation en attente',
  confirmed: 'Preuve confirmée, vérification du paquet',
  available: 'Disponible',
  failed: 'Échec',
  unavailable: 'Preuve confirmée mais paquet absent',
};

export const publishUrl = (id) => {
  const url = draftUrl(id);
  return url ? `${url}/publish` : null;
};

// Plus rien ne changera sans nouvelle action : on arrête de relire l'état.
export const isFinal = (state) => ['available', 'failed', 'unavailable'].includes(state);

// Seuls les états terminaux autorisés par le serveur sont présentés comme un succès.
export const isSuccess = (draft) => draft?.state === 'available' && Number.isInteger(draft?.tx?.block_number);

// Étapes affichées : faite, en cours, en échec ou à venir. Un échec est rattaché à l'étape suivant
// la dernière atteinte (failure.at_state).
export function steps(draft) {
  const state = draft?.state ?? 'draft';
  const reached = state === 'failed' ? ORDER.indexOf(draft.failure?.at_state ?? 'draft')
    : state === 'unavailable' ? ORDER.indexOf('confirmed') : ORDER.indexOf(state);
  return STEPS.map((step, i) => {
    const index = i + 1;
    let status = 'todo';
    if (index <= reached) status = 'done';
    else if (index === reached + 1) {
      if (state === 'failed' || state === 'unavailable') status = 'failed';
      else if (state !== 'draft') status = 'current';
    }
    return { ...step, status };
  });
}

export function describePublishProblem(status, problem = null) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de publier ce brouillon.';
  if (status === 404) return 'Brouillon introuvable.';
  if (status === 409) return 'Cette demande a déjà servi pour un autre brouillon : rechargez la page.';
  if (status === 422) return problem?.detail ?? 'Demande de publication invalide.';
  return 'Erreur inattendue : rechargez la page pour voir l’état réel de la publication.';
}

export function failureText(draft) {
  if (draft?.state === 'unavailable') {
    return 'La preuve est confirmée dans le registre mais le paquet chiffré est introuvable : contactez l’administrateur.';
  }
  if (draft?.state !== 'failed' || !draft.failure) return null;
  const retry = draft.failure.retryable ? ' Vous pouvez préparer un nouveau brouillon une fois le service rétabli.' : '';
  return `${draft.failure.message}${retry}`;
}

// US-037 : relance habilitée d'une publication en échec, ou revérification d'un paquet indisponible.
export const retryUrl = (id) => publishUrl(id)?.replace(/\/publish$/, '/retry') ?? null;
export const canRetry = (draft) => draft?.state === 'unavailable'
  || (draft?.state === 'failed' && draft?.failure?.at_state !== undefined);
export const retryLabel = (draft) => (draft?.state === 'unavailable'
  ? 'Revérifier le paquet' : 'Relancer la publication');
