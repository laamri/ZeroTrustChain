// Enrichissement d'un événement local (US-034) : observations, confiance, références, ATT&CK.
// Module pur (sans React ni fetch) : testable avec `node --test`.
import { eventUrl } from './events.js';

export const ATTACK_PATH = '/api/v1/cti/attack-techniques';
export const enrichmentsUrl = (uuid) => {
  const url = eventUrl(uuid);
  return url ? `${url}/enrichments` : null;
};

export const CONFIDENCE_LABELS = { faible: 'Faible', moderee: 'Modérée', elevee: 'Élevée' };
export const MIN_JUSTIFICATION = 10;

// Une confiance absente ou faible n'est jamais présentée comme une certitude.
export function confidenceSummary(confidence) {
  if (!confidence) return 'Confiance non évaluée : à considérer comme non confirmé.';
  if (confidence.level === 'faible') return 'Confiance faible : hypothèse à confirmer.';
  return `Confiance ${CONFIDENCE_LABELS[confidence.level]?.toLowerCase() ?? 'inconnue'} (jugement de l’analyste, pas une certitude).`;
}

export const EMPTY_ENRICHMENT = {
  observation: '', observedOn: '', level: '', justification: '', reference: '', techniqueId: '', techniqueWhy: '',
};

export function buildEnrichment(form, today) {
  const errors = {};
  const body = {};
  const observation = form.observation.trim();
  if (observation) {
    body.observations = [{ text: observation, ...(form.observedOn ? { observed_on: form.observedOn } : {}) }];
    if (form.observedOn && today && form.observedOn > today) errors['/observations/0/observed_on'] = 'Date future.';
  }
  if (form.level || form.justification.trim()) {
    if (!CONFIDENCE_LABELS[form.level]) errors['/confidence/level'] = 'Choisissez un niveau.';
    if (form.justification.trim().length < MIN_JUSTIFICATION) {
      errors['/confidence/justification'] = `Justification obligatoire (${MIN_JUSTIFICATION} caractères au moins).`;
    }
    body.confidence = { level: form.level, justification: form.justification.trim() };
  }
  const reference = form.reference.trim();
  if (reference) {
    let ok = false;
    try { ok = ['http:', 'https:'].includes(new URL(reference).protocol); } catch { ok = false; }
    if (!ok) errors['/references/0'] = 'URL http(s) attendue.';
    body.references = [reference];
  }
  if (form.techniqueId || form.techniqueWhy.trim()) {
    if (!form.techniqueId) errors['/techniques/0/id'] = 'Choisissez une technique du référentiel.';
    if (form.techniqueWhy.trim().length < MIN_JUSTIFICATION) {
      errors['/techniques/0/justification'] = `Justification obligatoire (${MIN_JUSTIFICATION} caractères au moins).`;
    }
    body.techniques = [{ id: form.techniqueId, justification: form.techniqueWhy.trim() }];
  }
  if (Object.keys(body).length === 0) errors[''] = 'Renseignez au moins un élément.';
  return { body, errors };
}

export function describeEnrichmentProblem(status, problem = null) {
  if (status === 403 && problem?.code === 'ACCESS_DENIED') return 'Événement reçu d’une autre organisation : il ne peut pas être modifié.';
  if (status === 403) return 'Votre rôle ne permet pas d’enrichir un événement.';
  if (status === 404) return 'Événement introuvable dans votre MISP.';
  if (status === 409 && problem?.code === 'IDEMPOTENCY_CONFLICT') return 'Cette soumission a déjà servi pour un autre contenu.';
  if (status === 422) return 'Enrichissement refusé : corrigez les champs signalés. Rien n’a été ajouté.';
  if (status === 503) return 'MISP est indisponible. Réessayez : la même soumission ne créera pas de doublon.';
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  return 'Enrichissement impossible pour le moment.';
}
