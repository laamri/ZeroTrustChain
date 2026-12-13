import { normalizeId } from './timeline.js';

export function correctionUrl(publicationId, version) {
  const pub = normalizeId(publicationId), v = Number(version);
  return pub && Number.isInteger(v) && v >= 1 && v <= 65535
    ? `/api/v1/sharing/publications/${pub}/versions/${v}/correction` : null;
}

export function initialCorrectionSelection(event, context, attributeBlock) {
  return event.attributes.filter((attr) => context.selected_attribute_uuids.includes(attr.uuid)
    && !attributeBlock(attr)).map((attr) => attr.uuid);
}

export function describeCorrectionProblem(status, problem) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Seul le producteur, avec un rôle d’analyste ou d’administrateur, peut corriger cette publication.';
  if (status === 404) return 'Version ou événement source local introuvable.';
  if (status === 409) return problem?.detail ?? 'Une version plus récente ou une correction existe déjà. Actualisez la chronologie.';
  if (status === 503) return 'Registre indisponible : aucune correction préparée.';
  return 'Correction indisponible pour le moment.';
}
