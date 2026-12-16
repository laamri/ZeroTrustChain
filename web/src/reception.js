// Réception d'un paquet (US-031). Module pur, testable avec node --test.
export const RECEPTIONS_PATH = '/api/v1/sharing/receptions';
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export const RECEPTION_STATES = {
  discovered: 'Découverte', fetched: 'Récupérée', verified: 'Vérifiée', imported: 'Importée', rejected: 'Refusée',
};

export const retryReceptionUrl = (id) => {
  if (!UUID4.test(id)) throw new Error('Réception invalide');
  return `${RECEPTIONS_PATH}/${id}/retry`;
};
export const receptionHistoryUrl = (publicationId, version) =>
  `${RECEPTIONS_PATH}?publication_id=${encodeURIComponent(publicationId)}&version=${version}`;

export const REJECTION_TEXT = {
  HASH_MISMATCH: 'Empreinte différente de la preuve du registre : paquet altéré ou substitué.',
  DECRYPT_FAILED: 'Déchiffrement impossible : enveloppe, clé ou contexte incompatible.',
  FORMAT_INVALID: 'Format du paquet invalide.',
  ACCESS_DENIED: 'Le producteur refuse la transmission.',
  ORG_NOT_ACTIVE: 'Organisation inactive pour le producteur.',
  PACKAGE_UNAVAILABLE: 'Paquet retiré ou indisponible chez le producteur.',
};

export function receptionRequest(operationId, publicationId, version) {
  if (!UUID4.test(operationId)) throw new Error('Opération invalide');
  if (!/^0x[0-9a-f]{64}$/.test(publicationId) || !Number.isInteger(version)) throw new Error('Référence invalide');
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operationId },
    body: JSON.stringify({ publication_id: publicationId, version }),
  };
}

export function previewUrl(importId) {
  if (!UUID4.test(importId)) throw new Error('Réception invalide');
  return `${RECEPTIONS_PATH}/${importId}/preview`;
}

// Le contenu n'est jamais montré sans vérification réussie.
export const canPreview = (task) => Boolean(task && ['verified', 'imported'].includes(task.state)
  && task.verification?.match === true);

export function describeReceptionProblem(status, code) {
  if (code === 'PRODUCER_UNAVAILABLE') return 'Producteur injoignable : réessayez plus tard (la tâche reprendra).';
  if (code === 'CHAIN_UNREACHABLE') return 'Registre ou annuaire indisponible : réessayez plus tard.';
  if (status === 404) return 'Aucune preuve confirmée destinée à votre organisation.';
  if (status === 403) return 'Votre rôle ne permet pas de récupérer un paquet.';
  if (status === 409) return 'Réception en conflit ou copie locale altérée : relancez la réception.';
  return 'Réception impossible.';
}

// Import MISP (US-032) : seulement après une vérification réussie, jamais pour une réception refusée.
export const canImport = (task) => Boolean(task && task.state === 'verified' && task.verification?.match === true);

export function importUrl(importId) {
  if (!UUID4.test(importId)) throw new Error('Réception invalide');
  return `${RECEPTIONS_PATH}/${importId}/import`;
}

export function importRequest(operationId, previousImportId = null) {
  if (!UUID4.test(operationId)) throw new Error('Opération invalide');
  if (previousImportId !== null && !UUID4.test(previousImportId)) throw new Error('Version précédente invalide');
  return { method: 'POST', headers: { 'Idempotency-Key': operationId, ...(previousImportId ? { 'Content-Type': 'application/json' } : {}) },
    ...(previousImportId ? { body: JSON.stringify({ accept_update: true, previous_import_id: previousImportId }) } : {}) };
}

export function comparisonUrl(importId) {
  if (!UUID4.test(importId)) throw new Error('Réception invalide');
  return `${RECEPTIONS_PATH}/${importId}/comparison`;
}

export function attributeSummary(item) {
  return `${item.type} ${item.value} · ${item.category ?? '—'} · IDS ${item.to_ids ? 'oui' : 'non'}${item.comment ? ` · ${item.comment}` : ''}`;
}

export function describeImportProblem(status, code) {
  if (status === 503 || code === 'MISP_UNREACHABLE') return 'MISP local indisponible : rien n’a été importé, réessayez.';
  if (status === 409) return 'Import impossible : la réception n’est pas (ou plus) vérifiée.';
  if (status === 403) return 'Votre rôle ne permet pas d’importer.';
  return 'Import impossible.';
}
