// Suspension d'une entreprise par le coordinateur (US-035). Module pur, testable avec node --test.
const ORG_ID = /^0x[0-9a-f]{64}$/;

export const SUSPENSION_STATES = {
  pending: 'En préparation', submitted: 'Transaction soumise', confirmed: 'Confirmée, registre à vérifier',
  unknown: 'Résultat inconnu', effective: 'Suspension effective', failed: 'Échec : statut inchangé',
};

export function statusUrl(orgId) {
  if (!ORG_ID.test(orgId)) throw new Error('Organisation invalide');
  return `/api/v1/admin/organizations/${orgId}/status`;
}

// Le motif est obligatoire ; la même clé sert à suivre la transaction sans la dupliquer.
export function suspensionRequest(operationKey, reason) {
  const text = String(reason ?? '').trim();
  if (!text || text.length > 500) return null;
  return {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operationKey },
    body: JSON.stringify({ status: 'suspended', reason: text }),
  };
}

// Suivi utile tant que la décision n'est ni effective ni en échec.
export const needsFollowUp = (change) => Boolean(change && !['effective', 'failed'].includes(change.state));
