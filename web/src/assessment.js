export const ASSESSMENTS_PATH = '/api/v1/sharing/assessments';
export const VERDICTS = {
  corroborated: 'Corroboré', plausible: 'Plausible', doubtful: 'Douteux', false_positive: 'Faux positif',
};
export const ASSESSMENT_STATES = {
  preparing: 'Préparation interrompue : reprendre la même demande',
  pending: 'Résultat à vérifier', submitted: 'Transaction en attente', confirmed: 'Avis confirmé',
  reverted: 'Transaction rejetée : avis non confirmé', failed: 'Échec : avis non confirmé',
};
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PUB = /^0x[0-9a-f]{64}$/;
export const assessmentConfirmed = (task) => task?.state === 'confirmed' && Boolean(task.tx?.tx_hash)
  && Number.isInteger(task.tx?.block_number) && Boolean(task.tx?.confirmed_at);
export const assessmentPending = (task) => ['pending', 'submitted'].includes(task?.state)
  || (task?.state === 'confirmed' && !assessmentConfirmed(task));
export const assessmentLabel = (task) => task?.state === 'confirmed' && !assessmentConfirmed(task)
  ? 'Confirmation à vérifier' : ASSESSMENT_STATES[task?.state] ?? 'Résultat inconnu';
export const ownAssessmentUrl = (pub, version) => {
  if (!PUB.test(pub) || !Number.isInteger(version) || version < 1 || version > 65535) throw new Error('Version invalide');
  return `${ASSESSMENTS_PATH}?publication_id=${pub}&version=${version}`;
};
export const assessmentTaskUrl = (operation) => {
  if (!UUID4.test(operation)) throw new Error('Opération invalide');
  return `${ASSESSMENTS_PATH}/${operation}`;
};
export function assessmentError(body) {
  if (!body || !PUB.test(body.publication_id) || !Number.isInteger(body.version) || body.version < 1 || body.version > 65535)
    return 'Référence de publication invalide.';
  if (!Object.hasOwn(VERDICTS, body.verdict)) return 'Choisissez un verdict.';
  if (!Number.isInteger(body.confidence) || body.confidence < 0 || body.confidence > 100) return 'Confiance attendue entre 0 et 100.';
  if (typeof body.justification !== 'string' || body.justification.trim().length < 10 || body.justification.trim().length > 4000)
    return 'Observations et justification : 10 à 4 000 caractères non vides.';
  return null;
}
export function assessmentRequest(operation, body) {
  if (!UUID4.test(operation) || assessmentError(body)) throw new Error('Évaluation invalide');
  return { method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operation },
    body: JSON.stringify({ publication_id: body.publication_id, version: body.version, verdict: body.verdict,
      confidence: body.confidence, justification: body.justification.trim() }) };
}
export function assessmentProblem(status, code) {
  if (code === 'IDEMPOTENCY_CONFLICT') return 'Cette demande ne correspond plus à la première tentative. Retrouvez son état avant un nouvel envoi.';
  if (status === 403) return 'Une réception vérifiée et un rôle analyste ou admin-org sont nécessaires pour évaluer.';
  if (status === 404 || status === 410) return 'Cette version n’est plus accessible pour une nouvelle évaluation.';
  if (status === 409) return 'Une évaluation existe déjà ou la copie vérifiée est altérée. Actualisez son état.';
  if (status === 422) return 'Vérifiez le verdict, la confiance et la justification.';
  return 'Service indisponible : le résultat reste à vérifier. Reprenez la même demande.';
}
