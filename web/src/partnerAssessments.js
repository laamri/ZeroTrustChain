import { VERDICTS, ownAssessmentUrl, assessmentConfirmed, assessmentLabel } from './assessment.js';
export { VERDICTS, ownAssessmentUrl };
const ID = /^0x[0-9a-f]{64}$/;
export function partnerAssessmentsUrl(publicationId, version) {
  if (!ID.test(publicationId) || !Number.isInteger(version) || version < 1 || version > 65535) throw new Error('Version invalide');
  return `/api/v1/sharing/publications/${publicationId}/versions/${version}/assessments`;
}
export function partnerJustificationUrl(publicationId, version, assessor) {
  if (!ID.test(assessor)) throw new Error('Organisation invalide');
  return `${partnerAssessmentsUrl(publicationId, version)}/${assessor}/justification`;
}
export function validOpinion(row, pub, version) {
  return Boolean(row && row.publication_id === pub && row.version === version && ID.test(row.assessor_org_id)
    && ID.test(row.justification_sha256) && Object.hasOwn(VERDICTS, row.verdict)
    && Number.isInteger(row.confidence) && row.confidence >= 0 && row.confidence <= 100
    && typeof row.created_at === 'string' && !Object.hasOwn(row, 'state'));
}
export function validOpinionList(data, pub, version) {
  return Boolean(data?.source === 'registry' && data.publication_id === pub && data.version === version
    && Array.isArray(data.items) && data.items.length <= 33
    && data.items.every(item => validOpinion(item.assessment, pub, version)
      && ['eligible', 'restricted'].includes(item.justification_access))
    && new Set(data.items.map(item => item.assessment.assessor_org_id)).size === data.items.length);
}
export const hasDisagreement = (items) => new Set(items.map(item => item.assessment.verdict)).size > 1;
export function matchesVerifiedDetail(data, expected) {
  return Boolean(validOpinion(data?.assessment, expected.publication_id, expected.version)
    && ['assessor_org_id', 'justification_sha256', 'verdict', 'confidence'].every(field => data.assessment[field] === expected[field])
    && data.integrity?.match === true && data.integrity.expected_sha256 === expected.justification_sha256
    && data.integrity.computed_sha256 === expected.justification_sha256
    && typeof data.justification === 'string' && [...data.justification].length >= 10 && [...data.justification].length <= 4000);
}
export function localOpinionNotice(task, items) {
  if (!task) return null;
  const registered = items.some(item => ['assessor_org_id', 'justification_sha256', 'verdict', 'confidence', 'version']
    .every(field => item.assessment[field] === task[field]));
  if (assessmentConfirmed(task)) return registered ? null : 'Reçu local confirmé ; avis en attente de relecture concordante dans le registre.';
  return assessmentLabel(task);
}
