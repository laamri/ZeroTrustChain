// Clé publique de chiffrement de l'organisation et annuaire des destinataires vérifiés (US-020).
// Module pur (sans React ni fetch) : testable avec `node --test`.

export const KEY_PATH = '/api/v1/sharing/encryption-key';
export const DIRECTORY_PATH = '/api/v1/sharing/directory';

const FINGERPRINT = /^0x[0-9a-f]{64}$/;

// Empreinte lisible par groupes de 4, pour une comparaison à voix haute avec le coordinateur.
export function groupFingerprint(value) {
  if (!FINGERPRINT.test(value ?? '')) return '';
  return value.slice(2).match(/.{4}/g).join(' ');
}

export function keyStateLabel(state) {
  if (!state) return '';
  return state.published ? 'Publiée dans l’annuaire du coordinateur' : 'Non publiée localement : les nouveaux partages utilisent encore la clé courante de l’annuaire, si elle existe.';
}

// Une clé locale déjà déclarée est immuable. Une rotation provisionne un nouveau kid (US-036).
export function canPublish(state) {
  return Boolean(state && !state.published && FINGERPRINT.test(state.fingerprint_sha256 ?? ''));
}

export function describeKeyProblem(status, problem = null) {
  const code = problem?.code;
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (code === 'ROLE_FORBIDDEN') return 'Action réservée à l’administrateur de l’organisation.';
  if (code === 'ORG_NOT_ACTIVE') return 'Votre organisation n’est pas active dans le registre : publication impossible.';
  if (code === 'CONFLICT') return 'Une clé est déjà publiée pour votre organisation ; son remplacement relève de la rotation.';
  if (code === 'IDEMPOTENCY_CONFLICT') return 'Demande déjà utilisée avec un autre contenu : réessayez.';
  if (code === 'VALIDATION_FAILED') return 'La clé locale ne correspond pas à la clé approuvée lors de l’admission.';
  if (code === 'ACCESS_DENIED') return problem?.detail ?? 'Le coordinateur a refusé la demande.';
  if (status === 503) return problem?.detail ?? 'Annuaire du coordinateur indisponible : réessayez plus tard.';
  return 'Action impossible pour le moment.';
}

// Tri stable : votre organisation d'abord, puis par nom affiché.
export function sortDirectory(items) {
  return [...(items ?? [])].sort((a, b) => (b.own - a.own) || a.display_name.localeCompare(b.display_name, 'fr'));
}
