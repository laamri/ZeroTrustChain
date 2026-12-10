export const DIRECTORY_KEY_PATH = '/api/v1/sharing/directory/encryption-key';

export function directoryReadPath(orgId, kid) {
  if (!/^0x[0-9a-f]{64}$/.test(orgId) || !/^[a-z0-9-]{3,64}$/.test(kid)) throw new Error('Invalid reference');
  return `/api/v1/sharing/directory/organizations/${orgId}/encryption-keys/${kid}`;
}

// The browser sends a command only. The backend obtains keys and identity from local provisioned files.
export function publicationRequest(operationId) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(operationId)) {
    throw new Error('Invalid operation');
  }
  return { method: 'POST', body: JSON.stringify({ operation_id: operationId }),
    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operationId } };
}

export function sameDirectoryEntry(saved, read) {
  const fields = ['org_id', 'publisher_account', 'kid', 'alg', 'modulus_bits', 'public_key_pem', 'fingerprint_sha256', 'not_before'];
  return Boolean(saved && read && fields.every((name) => saved[name] !== undefined && saved[name] === read[name]));
}

export function directoryProblem(status, code) {
  const messages = {
    ORG_NOT_ACTIVE: "L'organisation appelante ou destinataire n'est pas active dans le registre.",
    ACCESS_DENIED: "L'identité ou le compte ne correspond pas à l'admission vérifiée.",
    ROLE_FORBIDDEN: "Cette déclaration est réservée à l'administrateur de l'organisation.",
    CONFLICT: 'Une clé est déjà publiée. Son remplacement exige une procédure distincte.',
    IDEMPOTENCY_CONFLICT: "Cette opération a déjà été utilisée avec une autre déclaration.",
    VALIDATION_FAILED: "La clé ou la commande ne correspond pas à la déclaration approuvée.",
    CHAIN_UNREACHABLE: 'Le registre est indisponible. Réessayez plus tard.',
    CLOCK_SKEW: "L'horloge du service doit être synchronisée par l'opérateur.",
    SIGNATURE_INVALID: "La signature de l'organisation n'a pas pu être vérifiée.",
    REPLAY_DETECTED: 'La requête signée a déjà été utilisée. Relancez la commande.',
  };
  if (messages[code]) return messages[code];
  if (status === 401) return 'Session ou délégation expirée. Reconnectez-vous avant de réessayer.';
  if (status === 404) return 'Cette référence de clé est inconnue.';
  return "Annuaire indisponible ou configuration opérateur incomplète (admission, enrôlement Gateway ou clés).";
}
