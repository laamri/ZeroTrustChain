// Demandes d'adhésion (US-014) et admission (US-015) : logique sans interface, testable avec `node --test`.
// Le contrôle réel est fait par le service admin ; ces fonctions évitent seulement des allers-retours.

export const MEMBERSHIP_PATH = '/api/v1/admin/membership-requests';
export const STATUS_LABELS = {
  pending: 'En attente', approving: 'Approbation en cours', approved: 'Approuvée', rejected: 'Refusée',
};
export const TX_STATE_LABELS = {
  unknown: 'Résultat inconnu', pending: 'En préparation', submitted: 'Soumise', confirmed: 'Confirmée',
  reverted: 'Revertée', failed: 'Échouée',
};
const ORG_SLUG = /^org-[a-z0-9]+(-[a-z0-9]+)*$/;

const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

// Date RFC 3339 UTC à la seconde, comme l'exige le contrat (suffixe Z, sans millisecondes).
export function utcSeconds(date = new Date()) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// Empreinte normative d'une clé publique : 0x + SHA-256 du DER SPKI (indépendante des fins de ligne).
export async function spkiFingerprint(pem) {
  const body = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', der));
  return `0x${Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

function normalizedPem(pem) {
  const trimmed = pem.trim().replace(/\r\n/g, '\n');
  return `${trimmed}\n`;
}

// Corps du dépôt, conforme au requestBody de requestMembership (admin.openapi.yaml v1).
export async function buildMembershipRequest(form, now = new Date()) {
  const notBefore = utcSeconds(now);
  const pem = normalizedPem(form.encryptionPem);
  return {
    legal_name: form.legalName.trim(),
    contact_email: form.contactEmail.trim(),
    display_name: form.displayName.trim(),
    exchange_endpoint: form.exchangeEndpoint.trim(),
    encryption_key: {
      kid: form.encryptionKid.trim(),
      alg: 'RSA-OAEP-256',
      public_key_pem: pem,
      fingerprint_sha256: await spkiFingerprint(pem),
      not_before: notBefore,
    },
    request_signing_key: {
      kid: form.signingKid.trim(),
      alg: 'Ed25519',
      public_key: form.signingPublicKey.trim(),
      not_before: notBefore,
    },
    publisher_account: form.publisherAccount.trim(),
  };
}

const FIELD_LABELS = {
  '/legal_name': 'Raison sociale',
  '/contact_email': 'E-mail de contact',
  '/display_name': "Nom d'affichage",
  '/exchange_endpoint': "Point d'échange (https://)",
  '/encryption_key': 'Clé de chiffrement',
  '/request_signing_key': 'Clé de signature des requêtes',
  '/publisher_account': 'Compte de publication',
  '/org_slug': 'Identifiant court',
  '/reason': 'Motif',
  '/documents_verified': 'Justificatifs vérifiés',
  '/account_proof': 'Preuve de contrôle du compte',
};

export function fieldLabel(pointer) {
  const key = Object.keys(FIELD_LABELS).find((p) => pointer === p || pointer.startsWith(`${p}/`));
  return key ? FIELD_LABELS[key] : 'Demande';
}

// Message lisible pour une erreur problem+json ; n'affiche jamais une valeur saisie.
export function describeProblem(status, problem, retryAfter) {
  if (status === 429) {
    const minutes = retryAfter ? Math.ceil(Number(retryAfter) / 60) : null;
    return `Trop de demandes. Réessayez${minutes ? ` dans ${minutes} min` : ' plus tard'}.`;
  }
  if (status === 409) {
    if (problem?.detail && !problem?.errors) return problem.detail;
    const fields = (problem?.errors ?? []).map((e) => fieldLabel(e.pointer));
    return `${problem?.detail ?? 'Une demande est déjà active pour cette entreprise.'}${fields.length ? ` (${fields.join(', ')})` : ''}`;
  }
  if (status === 503) return 'Registre ou service blockchain indisponible : réessayez plus tard.';
  if (status === 422) {
    const fields = [...new Set((problem?.errors ?? []).map((e) => fieldLabel(e.pointer)))];
    return `Champs à corriger : ${fields.length ? fields.join(', ') : 'demande invalide'}.`;
  }
  if (status === 401) return 'Identifiant de demande ou jeton de suivi invalide ou expiré.';
  if (status === 403) return 'Action réservée au coordinateur.';
  return 'Service indisponible pour le moment.';
}

// Requête de suivi : le jeton part dans Authorization, jamais dans l'URL.
export function trackingRequest(requestId, token) {
  const id = requestId.trim().toLowerCase();
  const secret = token.trim();
  if (!REQUEST_ID.test(id) || !TOKEN.test(secret)) return null;
  return { url: `${MEMBERSHIP_PATH}/${id}/status`, headers: { Authorization: `Bearer ${secret}` } };
}

// Preuve de contrôle du compte (ADR-001 D13) : défi puis signature, toujours avec le jeton de suivi.
// La signature EIP-191 est produite hors du navigateur, avec la clé du compte de publication.
export function accountProofRequests(requestId, token) {
  const tracking = trackingRequest(requestId, token);
  if (!tracking) return null;
  const base = tracking.url.replace(/\/status$/, '');
  return {
    challenge: { url: `${base}/account-challenge`, headers: tracking.headers },
    proof: { url: `${base}/account-proof`, headers: { ...tracking.headers, 'Content-Type': 'application/json' } },
  };
}

export function proofBody(nonce, signature) {
  const value = signature.trim();
  if (!/^0x[0-9a-fA-F]{130}$/.test(value)) return null;
  return { nonce, signature: value };
}

// Corps de la décision du coordinateur (decideMembership) ; null si incomplet.
export function buildDecision(form) {
  const reason = form.reason.trim();
  if (!reason) return null;
  if (form.decision === 'reject') return { decision: 'reject', reason };
  const slug = form.orgSlug.trim();
  if (!ORG_SLUG.test(slug) || form.documentsVerified !== true) return null;
  return { decision: 'approve', reason, org_slug: slug, documents_verified: true };
}

export function newIdempotencyKey() {
  return globalThis.crypto.randomUUID();
}
