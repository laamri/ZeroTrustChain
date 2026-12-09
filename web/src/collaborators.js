// Collaborateurs de l'organisation et activation de compte (US-016).
// Module pur (sans React ni fetch) : testable avec `node --test`.

export const USERS_PATH = '/api/v1/auth/users';
export const ACTIVATIONS_PATH = '/api/v1/auth/activations';

// Rôles attribuables par un admin-org : jamais coordinator (refusé aussi par la passerelle).
export const ASSIGNABLE_ROLES = [
  { value: 'reader', label: 'Lecteur' },
  { value: 'contributor', label: 'Analyste (contributeur)' },
  { value: 'org_admin', label: "Administrateur de l'organisation" },
];

export const USER_STATUS_LABELS = {
  active: 'Actif', invited: 'Invitation en attente', invitation_expired: 'Invitation expirée', disabled: 'Désactivé',
};

const USERNAME = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const HASH_KEY = '#activation=';

export function normalizeUsername(value) {
  return value.trim().toLowerCase();
}

export function usernameError(value) {
  return USERNAME.test(normalizeUsername(value)) ? null
    : 'Identifiant : 3 à 64 caractères (a-z, 0-9, point, tiret, souligné), commençant par une lettre ou un chiffre.';
}

// Le jeton voyage dans le fragment (#) : il n'est jamais envoyé au serveur ni dans l'en-tête Referer.
export function activationLink(origin, token) {
  return `${origin}/${HASH_KEY}${token}`;
}

export function readActivationToken(hash) {
  if (!hash?.startsWith(HASH_KEY)) return null;
  const token = hash.slice(HASH_KEY.length);
  return TOKEN.test(token) ? token : null;
}

export function canReinvite(user) {
  return ['invited', 'invitation_expired', 'disabled'].includes(user.status);
}

export function describeUsersProblem(status, problem = null) {
  if (problem?.code === 'CONFLICT' && problem.detail) return problem.detail;
  if (problem?.code === 'VALIDATION_FAILED' && problem.detail) return problem.detail;
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Action réservée à l’administrateur de l’organisation.';
  if (status === 404) return 'Compte introuvable dans votre organisation.';
  if (status === 409) return 'Action impossible dans l’état actuel du compte.';
  if (status === 422) return 'Saisie invalide.';
  return 'Action impossible pour le moment.';
}

export function describeActivationProblem(status, problem = null, retryAfter = null) {
  if (status === 401) return 'Lien d’activation invalide, expiré ou déjà utilisé. Demandez une nouvelle invitation à votre administrateur.';
  if (status === 422) return problem?.detail ?? 'Le mot de passe doit contenir au moins 12 caractères.';
  if (status === 429) return `Trop de tentatives. Réessayez${retryAfter ? ` dans ${Math.ceil(Number(retryAfter) / 60)} min` : ' plus tard'}.`;
  return 'Activation impossible pour le moment.';
}
