export const AUDIT_PATH = '/api/v1/auth/audit';
export const OUTCOME_LABELS = {
  started: 'Résultat inconnu', succeeded: 'Requête réussie', accepted: 'Acceptée, en cours',
  denied: 'Refusée', failed: 'Échec de la requête',
};
export const AUDIT_ACTIONS = {
  publishDraft: 'Publier un brouillon', retryDraftPublication: 'Reprendre une publication',
  withdrawPublication: 'Retirer une publication', updatePublicationRecipients: 'Modifier les destinataires',
  createDraft: 'Préparer un brouillon', startReception: 'Récupérer un paquet', confirmImport: 'Importer dans MISP',
  createEvent: 'Créer un événement', enrichEvent: 'Enrichir un événement',
  createUser: 'Inviter un collaborateur', updateUserRole: 'Modifier un collaborateur', reissueInvitation: 'Renouveler une invitation',
  updateMispConfig: 'Configurer MISP', diagnoseMisp: 'Diagnostiquer MISP',
  declareOwnEncryptionKey: 'Déclarer une clé', publishProvisionedEncryptionKey: 'Publier une clé provisionnée',
  submitAssessment: 'Soumettre une évaluation', decideMembership: 'Décider une adhésion',
  setOrgStatus: 'Changer le statut d’une organisation', logout: 'Fermer une session',
};

export function auditUrl({ action = '', outcome = '', user_id = '', before = null } = {}) {
  const query = new URLSearchParams({ limit: '25' });
  for (const [key, value] of Object.entries({ action, outcome, user_id, before })) {
    if (value !== '' && value !== null) query.set(key, String(value));
  }
  return `${AUDIT_PATH}?${query}`;
}

export function auditProblem(status) {
  if (status === 401) return 'Votre session a expiré. Reconnectez-vous.';
  if (status === 403) return 'Ce journal est réservé aux administrateurs de votre organisation.';
  if (status === 422) return 'Filtres invalides : vérifiez l’identifiant utilisateur (UUID).';
  return 'Journal indisponible. Réessayez plus tard.';
}
