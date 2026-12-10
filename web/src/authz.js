// Masquage des actions selon la matrice des rôles versionnée (US-009).
// Confort d'interface seulement : chaque service refuse lui-même une action non autorisée.
// Module pur (sans import de la matrice) : testable avec `node --test`.

// Rôle inconnu ou absent : aucune action (refus par défaut).
export function makeCan(matrix) {
  const byId = Object.fromEntries(matrix.operations.map((op) => [op.operation_id, op]));
  return (role, operationId) => matrix.roles.includes(role) && (byId[operationId]?.roles.includes(role) ?? false);
}

// Actions métier présentées dans l'espace utilisateur (routes du contrat exposées au navigateur).
export const ACTIONS = [
  { id: 'publishProvisionedEncryptionKey', label: 'Déclarer ma clé publique de chiffrement' },
  { id: 'listEvents', label: 'Consulter les événements CTI' },
  { id: 'createEvent', label: 'Créer un événement CTI' },
  { id: 'listCatalog', label: 'Consulter le catalogue partagé' },
  { id: 'createDraft', label: 'Préparer un brouillon de partage' },
  { id: 'publishDraft', label: 'Publier un brouillon' },
  { id: 'withdrawPublication', label: 'Retirer une publication' },
  { id: 'startReception', label: 'Récupérer un paquet reçu' },
  { id: 'confirmImport', label: 'Importer dans MISP' },
  { id: 'submitAssessment', label: 'Évaluer une publication' },
  { id: 'getHistory', label: 'Consulter les preuves on-chain' },
  { id: 'listSharingDirectory', label: 'Consulter l’annuaire des destinataires' },
  { id: 'declareOwnEncryptionKey', label: 'Publier la clé de chiffrement de l’organisation' },
  { id: 'createUser', label: 'Ajouter un collaborateur' },
  { id: 'updateUserRole', label: 'Changer un rôle ou désactiver un compte' },
  { id: 'getMembershipRequest', label: 'Instruire les demandes d’adhésion' },
  { id: 'setOrgStatus', label: 'Suspendre ou réactiver une organisation' },
];

export function makeVisibleActions(matrix) {
  const can = makeCan(matrix);
  return (role) => ACTIONS.filter(({ id }) => can(role, id));
}
