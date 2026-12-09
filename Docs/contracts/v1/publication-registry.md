# Interface du registre des publications

Ticket : **SCRUM-21 / US-011**. Contrat : [`PublicationRegistry.sol`](../../../contracts/src/PublicationRegistry.sol). Interface : [`IPublicationRegistry.sol`](../../../contracts/src/interfaces/IPublicationRegistry.sol). ABI : [`PublicationRegistry.json`](../../../contracts/abi/PublicationRegistry.json).

## Données et invariants

Le registre conserve uniquement les métadonnées nécessaires à la preuve. Le contenu CTI, les IOC, les noms, les contacts, les clés et les paquets restent hors chaîne.

| Champ | Représentation | Règle |
|---|---|---|
| `publication_id` | `bytes32` | Opaque, non nul, commun à toutes les versions |
| `author_org_id` | `bytes32` | Obtenu depuis `OrganizationRegistry.requireActivePublisher(msg.sender)` |
| `author_account` | `address` | Toujours le véritable `msg.sender`, jamais un argument client |
| `ciphertext_hash` | `bytes32` | Empreinte SHA-256 non nulle du paquet exact |
| `version` | `uint16` | Séquence 1 à 65535 ; V1 a `previousVersion = 0` |
| `recipients` | `bytes32[]` | 1 à 32 identifiants uniques d'organisations actives |
| `status` | enum | `Unknown`, `Active`, `Withdrawn` |

Chaque identifiant de destinataire doit exister dans `OrganizationRegistry` et être actif au moment de l'écriture. Les listes sont bornées à 32 éléments, sans zéro ni doublon. Les destinataires sont des identifiants d'organisation, jamais des adresses ou des comptes utilisateur.

**Visibilité :** les destinataires inscrits sont des métadonnées on-chain lisibles par les opérateurs du réseau Besu. Cette visibilité est déjà signalée comme limite dans ADR-001 ; le présent contrat applique le schéma v1 qui rend `recipients` obligatoire. Le choix éventuel d'un `policy_ref` seul nécessite une décision/relecture de l'ADR et une évolution coordonnée du schéma ; il n'est pas introduit implicitement ici.

## Primitives

| Fonction | Autorisation et effet |
|---|---|
| `publishV1(publicationId, ciphertextHash, recipients)` | Membre actif ; crée une publication V1, auteur et organisation déduits du registre |
| `publishNextVersion(publicationId, expectedPreviousVersion, ciphertextHash, recipients)` | Producteur d'origine actif ; ajoute exactement la version suivante en exigeant le numéro précédent attendu |
| `updateRecipients(publicationId, version, recipients)` | Producteur d'origine actif ; modifie les droits d'une version sans toucher à son hash |
| `withdrawPublication(publicationId)` | Producteur d'origine actif ; passe la publication à `Withdrawn`, sans supprimer ses versions |
| `getVersion(publicationId, version)` | Lecture de l'auteur, du hash, du lien précédent, du statut, des destinataires et de la date de bloc |
| `isRecipient(publicationId, version, recipientOrgId)` | Lecture du droit courant ; faux si la publication est retirée |

Une organisation suspendue ou inconnue ne peut publier, ajouter une version, modifier les destinataires ou retirer une publication. Un autre membre actif ne peut pas agir sur une publication qui ne lui appartient pas.

Les versions antérieures ne sont jamais supprimées et leurs champs de preuve (auteur, numéro, hash, précédent, date) ne sont jamais réécrits. Une modification des destinataires remplace uniquement la liste de droits courante de la version et émet les listes précédente et nouvelle dans un événement ; l'historique des changements est donc reconstituable depuis les logs. Le retrait modifie le statut global de la publication et émet un événement, sans toucher aux enregistrements de version.

## Événements

- `PublicationRegistryInitialized` : registre d'organisations référencé au déploiement.
- `PublicationVersionPublished` : publication/version, producteur, hash, précédent, destinataires et horodatage.
- `PublicationRecipientsUpdated` : version, acteur et listes précédente/nouvelle.
- `PublicationWithdrawn` : retrait attribué au producteur.

L'horodatage `recordedAt` est `block.timestamp` (secondes Unix UTC). Les indexeurs doivent traiter les logs de transactions confirmées et ne pas confondre soumission et confirmation.

## Erreurs principales

| Erreur | Cas |
|---|---|
| `InvalidOrganizationRegistry` | Référence du registre nulle ou sans code |
| `InvalidPublicationId`, `InvalidCiphertextHash` | Identifiant ou hash nul |
| `PublicationAlreadyExists`, `PublicationNotFound` | Doublon V1 ou publication inconnue |
| `PublisherNotActive` (registre des organisations) | Producteur non admis ou suspendu |
| `NotPublicationAuthor` | Appelant actif différent du producteur d'origine |
| `InvalidPreviousVersion`, `VersionLimitReached` | Séquence de versions invalide ou épuisée |
| `DuplicateCiphertextHash` | Réutilisation d'un hash dans la même publication |
| `InvalidRecipientsLength`, `InvalidRecipientId`, `DuplicateRecipient`, `RecipientNotActive` | Liste de destinataires invalide |
| `PublicationNotActive`, `PublicationVersionNotFound` | Action sur une publication retirée ou version inconnue |

## Vérification locale

Depuis la racine du dépôt :

```powershell
npm --prefix contracts ci --no-audit --no-fund
npm --prefix contracts run compile
npm --prefix contracts test
```

La compilation exporte les deux ABI versionnées dans `contracts/abi/`. Les tests couvrent les chemins positifs, les refus d'accès, les entrées invalides, les versions, les droits et le retrait.
