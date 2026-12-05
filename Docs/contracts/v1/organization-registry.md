# Interface du registre des organisations

Ticket : **SCRUM-14 / US-007**. Source : [`OrganizationRegistry.sol`](../../../contracts/src/OrganizationRegistry.sol). Interface Solidity : [`IOrganizationRegistry.sol`](../../../contracts/src/interfaces/IOrganizationRegistry.sol). ABI générée : [`OrganizationRegistry.json`](../../../contracts/abi/OrganizationRegistry.json).

Statut de cette livraison : implémentée et testée localement, **à relire par un autre membre**. La gouvernance est fixée au déploiement ; elle ne peut pas être attribuée par une opération utilisateur.

## Données et états

`orgId` est un `bytes32` opaque non nul, généré aléatoirement hors chaîne. `publisher` est une adresse Ethereum non nulle. Les deux restent uniques pendant toute la vie du registre, y compris après suspension.

| Valeur Solidity | Signification | Correspondance HTTP future |
|---|---|---|
| `Unknown = 0` | Aucune admission | `getOrganization` revert ; exposer NOT_FOUND/404 |
| `Active = 1` | Organisation admise et autorisée | `active` |
| `Suspended = 2` | Admission conservée, publication refusée | `suspended` |

`pending` et `rejected` appartiennent au dossier d'adhésion hors chaîne et ne sont pas inscrits dans ce registre. L'annuaire public peut être pending avec `publisher_account=null` tant qu'il n'y a pas d'admission, conformément à `organization.schema.json`.

## Commandes

| Action existante | Méthode ABI | Conditions et effet |
|---|---|---|
| `register_org` | `registerOrganization(bytes32 orgId, address publisher)` | Gouvernance ; ID et compte inédits et non nuls ; création active |
| `suspend_org` | `suspendOrganization(bytes32 orgId)` | Gouvernance ; organisation active connue ; passage suspendu |
| `reactivate_org` | `reactivateOrganization(bytes32 orgId)` | Gouvernance ; organisation suspendue connue ; retour actif |

L'adresse de gouvernance est le paramètre non nul du constructeur. `msg.sender` est vérifié sur chaque commande. Le déployeur ne reçoit pas de rôle supplémentaire. La gouvernance peut être un compte Ethereum ou un contrat qui applique sa propre politique de signature.

La réactivation est incluse pour respecter `reactivate_org` dans `blockchain.openapi.yaml` et le statut `active/suspended` de `admin.openapi.yaml`. Elle n'ajoute ni formulaire ni API métier à ces services.

## Lectures et contrôles

| Méthode | Résultat |
|---|---|
| `governance()` | Adresse immuable autorisée à administrer |
| `getOrganization(orgId)` | Tuple `publisher, status` ; revert si l'ID n'a jamais été admis |
| `organizationIdOf(publisher)` | ID lié, même suspendu ; bytes32 zéro si inconnu |
| `isActivePublisher(publisher)` | true uniquement pour un compte admis actif ; false pour inconnu, zéro ou suspendu |
| `requireActivePublisher(publisher)` | ID actif ou erreur `PublisherNotActive` |

Un contrat consommateur appelle `requireActivePublisher(msg.sender)` avant une opération protégée. Un ID ou un compte fourni par le client ne doit pas remplacer l'identité du véritable appelant. L'exemple `RegistryConsumerHarness` démontre aussi le refus d'un orgId client qui ne correspond pas au compte appelant.

## Événements et historique

`GovernanceInitialized(governance)` est émis à la construction. Les trois événements métier ont les paramètres indexés `orgId, publisher, actor` : `OrganizationRegistered`, `OrganizationSuspended`, `OrganizationReactivated`. L'acteur est `msg.sender`. Les transitions ne suppriment ni le compte, ni l'ID, ni les événements précédents.

Les futurs indexeurs doivent suivre les transactions confirmées et leurs logs. Le consommateur d'un droit doit vérifier le statut actuel ; une ancienne admission seule ne prouve pas que le compte est encore actif.

## Erreurs et adaptation HTTP future

| Erreur ABI | Interprétation future |
|---|---|
| `InvalidGovernance`, `InvalidOrganizationId`, `InvalidPublisher` | Paramètre refusé ; `VALIDATION_FAILED`/422 pour une commande applicative, configuration pour le constructeur |
| `NotGovernance(caller)` | Compte signataire non habilité ; `ROLE_FORBIDDEN`/403 |
| `OrganizationAlreadyRegistered`, `PublisherAlreadyRegistered` | Identité ou compte déjà réservé ; `CONFLICT`/409 |
| `OrganizationNotFound(orgId)` | Aucune admission ; `NOT_FOUND`/404 |
| `OrganizationAlreadySuspended`, `OrganizationAlreadyActive` | Transition d'état non applicable ; `CONFLICT`/409 |
| `PublisherNotActive(publisher)` | Compte absent ou suspendu ; `ORG_NOT_ACTIVE`/403 |

Il s'agit de correspondances prévues pour l'adaptateur ; aucune route HTTP n'est ajoutée dans cette story. Pour `register_org`, cet adaptateur devra exiger `account` avant de construire l'appel ABI. Le schéma OpenAPI générique des commandes laisse actuellement ce champ optionnel pour permettre les actions de suspension et de réactivation.

La reprise idempotente par `operation_id` relève du service blockchain. Un second appel direct à une admission ou à une transition déjà appliquée revert ; il ne crée pas un nouvel événement. L'adaptateur doit réutiliser la tâche existante pour une reprise avec le même operation_id, conformément aux contrats v1.

## Vérification

`npm --prefix contracts run compile` régénère l'ABI. `npm --prefix contracts test` vérifie les 30 scénarios et refuse une ABI publiée absente ou différente de celle du contrat compilé. La preuve et les limites de validation figurent dans [US-007](../../evidence/US-007/README.md).
