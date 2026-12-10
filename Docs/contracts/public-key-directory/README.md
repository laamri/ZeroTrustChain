# Annuaire des clés publiques — contrat d'interface

Traçabilité : US-020. Le backend, l'écran administrateur et la liste des destinataires sont assemblés avec l'admission US-015. La Gateway délègue le rôle de la session au service sharing, qui signe les requêtes vers le coordinateur. Le fournisseur local associe l'admission approuvée à une clé publique Gateway enrôlée par un opérateur. Le fournisseur distant reste disponible sous mTLS. Procédure, audiences et correspondance des identifiants : [integration.md](integration.md). Critères et résultats : [preuves US-020](../../evidence/US-020/README.md).

Sources : [ADR-001](../../adr/ADR-001-contrats-socle.md), [API admin v1](../v1/openapi/admin.openapi.yaml), [schéma organisation](../v1/schemas/organization.schema.json), [registre](../../../contracts/src/interfaces/IOrganizationRegistry.sol). Propriétaire des nouvelles routes : service **admin du coordinateur**. L'annuaire reste hors chaîne ; l'ancrage d'empreinte relève de US-036.

## Identité et représentation de la clé

La seule clé acceptée est une clé publique RSA **exactement 3072 bits**, encodée PEM/SPKI (`BEGIN PUBLIC KEY`), avec `alg=RSA-OAEP-256`. Le serveur parse la clé, vérifie son type et sa taille, puis émet un PEM SPKI canonique avec fins de ligne LF. Un simple contrôle de préfixe PEM ne suffit pas. Une clé privée, une clé EC/Ed25519 et RSA 2048 sont refusées, sans reproduire leur contenu dans les erreurs.

L'empreinte normative est **`0x + SHA-256(DER/SPKI)`**, en hexadécimal minuscule. Le serveur la recalcule sur la clé parsée. Elle ne dépend ni des fins de ligne ni des espaces du PEM. Une empreinte déclarée différente est refusée. Le helper de référence est `public_key_fingerprint` dans [ctishare_crypto.py](../../../tools/contracts/ctishare_crypto.py). L'anomalie du provisionneur est consignée [séparément](../../tracking/rsa-fingerprint-compatibility.md).

`kid` identifie une version de clé, dans l'espace de noms de l'organisation : unicité `(org_id, kid)`. Il reste opaque, n'est pas recalculé à partir de l'empreinte, et ne désigne pas une version de publication IOC. Aucun champ `version` obligatoire n'est ajouté aux objets v1. Une référence publiée est immuable, y compris son compte, sa clé, son empreinte et sa date `not_before`. Cette story autorise uniquement la publication initiale : aucun PUT/PATCH/DELETE, remplacement, deuxième clé ou rotation. La suspension bloque l'usage mais n'efface pas l'entrée.

## Passage de US-015 à US-020

1. US-005 génère les clés localement ; seul le matériel public est exporté.
2. US-015 collecte déjà `encryption_key`, `request_signing_key` et `publisher_account` dans le dossier d'adhésion. Une demande anonyme ou pending n'est pas une entrée d'annuaire fiable.
3. Après contrôle par le coordinateur et confirmation de l'admission, US-015 fournit via l'interface interne d'admission l'identité admise, le compte, la clé publique Ed25519 approuvée et la clé publique RSA candidate approuvée. La confiance ne provient jamais des champs de la nouvelle déclaration.
4. L'administrateur local `org_admin` confirme la publication de cette clé candidate. Son backend signe la requête inter-organisations avec sa clé Ed25519 déjà approuvée ; aucune clé privée d'organisation ne passe par le navigateur.
5. US-020 vérifie le statut actuel on-chain et l'égalité du compte admis, puis compare la clé proposée à la candidate approuvée en DER/SPKI. Une autre clé est refusée : son remplacement relèverait de la rotation.
6. L'entrée publique est créée atomiquement avec l'opération d'idempotence. La première publication ne modifie ni le dossier d'adhésion ni OrganizationRegistry. US-015 peut lire cette entrée pour composer sa vue organisation v1, sans inventer une deuxième source de clés.

Deux ports séparent la confiance : `AdmissionSource.resolve(org_id)` lit l'identité et les clés approuvées, par source locale dans le service intégré ou par l'[API interne d'admission](admission.openapi.yaml) sous mTLS si explicitement configurée ; `OrganizationRegistry.resolve(org_id)` lit le compte et le statut actuels dans Besu. L'adaptateur de registre vérifie le manifeste, chain_id, genesis et code d'OrganizationRegistry à chaque contrôle. Il ne dépend pas de PublicationRegistry. Il ne s'agit pas d'une nouvelle admission. `getOrganization` revert pour un ID inconnu. Une ancienne admission ou `organizationIdOf != 0` ne suffit pas : le membre doit être actif au moment de chaque opération.

## Routes additives

Le [document OpenAPI](admin.openapi.yaml) décrit uniquement ces nouvelles routes. Les GET v1 de liste et de détail sont servis par le même annuaire avec les mêmes contrôles d'admission et de statut courant.

| Méthode / chemin | Entrée | Réponse |
|---|---|---|
| `POST /api/v1/directory/organizations/{org_id}/encryption-keys` | `Idempotency-Key` UUID v4 ; corps `operation_id`, `kid`, `alg`, `public_key_pem`, `fingerprint_sha256` | 201 : entrée publique, `Location` vers le GET immuable |
| `GET /api/v1/directory/organizations/{org_id}/encryption-keys/{kid}` | organisation appelante authentifiée et active | 200 : entrée publique exacte ; 404 si organisation ou référence inconnue |

Le compte et le statut ne sont pas fournis dans le corps de déclaration : ils viennent de l'admission vérifiée. L'entrée retourne `org_id`, `publisher_account`, `kid`, `alg`, `modulus_bits`, `public_key_pem`, `fingerprint_sha256`, `not_before`, sans contact ni donnée privée. L'accès exige aussi que l'organisation cible soit active ; une entrée suspendue est conservée mais inutilisable.

## Authentification et rejeu

TLS et les six en-têtes `CTI-Share-*` du [protocole ADR-001](../v1/crypto/request-signing.md) sont requis sur les deux routes. Le `kid` de signature Ed25519 est distinct du `kid` RSA publié. Le serveur résout la clé de signature dans la source d'admission approuvée, jamais dans la nouvelle clé reçue : ceci évite une confiance circulaire lors de la première publication.

Ordre : contrôler le format et la date (fenêtre ±120 s), le hash du corps exact, la clé approuvée et la signature sur la chaîne canonique reconstruite (chain_id, destinataire coordinateur, méthode et cible inclus), puis réserver atomiquement `(org_id appelant, nonce)` pendant 600 s. Une signature invalide ne consomme pas de nonce. Le cache réel doit être partagé et conserver les réservations malgré un redémarrage ; une panne provoque un refus, jamais un accès anonyme.

Après authentification, vérifier le statut actuel, l'autorisation et la propriété : le POST cible obligatoirement l'organisation appelante. Il exige aussi `Authorization: Bearer <jeton de service passerelle>`, vérifié par le composant existant `ServiceTokenAuthenticator` : EdDSA, émetteur `ztc-gateway:<org_slug>`, audience `ztc:admin`, `typ=service`, durée bornée par la bibliothèque, organisation identique et rôle `org_admin`. La clé publique de la passerelle provient de la projection d'admission approuvée et doit être distincte des clés de signature de requêtes. Un champ `role` ou un en-tête non signé ne suffit pas. Le GET exige l'authentification d'organisation, sans rôle administrateur.

Le champ `gateway_service_token_public_key` appartient uniquement à la nouvelle projection interne, pas au formulaire d'adhésion v1. Son enrôlement exige le contrôle indépendant de l'empreinte par un opérateur ; la Gateway transmet ensuite un jeton `aud=ztc:admin` uniquement pour les opérations de déclaration. Aucun endpoint de génération libre de jetons ni accès de secours n'est ajouté.

Les réponses sont authentifiées par TLS. `signed_at` dans la liste v1 est une date, pas une signature cryptographique de réponse.

## Idempotence et concurrence

`operation_id` dans le corps signé doit être identique à `Idempotency-Key`. Cette égalité lie l'en-tête au contenu signé sans modifier la chaîne canonique ADR-001.

La portée est `(org_id appelant, méthode, cible, operation_id)` ; l'empreinte de requête porte sur les **octets exacts** du corps. Même portée et même corps : restituer la réponse 201 initiale et sa Location, sans nouvelle écriture ni nouvelle date. Même portée et corps différent : `IDEMPOTENCY_CONFLICT`. Une nouvelle opération sur une clé déjà publiée : `CONFLICT`, même si le contenu est identique. L'opération réussie est conservée pendant toute la vie de l'entrée.

Chaque tentative HTTP doit employer un **nouveau nonce**, une date actuelle et une nouvelle signature. Réutiliser la requête signée entière produit `REPLAY_DETECTED`, même si l'opération métier est idempotente. L'authentification et le statut courant sont revérifiés avant toute restitution en cache.

L'insertion de la première clé et de l'opération doit être une transaction unique, avec contraintes d'unicité sur la première publication de l'organisation, `(org_id,kid)` et la portée d'opération. Deux déclarations concurrentes ne peuvent donc créer deux premières clés. Les refus ne modifient aucune entrée publique ; le nonce authentifié peut néanmoins avoir été consommé.

## Erreurs

Toutes les erreurs suivent [error.schema.json v1](../v1/schemas/error.schema.json) et ses statuts existants ; aucun code n'est ajouté. `detail` ne contient jamais le corps, le PEM, une signature, un token ou une clé privée.

| HTTP | Code | Cas |
|---|---|---|
| 401 | `UNAUTHENTICATED` | TLS, en-têtes ou jeton de délégation absents/invalides |
| 401 | `SIGNATURE_INVALID` | hash du corps ou signature invalide, clé de signature non approuvée |
| 401 | `CLOCK_SKEW` / `REPLAY_DETECTED` | horloge hors fenêtre / nonce déjà utilisé |
| 403 | `ROLE_FORBIDDEN` | administrateur local non habilité |
| 403 | `ACCESS_DENIED` | tentative de déclaration au nom d'une autre organisation |
| 403 | `ORG_NOT_ACTIVE` | identité authentifiée pending, non admise ou suspendue ; cible connue inactive |
| 404 | `NOT_FOUND` | organisation cible ou kid inconnu lors de la lecture |
| 409 | `IDEMPOTENCY_CONFLICT` | opération réutilisée avec un autre corps |
| 409 | `CONFLICT` | première clé déjà publiée sous une nouvelle opération |
| 422 | `VALIDATION_FAILED` | corps/champ interdit, clé invalide, empreinte fausse, candidate différente, UUID ou égalité operation_id/en-tête invalide |
| 503 | `CHAIN_UNREACHABLE` | statut on-chain impossible à vérifier ; aucun cache actif supposé |
| 500 | `INTERNAL` | panne de stockage, source d'admission ou cache anti-rejeu ; refus fermé |
| 413 | `PAYLOAD_TOO_LARGE` | corps supérieur à 16 384 octets |

## Vérification et décisions ouvertes

Les [fixtures publiques](fixtures/) sont dérivées des clés publiques de test v1. Aucune nouvelle clé privée n'est enregistrée. Les tests génèrent uniquement les secrets Ed25519 temporaires en mémoire. Commande depuis la racine :

```powershell
python -m pip install -r requirements-ci.txt
python -m unittest discover -s tests/directory_contract -v
```

À faire relire par PO et propriétaires admission/admin : usage de `kid` comme version opaque ; projection d'admission et état « candidate approuvée, non publiée » ; approbation de la clé publique de passerelle et raccordement de la délégation ; audit ; statut de validation d'ADR-001 ; traitement explicite des anciens manifestes US-005. Les choix ci-dessus sont explicites, sans prétendre à une approbation PO déjà acquise.

Le modèle de contrat en mémoire reste exclusivement dans `tests/directory_contract`. Le backend utilise SQLite avec transactions et contraintes d'immuabilité, ainsi qu'un cache de nonces durable. Les tests HTTP et multiprocessus sont décrits dans le guide du service. Le fournisseur d'admission et le réseau Besu de l'équipe restent à raccorder ; les tests utilisent des autorités simulées et aucun résultat n'est présenté comme une recette sur ce réseau. La rotation reste exclue ; la relecture reste à réaliser.
Le modèle de contrat en mémoire reste exclusivement dans `tests/directory_contract`. Le backend utilise SQLite avec transactions et contraintes d'immuabilité, ainsi qu'un cache de nonces durable. L'admission locale, le relais signé et l'écran sont raccordés. Les tests HTTP et multiprocessus sont décrits dans le guide du service et le [guide d'intégration](integration.md). La chaîne est simulée par défaut dans les tests ; le mode Besu réel exige ses prérequis opérateur et ne dispose d'aucun repli simulé. La rotation reste exclue ; la recette réelle et la relecture d'équipe restent nécessaires.
