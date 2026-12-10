# Annuaire authentifié des clés publiques

Backend du coordinateur, traçabilité US-020. Il implémente la déclaration initiale et la lecture par `kid`, raccordées à l'admission US-015 existante par `LocalAdmissionSource`. L'écran utilise la session Gateway et le service sharing local. Voir la [procédure d'intégration et d'enrôlement](../../Docs/contracts/public-key-directory/integration.md). Le GET d'entrée publique `/{org_id}` ajouté par US-021 est également opérationnel ; le GET de liste et la rotation restent hors périmètre.

## Demandes d'adhésion (US-014)

Module séparé `app/membership/`, servi par la même application et le même transport HTTPS. Base SQLite propre : `membership.sqlite3` dans `DATA_DIR`. Routes du [contrat admin v1](../../Docs/contracts/v1/openapi/admin.openapi.yaml) :

| Route | Accès |
|---|---|
| `POST /api/v1/admin/membership-requests` | anonyme ; renvoie l'identifiant, le statut `pending` et le jeton de suivi (affiché une seule fois) |
| `GET /api/v1/admin/membership-requests/{request_id}/status` | `Authorization: Bearer <jeton de suivi>` ; statut et dates seulement |
| `GET /api/v1/admin/membership-requests` et `/{request_id}` | coordinateur, via le jeton de service de `gateway-org-d` (`aud=ztc:admin`) |

Variables : `GATEWAY_PUBLIC_KEY_FILE` (clé publique des jetons de `gateway-org-d`, défaut `/run/ztc/gateway-pub/service-token-ed25519.pub`), `COORDINATOR_ORG_SLUG` (défaut `org-d`). Le jeton de suivi est valable 90 jours ; seules son empreinte SHA-256 et sa date d'expiration sont stockées. Limites par adresse cliente : 5 dépôts par heure, 30 lectures de suivi par minute. Une demande en attente ne crée aucune admission, entrée d'annuaire ni droit. Preuves : [US-014](../../Docs/evidence/US-014/README.md).

Dans la pile `compose.yaml`, le service `admin-org-d` écoute en HTTPS sur le port 8444 du seul réseau `org-d`. Son certificat de développement est créé par `admin-tls-init` (`scripts/dev_admin_tls.py`), et `gateway-org-d` le vérifie avec l'autorité `ca.pem`. Hors développement, fournir les certificats de l'opérateur. Parcours de bout en bout : `python scripts/e2e_membership.py --coordinator <compte coordinator>`.

## Approbation et admission au registre (US-015)

| Route | Accès |
|---|---|
| `POST .../{request_id}/account-challenge` puis `POST .../{request_id}/account-proof` | jeton de suivi ; message à signer (EIP-191, 15 minutes, usage unique) puis signature du compte de publication ([ADR-001 D13](../../Docs/adr/ADR-001-contrats-socle.md)) |
| `PATCH .../{request_id}` | coordinateur, `Idempotency-Key` UUID v4 ; `approve` (motif, `org_slug`, `documents_verified: true`) ou `reject` (motif) |

L'approbation exige la preuve de contrôle. Elle passe la demande en `approving`, tire un `org_id` aléatoire et soumet `register_org(org_id, compte)` au service blockchain de D (`BLOCKCHAIN_URL`, jeton d'appelant `service:admin` ; la clé privée reste dans `DATA_DIR/caller-admin.key`, la clé publique est écrite dans `ADMIN_CALLER_PUBLIC_DIR/admin.pub`). La demande devient `approved` seulement quand la transaction est confirmée **et** que `OrganizationRegistry` associe cet `org_id` au compte, actif. Résultat inconnu : la demande reste `approving` ; la lecture du détail (`GET .../{request_id}`) ou le rejeu de la même clé d'idempotence reprend le suivi sans nouvelle transaction. Revert ou refus : retour en `pending`, même `org_id` à la tentative suivante. Le registre ne reçoit que l'`org_id` opaque et le compte ; le journal d'audit garde la décision, le motif, l'opération et le hash de transaction.

La base passe au schéma 2 au démarrage, sans perte (migration de la table US-014). `MembershipService.approved_admission(org_id)` renvoie les sept champs publics approuvés. `LocalAdmissionSource` complète cette projection avec l'enrôlement Gateway vérifié pour satisfaire `admission.schema.json`. Le module membership reste inchangé. Preuves historiques : [US-015](../../Docs/evidence/US-015/README.md).

## Composants réutilisés

- `ztc_auth` : erreurs RFC 9457 et vérification des jetons de service de la passerelle.
- `ctishare_crypto` : signature canonique ADR-001 et empreinte SHA-256 DER/SPKI. Le même module est chargé en développement et copié dans l'image ; les vecteurs privés de test ne sont pas embarqués.
- `ztc_chain` : manifeste de déploiement, identité chain_id/genesis et hash du code d'OrganizationRegistry. Aucun envoi de transaction n'est nécessaire à la déclaration.

Les noms techniques utilisent `public-key-directory`, `directory_contract` et `services/admin`. Les numéros de tickets restent des références documentaires.

## Installation et tests

Depuis la racine du dépôt, PowerShell, dans un environnement Python 3.12+ dédié :

```powershell
python -m venv .venv-admin
& ./.venv-admin/Scripts/python.exe -m pip install -r services/admin/requirements-dev.txt -r libs/ztc_auth/requirements.txt -r libs/ztc_chain/requirements.txt
& ./.venv-admin/Scripts/python.exe scripts/admin_service.py test
& ./.venv-admin/Scripts/python.exe -m unittest discover -s tests/directory_contract -v
```

Sous POSIX, utiliser `.venv-admin/bin/python` à la place du chemin Windows. `make directory-test` utilise le Python actif. Le lanceur configure PYTHONPATH et appelle Python sans shell ; le chemin du dépôt peut contenir `&`.

Les tests exécutent l'application HTTP avec un fichier SQLite réel. Ils couvrent les refus, la reprise, les contraintes SQL d'immuabilité, les nonces conservés après redémarrage et les publications concurrentes. Un test démarre deux processus HTTPS indépendants partageant le même fichier SQLite, puis un troisième processus après arrêt des deux premiers. Les certificats, les clés de signature et les jetons des tests sont temporaires ; les mocks d'admission et de registre sont uniquement dans `tests/`.

Un autre test appelle l'adaptateur réel d'admission via un serveur HTTPS de test exigeant un certificat client. Le port HTTP/mTLS est réel, mais son autorité d'admission est simulée. Les vérifications Web3 utilisent un double RPC en test ; elles ne constituent pas une recette sur Besu.

## Démarrage natif sous TLS

Fournir les certificats du laboratoire, les identifiants publics et les chemins locaux. Les valeurs ci-dessous sont des exemples à remplacer ; aucun compte, clé ou certificat de démonstration n'est créé au démarrage.

```powershell
$env:DIRECTORY_COORDINATOR_ORG_ID = "<org_id opaque du coordinateur>"
$env:DATA_DIR = "C:/ztc-lab/directory-data"
$env:ADMISSION_BASE_URL = "https://admissions.lab.example"
$env:ADMISSION_CA_FILE = "C:/ztc-lab/admission-tls/ca.pem"
$env:ADMISSION_CLIENT_CERT_FILE = "C:/ztc-lab/admission-tls/client.pem"
$env:ADMISSION_CLIENT_KEY_FILE = "C:/ztc-lab/admission-tls/client.key"
$env:CHAIN_RPC_URL = "http://127.0.0.1:8545"
$env:CHAIN_MANIFEST_FILE = "C:/ztc-lab/deployments/core.json"
& ./.venv-admin/Scripts/python.exe scripts/admin_service.py serve --tls-cert-file C:/ztc-lab/directory-tls/server.pem --tls-key-file C:/ztc-lab/directory-tls/server.key
```

URL locale : **https://localhost:8444**. Le certificat serveur doit couvrir le nom utilisé par le client. Le lanceur impose TLS, désactive la confiance dans les en-têtes de proxy et les logs d'accès. `X-Forwarded-Proto: https` ne transforme pas une connexion HTTP en connexion autorisée. Les réponses publiques portent `Cache-Control: no-store` pour obliger chaque lecture à repasser les contrôles de statut.

`GET /internal/admin/health` est une sonde de vie ; son succès n'atteste pas la disponibilité de l'admission ou du registre. Les opérations métier vérifient leurs dépendances à chaque demande et répondent `INTERNAL` ou `CHAIN_UNREACHABLE` si elles sont indisponibles. Une configuration TLS d'admission partielle ou un couple RPC/manifeste incomplet empêche le démarrage.

## Démarrage Docker

Copier `config/directory.env.example` vers `config/directory.env`, renseigner les identifiants et chemins de l'opérateur. Les dossiers TLS et manifeste résident hors du dépôt et sont montés en lecture seule. Le processus conteneur utilise l'UID 10001 ; lui accorder la lecture des seuls fichiers nécessaires. Les clés privées ne figurent ni dans l'image ni dans les valeurs d'environnement.

```powershell
docker compose --env-file config/directory.env -f compose.directory.yaml config --quiet
docker compose --env-file config/directory.env -f compose.directory.yaml up -d --build
```

Le port hôte reste sur loopback. Le fichier `compose.directory.yaml` est indépendant de la pile applicative existante et ne relie aucun MISP. Le volume `zerotrustchain-directory_directory-data` contient SQLite. Un redémarrage ou une recréation normale de conteneur conserve ce volume.

Pour vérifier les tests dans Python 3.12/Linux, la cible Docker `test` est séparée de l'image de production :

```powershell
docker buildx build --load --target test --build-context ztc_auth=./libs/ztc_auth --build-context ztc_chain=./libs/ztc_chain --build-context crypto=./tools/contracts --build-context contracts=./Docs/contracts -t zerotrustchain-admin:test services/admin
docker run --rm --read-only --tmpfs /tmp zerotrustchain-admin:test
```

La cible par défaut `runtime` ne contient ni les tests ni les clés TEST-ONLY. Les preuves d'exécution sont regroupées dans [verification.json](../../Docs/contracts/public-key-directory/verification.json).

## Appels métier

```http
POST /api/v1/directory/organizations/{org_id}/encryption-keys
GET /api/v1/directory/organizations/{org_id}/encryption-keys/{kid}
```

Les deux routes exigent les six en-têtes `CTI-Share-*` et une signature Ed25519 ADR-001 : hash des octets exacts du corps, date UTC à la seconde, nonce de 16 octets base64url et contexte de chaîne/coordonateur. Pour GET, signer un corps vide et la cible exacte. Les clés de signature sont résolues depuis l'admission approuvée, pas depuis la clé soumise. Les dates hors ±120 secondes et les nonces déjà réservés sont refusés.

Le POST exige aussi un jeton **de service de la passerelle** dans `Authorization: Bearer ...`, signé par la clé publique de passerelle approuvée pour cette organisation. Audience `ztc:admin`, émetteur `ztc-gateway:<org_slug>`, rôle `org_admin`, organisation identique ; les bornes de durée sont celles de `ztc_auth`. Un cookie de session ou une signature d'organisation seuls ne suffisent pas. La Gateway utilise `ServiceTokenIssuer.issue(principal, "admin")` pour la seule commande `publishProvisionedEncryptionKey`. Sharing authentifie séparément l'appel local et transmet cette délégation dans la requête signée au coordinateur. Aucun endpoint ne délivre de jeton à partir d'un rôle fourni librement par un client.

Le corps suit la [déclaration publique](../../Docs/contracts/public-key-directory/fixtures/declaration.json). Il contient `operation_id`, identique à `Idempotency-Key`. Le backend n'accepte ni `publisher_account`, ni `org_id`, ni `role` dans ce corps. Il exige une clé RSA 3072 identique à la candidate approuvée et une empreinte **`0x + SHA-256(DER/SPKI)`** correcte. Une ancienne empreinte calculée sur PEM est refusée ; le provisionneur et les manifestes US-005 ne sont pas modifiés.

Une réussite renvoie 201, l'entrée publique et `Location`. Pour reprendre, renvoyer exactement le même corps et le même identifiant d'opération avec un nouveau nonce et une nouvelle signature. L'entrée, sa date et sa Location restent identiques. Un corps différent pour la même opération donne 409 `IDEMPOTENCY_CONFLICT`. Une nouvelle opération pour une organisation déjà publiée donne 409 `CONFLICT` ; aucune deuxième clé n'est créée.

## Adaptateurs et raccordements

`AdmissionSource` et `OrganizationRegistry` sont des ports explicites dans `app/directory/domain.py`. Sans `ADMISSION_BASE_URL`, la factory utilise `LocalAdmissionSource` (admission approuvée US-015 + enrôlement Gateway vérifié). Un fournisseur distant explicitement configuré conserve `HttpAdmissionSource` sous mTLS. `BesuOrganizationRegistry` reste obligatoire ; aucun mock ou approbation automatique n'est disponible en production.

L'[interface d'admission](../../Docs/contracts/public-key-directory/admission.openapi.yaml) attend :

```http
GET /internal/admin/admissions/{org_id}/approved-key
```

Son fournisseur doit appartenir au périmètre US-015. Il authentifie le certificat client du répertoire et expose seulement la projection publique approuvée : compte, organisation, candidate RSA, clés Ed25519 approuvées et clé publique de jetons de la passerelle. Le [schéma](../../Docs/contracts/public-key-directory/admission.schema.json) n'étend pas le formulaire v1. La provenance administrative de la clé de passerelle doit être approuvée avec le propriétaire US-015, sans se fier à la déclaration reçue. Les réponses pending, mal formées, redirigées ou contenant une clé de passerelle confondue avec la clé de requête sont refusées. Aucun ancien instantané n'est utilisé en secours.

L'adaptateur Besu lit le manifeste public existant et vérifie chain_id, genesis et code déployé avant de lire `getOrganization`. Compte et statut actuels doivent correspondre à l'admission approuvée. Une suspension bloque aussi une reprise idempotente et un GET, sans effacer l'entrée. PublicationRegistry et ses éventuels substituts ne sont pas des prérequis de cette lecture.

## Stockage et limites

SQLite utilise WAL, `synchronous=FULL`, un délai de verrou de 10 secondes et `BEGIN IMMEDIATE`. L'entrée initiale et l'opération sont insérées dans une même transaction. Des contraintes et triggers interdisent les remplacements/suppressions ; les réservations de nonces sont atomiques, partagées entre processus et conservées 600 secondes. Les transactions de contrôle de nonce et de publication sont distinctes : un refus après authentification peut consommer le nonce, sans publier de clé.

Le déploiement testé est celui de plusieurs workers sur **un même hôte et un disque local**. Ne pas partager SQLite sur un volume réseau ni déployer des répliques avec des fichiers indépendants : elles ne partageraient pas la protection anti-rejeu. Une architecture multi-hôte demanderait un stockage transactionnel commun et une validation dédiée.

Les corps sont limités à 16 KiB. Les erreurs et journaux n'incluent ni PEM reçu, ni JWT, ni signature, ni erreur distante brute. Les clés TLS et données locales suivent les permissions du laboratoire. L'écran et la délégation passent par sharing et la Gateway ; la source locale réutilise US-015 et l'enrôlement vérifié. Les preuves Besu sont dans `Docs/evidence/US-020`. Aucune rotation ou migration silencieuse n'est fournie.

## US-035 — Suspension d'une entreprise
`PATCH /api/v1/admin/organizations/{org_id}/status` (coordinateur, `Idempotency-Key`, `{status: suspended, reason}`)
soumet `suspend_org` au service blockchain du coordinateur. La suspension n'est effective qu'après confirmation et
relecture d'OrganizationRegistry ; la même clé sert au suivi sans doublon. Audit dans le journal de la demande
d'adhésion. Réactivation non prise en charge (422).
