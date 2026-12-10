# Intégration US-014 → US-015 → US-020

Le service admin existant construit `MembershipService` avant l'annuaire. Par défaut, sans `ADMISSION_BASE_URL`, `LocalAdmissionSource` utilise `approved_admission(org_id)` et l'enrôlement Gateway persistant. Le parseur commun valide la projection complète. Une admission sans clé Gateway vérifiée échoue ; une demande pending n'est jamais une source de confiance. L'adaptateur HTTP/mTLS reste disponible pour un fournisseur distant explicitement configuré ; il n'est pas nécessaire dans la pile intégrée.

## Enrôlement administratif de la Gateway

Cette opération est réservée à l'opérateur qui possède l'accès au système du coordinateur. Il n'existe aucun endpoint HTTP d'import. Les fichiers SQLite restent privés au service admin.

1. Le coordinateur confirme l'admission US-015. Relever `org_id`, `org_slug`, `publisher_account` dans le dossier approuvé et les recouper avec `OrganizationRegistry`.
2. L'opérateur de la Gateway exporte **uniquement** `service-token-ed25519.pub`, produit par son instance réelle. La clé privée des jetons reste dans son volume Gateway.
3. Via un canal d'exploitation authentifié déjà établi, vérifier l'identité de cet opérateur et du déploiement. Comparer, par un canal indépendant du fichier reçu, l'empreinte `0x + SHA-256` des **32 octets publics Ed25519 bruts**. Une empreinte livrée avec une clé par un demandeur anonyme n'est pas une vérification indépendante.
4. L'opérateur du coordinateur importe le fichier public avec la commande ci-dessous. `verified-source` est une référence de contrôle sans secret (dossier, compte rendu, référence du déploiement) ; `operator` est l'identité de l'opérateur. Le drapeau explicite atteste l'étape 3 ; il ne la réalise pas automatiquement.

```powershell
python scripts/admin_service.py enroll-gateway `
  --org-id <org_id_admis> --org-slug <org_slug_admis> `
  --publisher-account <compte_admis> --public-key-file <fichier_public_verifie> `
  --verified-fingerprint <empreinte_independante_0x_sha256_raw> `
  --verified-source <reference_du_controle> --operator <identite_operateur> `
  --acknowledge-verified-provenance
```

La commande utilise la configuration et les données du service admin (`DATA_DIR`, `DIRECTORY_COORDINATOR_ORG_ID`, `CHAIN_RPC_URL`, `CHAIN_MANIFEST_FILE`). En conteneur, la même interface est disponible avec `python -m app.directory.enrollment_cli` ; monter au préalable le seul fichier public vérifié en lecture seule dans un conteneur d'administration autorisé. Ne pas modifier le conteneur ni copier des clés privées pour effectuer l'import.

Le mécanisme vérifie admission, association des trois identifiants, statut actif et compte on-chain, clé Ed25519 et empreinte indépendante, puis l'inégalité avec les clés Ed25519 de requêtes. Enrôlement et audit sont écrits atomiquement dans `directory.sqlite3`. La répétition de la même association restitue l'enrôlement initial. Une autre association ou clé est refusée. Des triggers SQL interdisent modification/suppression des enrôlements et de l'audit. La première déclaration authentifiée démontre aussi la possession effective de la clé Gateway par la vérification du jeton émis.

**Coordination opérationnelle encore requise :** Maryam (US-015) et Hiba (Gateway) doivent confirmer le canal indépendant, les opérateurs habilités et le format de référence de preuve. Le mécanisme et les tests ne prétendent pas remplacer ce contrôle humain.

## Identité admise et matériel US-005

US-005 génère un `org_id` de provisionnement ; US-015 attribue son propre `org_id` lors de l'admission. Aucun de ces fichiers n'est réécrit par US-020. L'opérateur crée un fichier de liaison public hors Git :

```json
{
  "org_id": "<org_id_attribue_par_US015>",
  "org_slug": "org-a",
  "publisher_account": "<adresse_publique_du_compte_admis>",
  "provisioned_org_id": "<org_id_du_manifeste_US005_existant>"
}
```

Renseigner explicitement le même identifiant admis dans les configurations Gateway, CTI, sharing et blockchain de cette organisation. Planifier ce changement avec l'opérateur : il n'existe aucune migration automatique de sessions ou de configurations. Le fichier de liaison doit correspondre au manifeste source et au compte de transaction provisionné ; `sharing` refuse toute incohérence. Le coordinateur recoupe à nouveau les identifiants avec l'admission et le registre.

`sharing` lit le manifeste existant, la clé **publique** RSA et sa propre clé privée Ed25519 de requêtes. Il ne lit pas la clé privée RSA pour déclarer une clé. Les `kid` existants restent opaques et inchangés. Le client accepte comme métadonnée source uniquement l'empreinte DER/SPKI correcte ou l'ancienne empreinte PEM canonique correspondant à cette même clé. L'écran signale explicitement ce dernier cas ; le corps transmis à l'annuaire utilise toujours DER/SPKI. Aucun manifeste n'est modifié.

## Audiences, rôles et signatures

Trois routes locales additives appartiennent à `sharing` (OpenAPI 1.1.0 dans `v1/`) :

| Route | Rôles |
|---|---|
| `GET /api/v1/sharing/directory/encryption-key` | org_admin |
| `POST /api/v1/sharing/directory/encryption-key` | org_admin |
| `GET /api/v1/sharing/directory/organizations/{org_id}/encryption-keys/{kid}` | reader, contributor, org_admin |

Le POST navigateur ne contient que `operation_id`, identique à `Idempotency-Key`. Ni clé, rôle, compte ni organisation ne peuvent y être substitués. La Gateway supprime les en-têtes client hors allowlist et émet pour cette seule commande :

- `Authorization`: jeton court `aud=ztc:sharing` pour l'autorisation locale ;
- `X-ZTC-Admin-Delegation`: jeton distinct `aud=ztc:admin`, issu de la même session `org_admin`.

`sharing` vérifie les deux jetons et l'égalité utilisateur/organisation/rôle. Il signe le corps canonique et la cible exacte avec `ctishare_crypto.sign_request`, puis place le jeton admin dans `Authorization` de l'appel HTTPS au coordinateur. Les jetons ne sont jamais rendus au navigateur. Une reprise garde le même corps signé et le même identifiant d'opération, avec un nouveau nonce et une nouvelle signature. Le serveur applique encore tous ses contrôles de rôle, candidat approuvé, compte, registre, rejeu, idempotence et immuabilité.

L'écran US-020 utilise la lecture existante par `kid`. Depuis l'intégration d'US-021, le GET v1 `/api/v1/directory/organizations/{org_id}` est aussi implémenté par admin : il construit l'entrée publique depuis l'admission, la clé déclarée et le registre actif. Les brouillons l'utilisent pour vérifier les destinataires. Le GET de liste `/api/v1/directory/organizations` reste contractuel et non implémenté.

Le client de publication reste dans `sharing/app/directory.py`. Le validateur de destinataires US-021 est conservé dans `recipient_directory.py` et son API demeure réexportée pour les appels existants. Avec la configuration US-020 complète, les deux parcours partagent le matériel Ed25519 provisionné, la vérification de séparation Gateway, TLS et le transport signé. La configuration de lecture historique US-021 (`REQUEST_SIGNING_KID`, `REQUEST_SIGNING_KEY_FILE`) reste explicitement compatible pour les déploiements qui l'utilisent déjà ; elle ne constitue jamais un repli pour une configuration US-020 partielle. Aucune copie ou conversion de clé privée n'est nécessaire au raccord courant.

## Déploiement explicite

Utiliser `config/directory-integration.env.example` comme inventaire des valeurs, puis créer la configuration réelle hors Git. `compose.directory-integration.yaml` complète la pile existante. Il monte les fichiers en lecture seule, conserve les volumes privés et ajoute deux réseaux internes séparés : `sharing A ↔ admin D` et `sharing B ↔ admin D`. Les Gateway et CTI des participants n'y sont pas joints ; A et B ne partagent pas un nouveau réseau. Seul blockchain D reçoit la clé de gouvernance. Les identifiants de D sont configurés explicitement sur ses trois services.

```powershell
docker compose --env-file <configuration_operateur> -f compose.yaml -f compose.directory-integration.yaml config --quiet
docker compose --env-file <configuration_operateur> -f compose.yaml -f compose.directory-integration.yaml up -d --build
```

Le RPC Besu doit être réellement joignable depuis admin D et blockchain D ; une URL loopback de l'hôte ne désigne pas l'hôte depuis un conteneur. Configurer un accès opérateur adapté au laboratoire en conservant la restriction du RPC. Le manifeste vérifié `core.json` doit correspondre au réseau et au déploiement actuels. Sans ces prérequis, aucun succès d'admission n'est annoncé. La CA HTTPS du coordinateur est montée dans les clients sharing ; aucune option de désactivation TLS n'existe.

## Tests intégrés et recette Besu

Construire l'image de test isolée (elle ne sert jamais de service de production) :

```powershell
docker build --build-context admin=services/admin --build-context gateway=services/gateway --build-context sharing=services/sharing --build-context blockchain=services/blockchain --build-context ztc_auth=libs/ztc_auth --build-context ztc_chain=libs/ztc_chain --build-context crypto=tools/contracts --build-context contracts=Docs/contracts -t ztc-directory-integration tests/directory_integration
docker run --rm --read-only --network none --tmpfs /tmp ztc-directory-integration
```

Ce parcours utilise les vraies factories, sessions, jetons, clients HTTP et signatures, des processus Gateway/sharing séparés et un vrai serveur admin HTTPS. Il dépose deux demandes, signe les défis, confirme les admissions, enrôle les Gateway, publie concurremment, lit depuis l'autre organisation, vérifie les refus et redémarre les trois services. **Par défaut, seule la chaîne est simulée dans les tests. Ce résultat n'est pas une preuve Besu.**

La recette réelle est **séparée** : `scripts/e2e_directory_live.py` ne charge ni `AdmissionLab`, ni faux registre, ni faux ledger. Le test simulé refuse désormais les variables `ZTC_LIVE_*` ; elles ne constituent plus une interface de recette. `ZTC_DIRECTORY_EVIDENCE_FILE` reste réservé au rapport du test simulé (`real_besu=false`).

Préparer/reprendre le réseau US-003, les clés A/B/D US-005 et le déploiement US-012 existants selon [l'inventaire de revue](../../evidence/US-020/review-2026-12-09.md). Le runner vérifie le genesis, le chain_id, les codes des deux contrats, `mock=false` et la gouvernance D ; il refuse toute configuration incompatible. Ne jamais utiliser `generate --force`, `--reset` ou supprimer des volumes pour le faire passer.

Dans un environnement **Python 3.12** avec les dépendances existantes installées :

```powershell
python -m pip install -r services/admin/requirements-dev.txt -r services/gateway/requirements-dev.txt -r services/sharing/requirements-dev.txt -r libs/ztc_auth/requirements.txt -r libs/ztc_chain/requirements.txt
python scripts/e2e_directory_live.py --rpc http://127.0.0.1:8545 --manifest deployments/besu-local/core-manifest.json --secrets-dir <racine-US005-hors-Git> --state-dir <etat-operateur-prive-hors-Git> --report Docs/evidence/US-020/besu-journey-<date>.json
```

`--state-dir` conserve identifiants admis, opérations, SQLite, clés de service, mots de passe de recette, jetons de suivi et journaux : ce répertoire doit rester **hors dépôt**, privé et conservé pour toute reprise. Le runner ne remplace aucune clé existante, aucun manifeste US-005 et aucun kid. Si Gateway D possède déjà un volume à reprendre, passer `--gateway-d-data-dir <repertoire-existant>` ; une clé absente y entraîne un refus. Les nouvelles instances Gateway ne créent leurs propres clés de service qu'à leur premier démarrage, par leur mécanisme existant.

Alternative Docker Python 3.12, avec l'image de test ci-dessus et les sources de cette branche montées (l'image ne contient pas les scripts opérateur à la racine). Les chemins de clés restent privés et ne sont pas inclus dans le rapport public :

```powershell
$taskSources = (Get-Location).Path # ou copie des seuls fichiers suivis et nouveaux non ignorés
$taskKeys = '<racine-US005-hors-Git>'
$taskState = '<etat-operateur-prive-hors-Git>'
$taskDeployment = Join-Path $taskSources 'deployments/besu-local'
$taskEvidence = Join-Path $taskSources 'Docs/evidence/US-020'
docker run --rm --read-only --network ztc-besu-net --tmpfs /tmp --mount "type=bind,source=$taskSources,target=/workspace,readonly" --mount "type=bind,source=$taskKeys,target=/secrets,readonly" --mount "type=bind,source=$taskState,target=/operator" --mount "type=bind,source=$taskDeployment,target=/deployment,readonly" --mount "type=bind,source=$taskEvidence,target=/evidence" ztc-directory-integration python -B scripts/e2e_directory_live.py --rpc http://node-a:8545 --manifest /deployment/core-manifest.json --secrets-dir /secrets --state-dir /operator --report /evidence/besu-journey-<date>.json
```

L'uid des fichiers montés doit permettre l'accès au compte 10001 de l'image ; les fichiers privés de transaction doivent être en 0600. Sous Docker Desktop/Windows, contrôler **à la fois** les métadonnées POSIX visibles dans le conteneur et les ACL NTFS de l'hôte. Une correction propriétaire/mode ne doit modifier aucun octet de clé. US-013 refuse une clé trop ouverte : conserver ce contrôle. Le compte opérateur prépare ces droits avant le démarrage ; les services restent sans privilèges root. Le générateur TLS de développement existant est réutilisé uniquement dans un répertoire initialement vide ; une configuration partielle entraîne un refus, sans remplacement automatique. Python 3.14 strict rencontre l'anomalie X.509 documentée dans la revue ; aucun contrôle TLS n'est désactivé pour la contourner.

La recette dépose deux **dossiers synthétiques** sur le réseau local réel, signe leurs défis avec les comptes US-005 respectifs, approuve via la session coordinator D et contrôle les événements/reçus/statuts du registre. Les justificatifs légaux synthétiques sont attestés uniquement pour le laboratoire. Elle ouvre de vraies sessions `org_admin`, dérive l'empreinte publique dans le contexte propriétaire de chaque Gateway, enrôle par la vraie CLI, publie depuis les sessions et teste lecture, concurrence, usurpation, remplacement, clés non approuvées, suspension/réactivation et persistance. Tous les appels métier utilisent les factories et adaptateurs de production. Les processus de recette sont arrêtés à la fin ; le réseau Besu, les admissions, clés et bases sont conservés.

Après une première recette complète, exécuter le `restart-test` US-003 puis relancer la même commande avec **le même état**, `--supplemental` et **un autre fichier de rapport**. Ces contrôles ajoutent organisation inconnue, JWT forgé, conflit d'idempotence, enrôlement sans attestation/empreinte vérifiée, remplacement Gateway et reprise d'une déclaration par un membre suspendu. Ne pas écraser les preuves de la première exécution, qui contient les cas avant la première publication.

Les rapports contiennent uniquement IDs publics, comptes, empreintes, hashes/numéros de blocs, codes et résultats. `real_besu=true`, `mock_used=false`, `completed=true` et tous les contrôles réussis sont nécessaires ; une initialisation interrompue ne constitue pas une réussite. La reprise conserve les demandes et opérations existantes, sans nouvelle identité silencieuse. Le runner est destiné au réseau de recette local, avec ses dossiers synthétiques explicitement créés.

## Livraison — démarrer, démontrer et reprendre le laboratoire existant

Cette procédure reprend **les mêmes** clés A/B/D, le même genesis, le même manifeste, les deux identités déjà admises et le même état applicatif. Elle n'utilise aucune commande de génération, de déploiement, de reset ou de suppression. Les exemples de première initialisation de l'inventaire historique ne sont pas des étapes à rejouer pour cette livraison.

### Préparer les chemins et vérifier le réseau

Depuis la racine du checkout de la branche, reprendre les chemins de l'opérateur qui a exécuté la recette. Les valeurs ci-dessous sont des chemins de fichiers/répertoires, jamais des valeurs de clé ou de mot de passe :

```powershell
$taskRepo = (Get-Location).Path
$taskPython = '<python-de-controle-existant>'
$taskSources = '<copie-des-sources-existante-hors-Git>'
$taskKeys = '<racine-US005-existante-hors-Git>'
$taskState = '<etat-operateur-linux-existant-hors-Git>'
$taskGatewayD = '<repertoire-Gateway-D-existant-hors-Git>'
$taskEvidence = Join-Path $taskRepo 'Docs/evidence/US-020'
$taskDeployment = Join-Path $taskRepo 'deployments/besu-local'

docker ps --filter name=ztc-besu --format '{{.Names}} {{.Status}}'
# Seulement si les quatre conteneurs sont arrêtés : réutilise leurs volumes.
# & $taskPython -B infra/besu/scripts/besu_network.py up
& $taskPython -B tools/chain/deploy_core.py check
```

Dans le laboratoire validé, les quatre conteneurs sont conservés actifs. Ne pas les redémarrer pour présenter les preuves de reprise déjà obtenues. Un contrôle réseau sans transaction est disponible avec `smoke-network --no-tx --report <nouveau-rapport.json>`. Le manifeste attendu porte chain_id 20261 et le genesis inscrit dans les rapports acceptés. Si la chaîne ou une configuration diffère, arrêter la reprise et identifier la divergence avec l'opérateur ; ne pas reconstruire un environnement à sa place.

L'image `ztc-directory-integration` utilise Python 3.12 et l'uid 10001. La commande de construction figure plus haut si l'image est absente ; elle construit uniquement un outil de recette. Les fichiers privés restent en 0600 côté conteneur et sous ACL privées côté Windows. Le script local `resume-us020.ps1`, conservé dans le répertoire privé de validation de l'opérateur, contient les chemins effectifs et rafraîchit la copie des seuls fichiers Git candidats. Aucun mot de passe n'est requis sur la ligne de commande.

### Démontrer le parcours et les refus

Actualiser la copie des sources à partir des seuls fichiers suivis et nouveaux non ignorés. Ne pas y copier genesis, clés ou manifestes locaux ; ils sont montés séparément. La copie doit correspondre au diff de livraison, pas à une ancienne image. Les chemins internes `/operator`, `/secrets`, `/gateway-d-existing` et `/deployment` doivent rester identiques à la recette initiale : la configuration persistée refuse une modification implicite.

```powershell
& $taskPython -B -c "import subprocess,shutil,sys; from pathlib import Path; dst=Path(sys.argv[1]); files=subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z']).decode().split(chr(0)); [((dst/p).parent.mkdir(parents=True,exist_ok=True),shutil.copyfile(p,dst/p)) for p in files if p and Path(p).is_file()]" $taskSources
if ($LASTEXITCODE -ne 0) { throw 'Copie des sources interrompue' }

$taskReport = 'besu-demo-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json'
$taskMode = @() # reprise du parcours ; ajouter '--supplemental' pour les refus complémentaires
docker run --rm --read-only --network ztc-besu-net --tmpfs /tmp --mount "type=bind,source=$taskSources,target=/workspace,readonly" --mount "type=bind,source=$taskKeys,target=/secrets,readonly" --mount "type=bind,source=$taskState,target=/operator" --mount "type=bind,source=$taskGatewayD,target=/gateway-d-existing" --mount "type=bind,source=$taskDeployment,target=/deployment,readonly" --mount "type=bind,source=$taskEvidence,target=/evidence" ztc-directory-integration python -B scripts/e2e_directory_live.py @taskMode --rpc http://node-a:8545 --manifest /deployment/core-manifest.json --secrets-dir /secrets --state-dir /operator --gateway-d-data-dir /gateway-d-existing --report "/evidence/$taskReport"
if ($LASTEXITCODE -ne 0) { throw 'Recette interrompue ; conserver les données opérateur' }
```

Le dépôt et la première preuve EIP-191 ont déjà eu lieu : présenter leurs reçus/événements et résultats dans `besu-journey-2026-12-09.json`. Sur l'état existant, le runner relit les admissions, ouvre les sessions et reprend les opérations connues ; il ne crée pas de nouvelles organisations pour rejouer artificiellement une première admission. Les publications répétées sont idempotentes. Les quatre refus de clé testés avant la première publication restent documentés dans la preuve initiale et sont sautés lors d'une reprise déjà publiée ; le nombre de contrôles d'une nouvelle démonstration peut donc différer de 52.

Une démonstration active peut écrire de nouvelles transactions de suspension/réactivation pour les **deux seules identités de recette** et conserver leur historique ; elle les remet actives et arrête ses processus applicatifs en fin d'exécution. Pour une présentation sans écriture, montrer les rapports acceptés et effectuer uniquement les contrôles de lecture du réseau/manifeste. Le mode `--supplemental` reprend aussi l'état existant et teste organisation inconnue, faux JWT, conflits et enrôlements refusés. Il ne remplace pas la preuve de premier dépôt.

### Interruption, reprise et sortie

En cas d'interruption, conserver le répertoire opérateur complet, y compris SQLite, fichiers WAL/SHM éventuels, opérations, sessions, Gateway et TLS. Ne pas retirer les fichiers de verrouillage ou copier une base ouverte pour la « réparer ». Après vérification qu'aucun ancien processus de recette ne tourne, relancer avec les mêmes montages, le même état et un **nouveau** rapport. Le runner réutilise les demandes et opérations persistées. Une différence de configuration, de compte, de clé, de provenance ou de genesis doit être examinée par l'opérateur habilité.

Une réussite exige code retour 0, `real_besu=true`, `mock_used=false`, `completed=true`, `passed=total` et aucun contrôle en échec. Les rapports historiques acceptés ne doivent pas être écrasés. Les clés, les jetons de suivi et les mots de passe restent hors Git ; seuls les rapports publics sont partageables. Les quatre nœuds, leurs volumes et les identités admises restent en place après la démonstration. Python 3.14 ne doit pas être rendu compatible en désactivant TLS ; utiliser le runtime Python 3.12 du dépôt jusqu'au traitement coordonné de l'anomalie US-014.
