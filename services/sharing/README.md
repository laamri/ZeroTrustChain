# Service sharing

Squelette US-002 et briques du partage : brouillons (US-021), annuaire et clé de chiffrement (US-020), paquet chiffré CTI1 (US-022) et stockage privé atomique (US-024).
Service de brouillons (US-021), annuaire authentifié (US-020), paquets CTI1 (US-022), enveloppes (US-023) et stockage privé (US-024). Aucune route ne sert directement les fichiers privés.

## Annuaire authentifié (US-020)

`GET/POST /api/v1/sharing/directory/encryption-key` permet à `org_admin` de consulter puis déclarer la clé provisionnée. `GET /api/v1/sharing/directory/organizations/{org_id}/encryption-keys/{kid}` effectue une lecture signée pour les membres. La Gateway fournit deux audiences distinctes ; sharing conserve la clé privée de requêtes. Les fichiers de liaison, le manifeste et les montages sont décrits dans [la procédure opérateur](../../Docs/contracts/public-key-directory/integration.md). Aucune génération ou migration de clé n'est effectuée au démarrage. Configuration absente : refus explicite des opérations d'annuaire ; les autres fonctionnalités restent disponibles.

| | |
|---|---|
| Port | 8002 |
| Santé | `GET /internal/sharing/health` |
| Préfixes réservés | `/api/v1/sharing`, `/exchange/v1`, `/internal/sharing` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` (`org-a`, `org-b`…) et `ORG_ID` obligatoires ; `GATEWAY_PUBLIC_KEY_FILE` (clé publique de la passerelle) |
| Contrôle d'accès | [libs/ztc_auth](../../libs/ztc_auth/README.md) : jeton de service de la passerelle de l'organisation, rôles de la [matrice](../../Docs/contracts/v1/role-matrix.md), refus par défaut (US-009) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```

## Paquet chiffré CTI1 (US-022)

[app/packets.py](app/packets.py) implémente [packet-format.md](../../Docs/contracts/v1/crypto/packet-format.md) (ADR-001, D5) **sans réseau ni disque** :

| Étape | Détail |
|---|---|
| Entrée | objet `plaintext` validé par [plaintext.schema.json](../../Docs/contracts/v1/schemas/plaintext.schema.json), contexte (`publication_id`, `version`, `producer_org_id`) identique au clair |
| Sérialisation | JSON canonique JCS restreint (aucun flottant, clés textuelles) |
| Chiffrement | AES-256-GCM (`cryptography`), clé de 32 octets et nonce de 12 octets tirés de `os.urandom` à chaque préparation ; AAD `CTI-SHARE/v1\|pkg\|publication\|version\|producteur` |
| Fichier | `CTI1 \|\| nonce \|\| chiffré \|\| tag`, 10 Mio au plus |
| Empreinte | `0x` + SHA-256 de tous les octets du fichier |
| Clé | rendue en mémoire seulement (`ContentKey` : ni texte, ni pickle, ni copie) ; enveloppes RSA : US-023 |

`open_packet` applique l'ordre du contrat : empreinte (`HASH_MISMATCH`), format et version (`FORMAT_INVALID`, `PAYLOAD_TOO_LARGE`), déchiffrement (`DECRYPT_FAILED`), clair canonique et conforme, contexte du clair = contexte authentifié (`FORMAT_INVALID`). Un générateur d'aléa qui resservirait une clé ou un nonce dans le processus est refusé.

Tests : [tests/test_packets.py](tests/test_packets.py), avec fixtures croisées sur le [vecteur du contrat](../../Docs/contracts/v1/crypto/vectors/packet-v1.json) (octets identiques à la référence `tools/contracts/ctishare_crypto.py`). Preuves : [US-022](../../Docs/evidence/US-022/README.md).

## Stockage privé des paquets (US-024)

[app/storage.py](app/storage.py) range chaque paquet sous le volume privé du service (`DATA_DIR`, volume `sharing-org-<x>-data`, monté **uniquement** dans `sharing-org-<x>`) :

```
packets/<publication_id>/<version>/packet.cti1   octets exacts
packets/<publication_id>/<version>/meta.json     empreinte, taille, état stored|confirmed, enveloppes
tmp/<aléa>/                                      écriture en cours (jamais lue, effacée au démarrage)
```

- **Atomicité** : fichiers écrits en mode exclusif, `fsync`, puis renommage atomique du répertoire de préparation vers `packets/…/<version>` ; une écriture interrompue n'est jamais visible.
- **Intégrité** : l'empreinte fournie doit égaler le SHA-256 des octets (`HASH_MISMATCH`) ; elle est revérifiée à chaque lecture.
- **Versions** : une reprise identique est idempotente ; un autre contenu pour une version existante → `CONFLICT`, sans écrasement ; une version `confirmed` ne peut plus être supprimée.
- **Chemins** : seuls des identifiants validés (bytes32, version 1–65535) composent un chemin ; traversée et liens symboliques sortants refusés.
- **Interface interne** : `put`, `get`, `get_envelope` (seulement l'enveloppe de l'organisation demandée), `confirm`, `delete`, `recover`, en Python. **Aucune route HTTP** ne sert les paquets : le contrat n'en définit pas encore.
- **Enveloppes** : octets opaques ; leur chiffrement RSA-OAEP (US-023) n'existe pas, les tests utilisent des données `TEST-ONLY`.

Tests : [tests/test_storage.py](tests/test_storage.py). Preuves : [US-024](../../Docs/evidence/US-024/README.md).


## Annuaire et clé de chiffrement de l'organisation (US-020)

Le service lit l'annuaire du coordinateur avec une requête signée Ed25519 (ADR-001 D8) ; le navigateur n'y accède jamais directement.

| Route | Rôles | Effet |
|---|---|---|
| `GET /api/v1/sharing/directory` | reader, contributor, org_admin | `listDirectory` du coordinateur ; seules les entrées dont la clé RSA 3072 et l'empreinte sont vérifiées sont renvoyées, sans PEM |
| `GET /api/v1/sharing/encryption-key` | org_admin | clé publique locale (kid, empreinte, PEM) et état de publication (GET immuable par kid) |
| `POST /api/v1/sharing/encryption-key` | org_admin | publication initiale : déclaration construite à partir de la clé locale, signée, avec le jeton de délégation `aud=ztc:admin` posé par la passerelle (`X-ZTC-Admin-Delegation`) |

Variables, en plus de `DIRECTORY_URL`, `DIRECTORY_COORDINATOR_ORG_ID`, `REQUEST_SIGNING_KID`, `REQUEST_SIGNING_KEY_FILE`, `CHAIN_ID` et `DIRECTORY_CA_FILE` (US-021) :

- `ENCRYPTION_KID` : version opaque de la clé (`[a-z0-9-]{3,64}`), celle approuvée à l'admission ;
- `ENCRYPTION_PUBLIC_KEY_FILE` : clé **publique** RSA 3072 PEM/SPKI exportée par le provisionneur (US-005). Une clé privée, une autre taille ou un fichier absent sont refusés (503, rien n'est envoyé).

Le profil provisionné `DIRECTORY_IDENTITY_FILE`, `DIRECTORY_KEY_MANIFEST_FILE`, `DIRECTORY_RSA_PUBLIC_FILE` et `DIRECTORY_REQUEST_SIGNING_KEY_FILE` utilise le même écran avec l'identité admise et conserve les kid existants. Le profil historique à clé Ed25519 brute reste disponible.

Sans configuration d'annuaire, les routes historiques répondent 503 `CHAIN_UNREACHABLE` (« annuaire des clés non configuré »). Les refus du coordinateur sont relayés avec leur code du contrat ; ses refus d'authentification inter-organisations deviennent 403 `ACCESS_DENIED` pour ne pas être confondus avec une session expirée.

## Quotas et entretien du stockage privé (US-050)

Les valeurs suivantes se règlent dans `config/org-a.env` ou `config/org-b.env` (voir leurs exemples),
puis s'appliquent après recréation du service sharing :

| Variable | Défaut | Effet |
|---|---|---|
| `PACKET_MAX_BYTES` | 10485760 (10 Mio) | taille maximale du fichier CTI1 ; peut être abaissée, jamais relevée au-delà du format |
| `PACKET_QUOTA_BYTES` | 1073741824 (1 Gio) | somme des tailles logiques des fichiers sous `packets/` et `tmp/`, métadonnées/enveloppes comprises |
| `PACKET_QUOTA_COUNT` | 1000 | nombre de paquets finaux, stockés ou confirmés |

Valeurs entières strictement positives. Une configuration invalide empêche le démarrage.
Le dépassement est refusé **avant la première écriture du paquet** : `PAYLOAD_TOO_LARGE` ou
`STORAGE_QUOTA_EXCEEDED`. La tâche de publication reste en échec, sans transaction envoyée ni état disponible.
La relance identique d'un paquet déjà stocké reste possible même si le quota a ensuite été abaissé.
Ces quotas concernent le stockage de paquets du producteur ; ils n'incluent pas les bases SQLite, les
instantanés des brouillons, les réceptions du destinataire ni les clés. Ils ne réservent pas l'espace physique du volume.

Simulation, depuis le conteneur de l'organisation concernée :

```powershell
docker compose exec sharing-org-a python -m app.maintenance --older-than-hours 24 --limit 20 --scan-limit 1000
```

Après examen du résultat, appliquer avec la même commande et `--apply` :

```powershell
docker compose exec sharing-org-a python -m app.maintenance --apply --older-than-hours 24 --limit 20 --scan-limit 1000
```

Le mode par défaut ouvre les fichiers/base existants, sans créer de clé, publier de clé publique,
migrer la base ni modifier le stockage local. `candidates` contient les seuls orphelins éligibles ; `removed`
reste vide en simulation. Les diagnostics expliquent les conservations incertaines. En application, les
conditions sont relues : une simulation précédente n'autorise jamais une suppression ultérieure à elle seule.

Politique :

- Temporaires : répertoires de préparation connus, jamais exposés, expirés et sans liens ni sous-dossiers inattendus.
- Préparations finales : paquet intact en état `stored`, expiré ; tâche cohérente en échec définitif, sans bail,
  sans reprise programmée ; absence de transaction envoyée démontrée ou transaction explicitement revertée ;
  enfin preuve absente du registre (404 vérifié).
- Paquet confirmé localement, preuve présente même retirée, tâche active, résultat de transaction incertain,
  registre indisponible, tâche inconnue ou métadonnées illisibles : conservation. Un paquet sans tâche associée
  ne suffit pas à prouver l'absence d'une transaction en cours : il attend une réconciliation opérateur.

Les écritures, confirmations, reprises de temporaires au démarrage et purges utilisent le même verrou entre
processus. Pour les préparations finales, la décision de purge et la suppression tiennent aussi le verrou
transactionnel SQLite qui empêche un nouveau bail pendant cette décision. Un bail présent est conservé même
s'il paraît expiré. Après une mise à niveau, service et commande doivent utiliser cette même version.

La durée minimale d'expiration est 1 h. `--limit` vaut au plus 100 et borne à la fois les suppressions et les
tentatives de réconciliation de préparations ; `--scan-limit` vaut au plus 10000 entrées. Si `scan_truncated`
est vrai, le relevé n'est pas complet. Une conservation incertaine ou une erreur donne un code de sortie 2 et
un diagnostic sans détail réseau, chemin absolu, secret ou contenu CTI. Les temporaires éligibles peuvent
être supprimés même si une préparation distincte reste bloquée. Il n'y a pas de purge périodique des paquets
finaux ; aucune confirmation n'est supprimée automatiquement. [Critères et preuves](../../Docs/evidence/US-050/README.md).

## Publication d'un brouillon (US-026)

`POST /api/v1/sharing/drafts/{draft_id}/publish` (contributor, org_admin ; en-tête `Idempotency-Key` UUID v4) lance le flux et répond `202` avec le brouillon ; l'état se suit par `GET /api/v1/sharing/drafts/{draft_id}` (en-tête `X-Correlation-Id` = clé de la demande de publication).

```
draft ─▶ prepared ─▶ submitted ─▶ confirmed ─▶ available
                                            └▶ unavailable   (preuve confirmée, paquet absent)
toute étape ─▶ failed  (failure.code, failure.message assaini, failure.at_state)
```

1. **prepared** : clés revérifiées dans l'annuaire (celle de chaque destinataire doit garder l'empreinte figée dans le brouillon ; celle de l'organisation productrice doit être publiée, US-020) ; paquet CTI1 (US-022) du clair `cti-share/plaintext/v1` = instantané figé ; une enveloppe par destinataire + producteur (US-023) ; stockage atomique (US-024).
2. **submitted** : commande `publish` (`ciphertext_hash` = empreinte du paquet stocké) envoyée au service blockchain de la même organisation (`CHAIN_URL`, jeton d'appelant `service:sharing`, US-013). L'`operation_id` de la transaction est enregistré **avant** l'envoi.
3. **confirmed** puis **available** : reçu confirmé (bloc, date), puis paquet présent, intact (empreinte recalculée) et marqué `confirmed` dans le stockage. Sinon **unavailable**.

Une seconde validation du même brouillon, avec la même clé ou une autre, renvoie la même tâche (`Idempotency-Replayed: true`) : jamais une seconde V1. Une clé déjà utilisée pour un autre brouillon → `409 IDEMPOTENCY_CONFLICT`.

Échecs : refus avant envoi ou revert → `failed` et paquet non confirmé supprimé ; issue inconnue (service blockchain injoignable après l'envoi) → `failed` (`retryable`) **sans** supprimer le paquet ; envoi incertain signalé par le service blockchain → reste `submitted`. Une tâche `submitted` avance à chaque lecture du brouillon. Hors périmètre : reprise automatique après arrêt du service, nouvelle tentative d'un brouillon en échec (préparer un nouveau brouillon).

Variable : `CHAIN_URL` (ex. `http://blockchain-org-a:8003`). Sans elle, la publication échoue proprement (`CHAIN_UNREACHABLE`, paquet supprimé). Le service blockchain lit la clé publique `sharing.pub` dans `CALLER_PUBLIC_KEY_DIR` (volume `sharing-org-<x>-caller-pub`, cf. `compose.yaml`).

Tests : [tests/test_publications.py](tests/test_publications.py). Preuves : [US-026](../../Docs/evidence/US-026/README.md).

## US-029 — API d'échange producteur (`/exchange/v1`)
`GET /exchange/v1/publications/{id}/versions/{v}/package` et `.../key-envelope` servent le fichier CTI1 exact
et la seule enveloppe du demandeur. Chaque requête est signée (US-028 : Ed25519, nonce, statut actif) ; les droits
(auteur, destinataires courants, version non retirée) et l'empreinte du paquet sont relus avant toute transmission.
Variables : `CHAIN_URL` (lectures du registre via le service blockchain), `CHAIN_ID` (défaut 20261), annuaire
(`DIRECTORY_URL`…) pour les clés de signature. Nonces : `DATA_DIR/exchange-nonces.sqlite3`. À exposer derrière TLS (US-048).

## US-030 — Catalogue des publications reçues
`GET /api/v1/sharing/catalog` (filtres `producer`, `status`, pagination `limit`/`cursor`) et
`GET /api/v1/sharing/catalog/{id}/versions/{v}` (fiche). Candidats lus dans l'index du service blockchain
(`/internal/chain/index/publications`, US-027) pour l'organisation du jeton, puis chaque version relue dans le registre :
seules les versions dont l'organisation est destinataire courante sont affichées, sans cache. Ce filtrage est applicatif :
les métadonnées on-chain restent lisibles par les opérateurs de nœuds (voir `Docs/evidence/US-030/README.md`).

## US-031 — Réception d'un paquet
`POST /api/v1/sharing/receptions` récupère paquet et enveloppe auprès du producteur (requêtes signées), recalcule
l'empreinte avant déchiffrement, déchiffre avec le trousseau local et s'arrête à `verified` ; `GET .../preview`
présente provenance, intégrité, restrictions, confiance annoncée et contenu séparément. Variables :
`ENCRYPTION_PRIVATE_KEY_DIR` (clés RSA privées `<kid>.pem`, lecture seule), `EXCHANGE_CA_FILE` (AC des points
d'échange, facultatif). Seuls paquet chiffré et enveloppe sont conservés (`DATA_DIR/receptions/`).

## US-032 — Import MISP d'une réception vérifiée
`POST /api/v1/sharing/receptions/{import_id}/import` (contributor/org_admin, `Idempotency-Key`) transmet au service
CTI le clair reproduit depuis la copie vérifiée ; la tâche passe `imported` avec `misp_event_uuid`. Panne : 503 et la
tâche reste `verified` (nouvel essai sans doublon, UUID d'événement déterminé côté CTI).

## US-042 — Accepter une nouvelle version reçue

`GET /api/v1/sharing/receptions/{import_id}/comparison` compare les instantanés vérifiés du producteur avec la
dernière version importée. Les annotations MISP locales restent dans leur événement ; V2 crée un événement distinct
lié par la provenance US-032. Le POST d'import d'une mise à jour exige `accept_update: true` et `previous_import_id`
correspondant à la base comparée, même si `auto_import` était demandé. Le premier import n'exige aucun nouveau corps.
Les droits et le statut actif sont relus avant comparaison/import ; copie altérée ou accès révoqué → refus.
[Preuves et commandes](../../Docs/evidence/US-042/README.md).

## US-035 — Statut courant de l'organisation
Avant toute nouvelle publication ou réception, le service relit le statut de sa propre organisation dans le
registre (`CHAIN_URL`) et refuse `ORG_NOT_ACTIVE` si elle est suspendue. Une reprise d'opération existante reste
lisible. Registre illisible : PublicationRegistry et l'API d'échange du producteur appliquent le statut.

## US-037 — Reprise des publications interrompues
Un worker (`PUBLICATION_RECOVERY_INTERVAL`, 30 s par défaut, 0 = désactivé) reprend les publications non terminées
sous bail exclusif en base, relit toute transaction connue avant un nouvel envoi et retente les erreurs
transitoires de façon bornée (5 reprises, attente exponentielle). `POST /api/v1/sharing/drafts/{id}/retry` :
relance habilitée depuis `failed`, ou revérification du paquet d'une preuve `unavailable` (jamais réécrite).

## US-040 — Modifier les destinataires d'une version

Depuis la chronologie du producteur : choisir la version et confirmer 1 à 32 destinataires. `GET`/`PUT
/api/v1/sharing/publications/{id}/versions/{version}/recipients` lisent les droits courants et suivent l'opération ;
le PUT est réservé aux analystes et administrateurs avec `Idempotency-Key` UUID v4. L'auteur est relu dans le registre.

Un ajout réutilise le paquet inchangé : clé AES récupérée avec le trousseau du producteur
(`ENCRYPTION_PRIVATE_KEY_DIR`, `<kid>.pem` historique), authentification du paquet, puis nouvelles enveloppes RSA
avec l'annuaire vérifié. Elles sont persistées dans `DATA_DIR/recipient-access.sqlite3` avant la commande
`update_recipients` du service blockchain. Une seule opération en cours par version ; même clé et même corps
pour reprendre un envoi incertain. Les enveloppes supplémentaires ne sont servies qu'après reçu confirmé.

L'échange relit les droits à chaque récupération : un destinataire retiré ne reçoit plus ni paquet ni enveloppe.
Les preuves et les copies déjà reçues restent conservées. Le contrat interdit une liste vide ; utiliser le retrait
de publication pour arrêter tout partage. [Preuves, tests et limites](../../Docs/evidence/US-040/README.md).

## US-038 — Corriger une publication du producteur

Dans la chronologie, **Corriger cette publication…** charge le MISP local actuel et propose les anciens
attributs encore partageables. Les destinataires courants sont repris avec une confirmation explicite.
`GET /api/v1/sharing/publications/{id}/versions/{version}/correction` vérifie l'auteur et la dernière version
confirmée ; une tâche de correction existante est retrouvée pour suivre ou reprendre le même brouillon.

`POST /api/v1/sharing/drafts` avec `previous` exige `confirm_recipients: true`, la même source et les mêmes
destinataires que le registre courant. La séquence et les droits sont revérifiés avant une nouvelle soumission.
Le pipeline existant produit un nouvel instantané et un nouveau paquet, puis appelle `publishNextVersion`.
La tâche V2 reste séparée de V1 ; un échec ne modifie ni l'ancien paquet ni sa preuve. Aucun import automatique
chez le destinataire. [Preuves, tests et commandes](../../Docs/evidence/US-038/README.md).

## US-044 — Évaluer une version reçue

Le catalogue propose un formulaire après réception vérifiée : verdict, confiance et observations justifiées.
Le service chiffre le détail pour l'évaluateur et le producteur, puis suit la commande `assess` existante.
Une tâche persistante distingue préparation, attente, confirmation et rejet ; aucun texte libre n'est envoyé
au registre. Un avis confirmé n'est pas une preuve de vérité. [Guide, API et recette](../../Docs/assessments.md).
