# Sauvegarde et restauration d'une organisation — US-047

Les outils [`recovery.py`](../tools/recovery.py) et [`misp_recovery.py`](../tools/misp_recovery.py)
créent une archive chiffrée par organisation et restaurent dans des destinations neuves.
Prérequis : Python 3.12+, `pip install -r requirements-ci.txt`, Docker Compose v2 pour MariaDB.
Exécuter avec le compte dédié qui possède les données. Les exemples utilisent PowerShell
et des chemins privés à adapter, hors du dépôt ; aucune valeur secrète ne doit passer en argument.

## Préparer un point cohérent

1. Bloquer les nouvelles requêtes, puis arrêter les services producteurs d'écritures :
   passerelle, Sharing (publication, réception et purge), CTI, administration et service blockchain.
   Arrêter également MISP core et ses workers/cron/API, les imports externes et tout autre
   écrivain SQL. Garder uniquement MariaDB disponible pour le dump. Attendre la fin des
   opérations en cours ; noter les publications et réceptions confirmées à ce point.
2. Utiliser un dossier de préparation privé (POSIX `0700`, fichiers `0600` ; Windows ACL
   limitée au compte de reprise et SYSTEM). Sur Windows, vérifier les ACL avec `icacls`.
   Ne pas utiliser un partage public, un dossier synchronisé ou un répertoire Git.
3. Préparer le dump logique avec l'adaptateur ci-dessous. Ne jamais copier un volume
   MariaDB actif. `--single-transaction` ne remplace pas l'arrêt des écrivains : les fichiers
   MISP, les métadonnées applicatives et le SQL doivent appartenir au même point de reprise.
   `--quiesced` est une attestation de l'opérateur, pas un mécanisme d'arrêt automatique.

```powershell
python tools/misp_recovery.py dump --project misp-a `
  --compose-file infra/misp/misp-a/docker-compose.yml --env-file C:/ztc-private/misp-a.env `
  --database misp --output C:/ztc-private/staging-a/misp.sql --quiesced
```

Fournir tous les `--compose-file` réellement utilisés, dans le même ordre que le déploiement.
Le mot de passe root est lu dans l'environnement du conteneur DB (`MARIADB_ROOT_PASSWORD`,
sinon `MYSQL_ROOT_PASSWORD`). Il ne figure ni dans la commande hôte ni dans sa sortie.
Le dump comprend tables, triggers, routines et événements ; il reste sensible avant chiffrement.

## Contenu et séparation des secrets

Archiver pour **chaque organisation** :

| Composant | Données à sélectionner |
|---|---|
| `misp-sql` | Dump neuf de la base MISP, sous un nom de base stable |
| `misp-files`, `misp-config`, `misp-gnupg` | Répertoires persistants `files`, `configs`, `gnupg` de l'instance MISP |
| `sharing` | `DATA_DIR` complet : paquets chiffrés, enveloppes, publications, réceptions, états d'import et SQLite |
| Autres applications | Volumes persistants de la passerelle, CTI, administration et blockchain : sessions/audit, anti-rejeu, idempotence et reçus ; conserver leurs configurations privées |
| Clés propres à l'organisation | Fichiers de chiffrement, toutes les anciennes clés encore nécessaires aux enveloppes, signature des requêtes, compte de transaction et secrets d'appel entre services |
| Configuration publique | Manifestes de clés/kid, manifeste de déploiement des contrats, chain ID et empreinte du genesis, paramètres de confirmation/indexation, images épinglées |

Sélectionner individuellement les fichiers de clés depuis le provisionnement US-005 :
son répertoire `private` contient aussi `validator_private.hex`, qui est **refusé**.
Les chemins `besu`, `nodes`, `node-*`, `validator`, `validators` et `nodekey` sont exclus.
Ne jamais renommer une identité de validateur pour contourner cette protection : l'outil
ne peut pas reconnaître toutes les clés arbitrairement renommées. Aucun outil de cette
story ne démarre de validateur. La reprise d'un validateur suit une procédure séparée,
après arrêt vérifié de l'ancien nœud ; deux nœuds ne doivent jamais partager son secret actif.

Créer une **clé de sauvegarde dédiée**, différente des clés applicatives. Ne jamais
l'inclure dans une source ; les alias/hardlinks et copies exactes de cette clé sont refusés.

```powershell
python tools/recovery.py keygen --output E:/ztc-key-custody/org-a-backup.key
python tools/recovery.py backup --org org-a --quiesced `
  --key-file E:/ztc-key-custody/org-a-backup.key --output D:/ztc-backups/org-a-20261217.ztcb `
  --source misp-sql=C:/ztc-private/staging-a/misp.sql `
  --source misp-files=C:/ztc-private/misp-a/files `
  --source misp-config=C:/ztc-private/misp-a/configs `
  --source misp-gnupg=C:/ztc-private/misp-a/gnupg `
  --source sharing=C:/ztc-private/org-a/sharing `
  --source encryption-key=C:/ztc-private/org-a/private/encryption_private.pem `
  --source request-key=C:/ztc-private/org-a/private/request_signing_private.pem `
  --source transaction-key=C:/ztc-private/org-a/private/transaction_private.hex
python tools/recovery.py verify --org org-a --key-file E:/ztc-key-custody/org-a-backup.key `
  --archive D:/ztc-backups/org-a-20261217.ztcb
```

Cet exemple couvre le noyau MISP/Sharing et trois clés : ajouter les autres composants
du tableau avec des labels publics uniques avant de considérer le point de reprise complet.
Ne pas sélectionner le dépôt entier. Adapter les chemins aux montages réellement déployés.
La sortie doit être extérieure aux sources. Les archives/clés existantes ne sont jamais écrasées.
Limites v1 : 16 Gio de données, 100 000 membres, noms portables Windows/POSIX, fichiers
ordinaires et dossiers seulement ; pas de liens, jonctions ou périphériques. Le stockage de
sortie doit supporter les liens physiques (par exemple NTFS/ext4) pour la publication atomique.

Le format v1 chiffre le flux tar/gzip en AES-256-GCM avec nonce aléatoire de 96 bits ;
l'en-tête et l'organisation sont authentifiés, ainsi que le manifeste interne SHA-256.
La restauration attend la validation du tag avant toute analyse ou extraction
([contrainte GCM](https://cryptography.io/en/stable/hazmat/primitives/symmetric-encryption/)).
La consolidation SQLite inclut les transactions WAL validées, sur une copie privée.
Les mutations détectées pendant la capture font échouer la publication ; elles ne remplacent
pas la mise au repos coordonnée des services.

Copier l'archive vérifiée sur un support distinct, hors hôte et à accès restreint. Conserver
la clé dans un coffre/support séparé, avec un responsable de récupération ; tester cet accès.
Une perte de clé rend l'archive inutilisable. Supprimer les dumps et préparations en clair
selon la politique du support ; l'outil retire ses fichiers temporaires mais ne promet pas
un effacement physique sécurisé sur SSD. Conserver des générations datées et une copie
du code/format de restauration ; vérifier périodiquement une copie hors hôte.

## Restaurer sans écraser le laboratoire

1. Choisir un hôte/répertoire isolé. L'ancien système reste arrêté avant toute bascule.
   La clé et les archives sont fournies par deux canaux privés ; ne publier aucun dump,
   PEM, `.env`, cookie ou journal brut dans GitHub/Jira.
2. Vérifier l'archive avec la commande précédente. Restaurer dans un chemin **inexistant**
   dont le parent privé existe. La vérification authentifie le flux entier, valide les chemins,
   types, tailles, arborescence et empreintes avant publication du dossier.

```powershell
python tools/recovery.py restore --org org-a --key-file E:/ztc-key-custody/org-a-backup.key `
  --archive D:/ztc-backups/org-a-20261217.ztcb --destination C:/ztc-private/restored-a
```

3. Créer un fichier privé `C:/ztc-private/recovery.env` contenant `RECOVERY_DB_PASSWORD`
   obtenu du coffre. Démarrer seulement la DB du
   [Compose de reprise](../infra/recovery/docker-compose.yml) avec un nouveau projet.

```powershell
docker compose -p ztc-restore-a-20261217 --env-file C:/ztc-private/recovery.env `
  -f infra/recovery/docker-compose.yml up -d --wait --wait-timeout 120
python tools/misp_recovery.py restore-db --project ztc-restore-a-20261217 `
  --compose-file infra/recovery/docker-compose.yml --env-file C:/ztc-private/recovery.env `
  --database misp --archive D:/ztc-backups/org-a-20261217.ztcb `
  --key-file E:/ztc-key-custody/org-a-backup.key --org org-a
```

L'adaptateur réauthentifie l'archive avant SQL et refuse une autre organisation/base,
un projet sans préfixe `ztc-restore-`, une application active dans ce projet, une base
non vide, un bind mount ou un volume DB d'un autre projet. Un import SQL interrompu
peut laisser une base partielle : abandonner ce volume isolé et repartir dans un projet
neuf, après inspection de l'opérateur. Aucun nettoyage de base existante n'est automatique.
Le dump authentifié reste du SQL privilégié : seuls les opérateurs de confiance peuvent
posséder la clé de sauvegarde ; la vérification `USE` n'est pas un bac à sable SQL.

4. Reconfigurer explicitement MISP et les applications sur les données restaurées, avec
   les versions d'images et secrets correspondants. Le Compose de reprise ne publie aucun
   port et ne démarre aucune application ; effectuer la qualification dans un réseau fermé
   avant toute connexion des services. Les identités et UUID A/B doivent rester distincts.
   Réattribuer les fichiers aux seuls UID/GID ou comptes de service attendus, avec droits
   minimaux ; ne pas rendre les secrets publics pour résoudre un problème de montage.
5. Vérifier l'événement A, l'import B, ses tags de provenance et UUID, les liens de réception
   et publications, le hash de chaque paquet confirmé et le déchiffrement destinataire.
   Une preuve de registre seule ne restitue ni paquet, ni enveloppe, ni clé manquante.
6. Reconstruire l'index dérivé depuis le registre confirmé, avec le **même** chain ID,
   genesis, manifeste/adresses et règles de confirmation. Depuis le service blockchain,
   configurer un `DATA_DIR` neuf et exécuter `python -m app.ledger.indexer rebuild`, puis
   `python -m app.ledger.indexer status`. Comparer le checkpoint et les publications attendues.
   Ne jamais effacer les reçus/idempotences dans un `DATA_DIR` actif pour rebâtir l'index.
7. Après validation humaine, basculer les services vers la seule instance restaurée et
   reprendre les écrivains. Garder les originaux arrêtés et tracer la date/point de reprise.
   L'outil ne choisit ni RPO/RTO, ni politique de rétention à la place de l'exploitant.

## Recette reproductible

```powershell
docker build --build-context sharing=services/sharing --build-context cti=services/cti `
  --build-context blockchain=services/blockchain --build-context ztc_auth=libs/ztc_auth `
  --build-context crypto=tools/contracts --build-context contracts=Docs/contracts/v1 `
  --build-context tools=tools -t ztc-recovery:us047 tests/recovery
docker run --rm --read-only --network none --tmpfs /tmp ztc-recovery:us047
python scripts/e2e_backup_restore.py
```

La recette crée uniquement des projets DB aléatoires privés, charge le schéma SQL de
l'image MISP épinglée, produit un vrai paquet/une réception avec le code Sharing/CTI,
simule la perte des sources, restaure, compare et nettoie ses propres volumes. Les données
et clés sont synthétiques ; le rapport publié ne contient que des contrôles et empreintes
publiques. En cas d'échec, `--diagnostics <fichier-neuf-hors-dépôt>` peut conserver un
diagnostic **privé** : ne jamais le joindre aux preuves publiques.

MariaDB, le schéma MISP, le chiffrement et les métadonnées sont réels. Le fournisseur
HTTP MISP et les logs du registre sont simulés : la recette n'exerce pas l'interface HTTP
MISP ni un Besu déployé. La reconstruction appelle le vrai indexeur sur ces logs simulés.
La recette cible et la relecture indépendante restent à effectuer avant le statut Done.
