# Recette HTTPS et réseaux privés — US-048 / SCRUM-37

Ce profil de laboratoire local complète `compose.yaml` et utilise un projet et des volumes
`zerotrustchain-recipe` distincts du développement. Navigateur et échanges A/B passent par
HTTPS sur **8445**, avec des noms stables. Aucun port HTTP, MISP, DB, cache, stockage ou
JSON-RPC n'est publié. Les signatures US-028 et les autorisations métier restent appliquées
par les services. La recette ne remplace pas le provisionnement des identités, comptes,
clés et contrats US-005/US-020.

## Autorité et confiance explicites

Prérequis : Docker Compose **2.24.4+**, Python 3.12+ et `requirements-ci.txt`. Depuis la racine :

```powershell
python -m pip install -r requirements-ci.txt
python scripts/recipe_tls.py init
$env:RECIPE_TLS_DIR = (Resolve-Path .secrets/recipe-tls).Path
```

Saisir une phrase secrète de CA d'au moins 16 octets, conservée séparément. L'automatisation
peut fournir `--password-file` vers un fichier protégé hors Git ; ne pas passer la phrase
secrète dans les arguments ou les journaux. `init` refuse d'écraser un répertoire existant.

| Chemin sous `RECIPE_TLS_DIR` | Usage |
|---|---|
| `authority/ca.key.pem` | CA P-256 chiffrée, privée, jamais montée dans les conteneurs |
| `trust/ca.pem` | CA publique à distribuer et approuver explicitement |
| `servers/edge/{cert.pem,key.pem}` | Frontal HTTPS, noms `org-a/b/d.localhost`, `exchange-a/b.localhost`, `localhost` |
| `servers/misp-a/`, `servers/misp-b/` | Certificats HTTPS privés de chaque MISP |

Sous Windows, le script retire l'héritage ACL des répertoires privés et accorde l'accès
au compte courant et à SYSTEM. Sous Linux, répertoires privés 0700, clés 0600, CA privée
chiffrée ; le sous-répertoire `trust` est lisible pour les clients car il ne contient que
le certificat public. `.secrets/` est ignoré par Git. Sauvegarder la CA chiffrée hors ligne
et limiter les droits du fichier de phrase secrète ; ne jamais monter le répertoire racine
TLS ou `authority` dans une application.

Approuver **uniquement** `trust/ca.pem` dans le magasin de racines du navigateur du poste
de recette, après comparaison de son empreinte SHA-256 par un canal de confiance.
Windows/Edge : importer dans « Autorités de certification racines de confiance » du compte
de recette, via l'assistant de certificats Windows. Firefox : importer cette CA dans
Paramètres → Vie privée et sécurité → Certificats → Autorités, pour les sites web.
Retirer cette confiance après le laboratoire. Aucun certificat client ni clé de CA n'est
à importer dans le navigateur. Ne pas accepter une exception de certificat.

## Démarrer les applications

Sous Linux, définir aussi `RECIPE_TLS_DIR` avec un chemin absolu, `RECIPE_UID=$(id -u)` et
`RECIPE_GID=$(id -g)` : le frontal lit la clé appartenant à cet utilisateur, sans élargir ses droits.
Sous Docker Desktop, UID/GID 101 par défaut. Les commandes Compose suivantes sont identiques :

```powershell
docker compose -f compose.yaml -f compose.recipe.yaml config --quiet
docker compose -f compose.yaml -f compose.recipe.yaml up -d --build
docker compose -f compose.yaml -f compose.recipe.yaml ps
```

Ouvrir `https://org-a.localhost:8445/` (B : `org-b.localhost`, D : `org-d.localhost`).
Les navigateurs résolvent ces noms vers le poste local. Le build compilé remplace Vite.
Les comptes et données de développement ne sont pas copiés dans les volumes de recette.
Les anciens `/status/org-x/service` de développement sont fermés ; seul `/status/gateway`
reste une sonde publique. Les autres fonctionnalités passent par les API authentifiées.

Dans l'annuaire signé, publier les origines `https://exchange-a.localhost:8445` et
`https://exchange-b.localhost:8445`. Depuis chaque réseau d'échange Docker, ces deux noms
désignent le frontal TLS ; A ne rejoint jamais le réseau interne de B. Les Sharing reçoivent
`EXCHANGE_CA_FILE=/run/ztc/recipe-ca/ca.pem`. Les redirections ne sont pas suivies et les
origines HTTP sont refusées avant signature et connexion. Le profil reste local : pour une
recette sur plusieurs machines, prévoir DNS, certificats et pare-feu adaptés séparément.

## MISP et Besu

Démarrer d'abord les applications pour créer les réseaux privés nommés `ztc-recipe-misp-a/b`
et `ztc-recipe-rpc-a/b/d`. Conserver le même `RECIPE_NETWORK_PREFIX` partout si modifié.
Utiliser des secrets MISP provisionnés selon son guide ; aucun mot de passe n'est fourni ici.

Sous Linux, permettre au seul groupe du Nginx MISP (GID 101) de lire ses clés, après génération :
`chgrp 101 .secrets/recipe-tls/servers/misp-*/ .secrets/recipe-tls/servers/misp-*/key.pem`,
`chmod 750 .secrets/recipe-tls/servers/misp-*/`, puis
`chmod 640 .secrets/recipe-tls/servers/misp-*/key.pem` (droits administrateur si nécessaires).
Le répertoire `authority` reste privé. Sous Docker Desktop, les bind mounts sont gérés par Docker.

Exemple MISP A depuis la racine ; pour B remplacer le côté, le projet et le fichier de base :

```powershell
$env:RECIPE_MISP_SIDE = 'a'
docker compose -p misp-a-recipe --env-file infra/misp/misp-a/.env -f infra/misp/misp-a/docker-compose.yml -f infra/misp/compose.recipe.yaml up -d
```

Seul `misp-nginx` rejoint le réseau API privé de CTI A, sous le nom `misp-a`, sur 8443/TLS.
DB/cache/modules restent dans le réseau MISP interne. CTI reçoit `MISP_TLS_VERIFY=true` et
`MISP_CA_BUNDLE_FILE` ; une configuration MISP déjà enregistrée doit utiliser
`https://misp-a:8443` (B : `https://misp-b:8443`). Les instances réelles existantes ne sont
pas modifiées par la suite de tests. Les réseaux internes coupent les sorties Internet :
préparer les images et le corpus avant le démarrage ; SMTP externe et feeds Internet sont
hors de ce profil de recette.

Besu : réutiliser les artefacts privés générés selon `infra/besu/README.md`, sans `--force` :

```powershell
docker compose -p besu-recipe --env-file infra/besu/generated/network.env -f infra/besu/docker-compose.yml -f infra/besu/compose.recipe.yaml up -d
```

Le plan QBFT conserve son adressage `172.30.40.0/24` : un ancien réseau Besu de développement
occupant ce sous-réseau doit être arrêté et son réseau libéré avant cette recette, sans
supprimer ses volumes. Chaque service blockchain rejoint uniquement son réseau RPC prévu
(A, B ou D). Les appels HTTP internes RPC et entre services restent privés ; l'entrée
utilisateur n'atteint aucun de ces réseaux. Le stockage des paquets est un volume local
de Sharing, sans service de stockage publié ni montage dans le frontal.

## Renouveler et vérifier

CA : 730 jours ; serveurs : 90 jours. Renouveler avant expiration, par exemple après 60 jours :

```powershell
python scripts/recipe_tls.py renew
docker compose -f compose.yaml -f compose.recipe.yaml exec gateway nginx -t
docker compose -f compose.yaml -f compose.recipe.yaml exec gateway nginx -s reload
```

Recharger aussi chaque `misp-nginx` avec la commande Compose de son projet. Les certificats
sont remplacés atomiquement ; les clés serveur et la CA restent identiques. Mot de passe
erroné, CA absente, clé absente ou CA expirant dans moins de 90 jours : refus sans nouvelle
autorité implicite. Avant expiration de la CA, préparer une nouvelle autorité dans un autre
répertoire, distribuer sa confiance puis basculer les montages et retirer l'ancienne CA.
Aucun abonnement, domaine public, option de contournement TLS ou clé versionnée n'est nécessaire.

Le service admin D conserve sa CA interne distincte (initialiseur existant, certificats de
30 jours). Dans sa fenêtre de renouvellement (moins de 7 jours restants), lancer
`docker compose -f compose.yaml -f compose.recipe.yaml run --rm --no-deps admin-tls-init`, puis
`docker compose -f compose.yaml -f compose.recipe.yaml restart admin-org-d gateway-org-d` pour
charger le certificat et sa nouvelle CA ensemble. L'annuaire/admission autonome conserve
sa propre procédure décrite dans son guide US-020.

```powershell
python -m unittest discover -s tests/tls -v
python tests/tls/run_live.py
```

La seconde commande construit les vrais frontal et Sharing, lance des backends synthétiques
dans un projet Docker aléatoire, vérifie le client signé, les refus de certificats et les
connexions directes par IP. Chromium importe la CA dans un magasin NSS propre au conteneur
éphémère : aucun magasin du poste n'est modifié. Le navigateur refuse la même page sans
cette CA. Les conteneurs/réseaux de test sont supprimés même en cas d'échec. `--skip-browser`
est réservé à un diagnostic local ; la CI exécute la suite complète avec le navigateur.

Références : [fusion Compose et `!override`/`!reset`](https://docs.docker.com/reference/compose-file/merge/),
[réseaux Compose](https://docs.docker.com/reference/compose-file/networks/),
[configuration HTTPS Nginx](https://nginx.org/en/docs/http/configuring_https_servers.html).
