# Deux instances MISP de laboratoire — US-006 / SCRUM-18

Les dossiers `misp-a/` et `misp-b/` définissent deux projets Compose indépendants. Le corpus de référence appartient à A. B doit conserver un événement local distinct, sans recevoir les événements de A avant un import explicitement autorisé par la plateforme. La recette distante de B reste différée par accord avec le responsable du laboratoire.

| Instance | HTTPS local | HTTP local | Compte initial du template | Projet / volume DB |
|---|---|---|---|---|
| A | https://localhost:8443 | http://localhost:8083 | `admin-a@lab.example` | `misp-a` / `misp-a_mysql_data` |
| B | https://localhost:9443 | http://localhost:9083 | `admin-b@lab.example` | `misp-b` / `misp-b_mysql_data` |

Les adresses d'écoute sont `127.0.0.1` par défaut ; MariaDB et Valkey n'exposent aucun port hôte. Pour une machine distante, utiliser un tunnel SSH/VPN vers ces interfaces locales. Toute ouverture sur une adresse du laboratoire se règle explicitement avec `MISP_BIND_ADDRESS`.

## Images et stockage

Les images précompilées sont figées par digest dans les deux fichiers Compose. [images.lock.json](images.lock.json) conserve leurs références publiques et les architectures annoncées au registre, résolues le **5 décembre 2026** : MISP core et nginx `v2.5.53`, modules `v3.1.6`, MariaDB branche `10.11`, Valkey branche `7.2` et SMTP `2.0.12`. Les branches MariaDB/Valkey sont figées à un digest précis. Le profil facultatif `misp-guard` est également figé ; il n'est pas activé dans la recette de base.

Il n'y a plus de build pointant vers des dossiers absents. Utiliser `pull` puis `up`, sans `--build`. L'origine des fichiers reste consignée dans [UPSTREAM_VERSION.txt](UPSTREAM_VERSION.txt).

Chaque projet possède ses volumes `mysql_data`, `cache_data`, `misp_guard_ca` et ses propres dossiers `configs/`, `logs/`, `files/`, `gnupg/`, `ssl/`. Ces chemins et les noms des volumes existants sont conservés. Sur une pile déjà initialisée, garder son `.env`, ses identifiants DB et ses données ; compléter les variables obligatoires sans régénérer les mots de passe de sa base.

## Préparer une nouvelle instance

Prérequis : Docker avec Compose v2, Python 3.12+ pour le chargement du corpus. Les commandes PowerShell suivantes se lancent depuis la racine du dépôt.

```powershell
Set-Location infra/misp/misp-a
if (-not (Test-Path -LiteralPath .env)) { Copy-Item template.env .env }
```

Dans `.env`, renseigner quatre secrets propres à cette instance, provenant du stockage protégé de l'opérateur : `ADMIN_PASSWORD`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `REDIS_PASSWORD`. Ces valeurs sont obligatoires ; une valeur absente ou vide arrête Compose avec le nom de la variable manquante. A et B ont des secrets, comptes et UUID d'organisation distincts. Conserver `DISABLE_PRINTING_PLAINTEXT_CREDENTIALS=true` et les champs de synchronisation `SYNCSERVERS*` vides.

Protéger `.env` avec les ACL NTFS sous Windows ou le mode `0600` sous POSIX, selon le [guide des secrets](../../Docs/security/secrets-guide.md). Les fichiers `.env` sont ignorés par Git. Sous Windows, pour un nouveau fichier hérité du dossier de l'opérateur :

```powershell
$labIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .env /inheritance:r /grant:r "${labIdentity}:F"
```

Préparer un certificat local distinct. Depuis le dossier de l'instance, sur une nouvelle pile :

```powershell
New-Item -ItemType Directory -Force ssl | Out-Null
$images = (Get-Content ../images.lock.json -Raw | ConvertFrom-Json).images
docker run --rm --entrypoint openssl -v "${PWD}/ssl:/out" $images.core.image req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout /out/key.pem -out /out/cert.pem
docker run --rm --entrypoint sh -v "${PWD}/ssl:/out" $images.core.image -c "chgrp 101 /out/*.pem && chmod 640 /out/key.pem && chmod 644 /out/cert.pem"
docker compose -p misp-a config --quiet
docker compose -p misp-a pull
docker compose -p misp-a up -d
docker compose -p misp-a ps
```

Pour B, appliquer les mêmes étapes dans `infra/misp/misp-b`, avec `-p misp-b`. Garder les ports et l'organisation du template B. Ne pas copier le `.env`, le dossier `configs/` ni le volume DB de A.

Le premier démarrage peut durer jusqu'à environ 30 minutes sur les montages Windows pendant l'installation des galaxies et taxonomies. Le délai de démarrage du healthcheck est réglé à `30m` (`MISP_START_PERIOD`) ; le conteneur peut devenir sain avant cette échéance. Une fois le core sain, relancer `up -d` si nginx n'a pas été créé lors d'une tentative antérieure.

## Clé API et chargement du corpus A

Se connecter à A, ouvrir le profil de l'utilisateur de chargement puis **Auth keys**, et créer une clé limitée à son compte et à son organisation, avec les droits de lecture et d'ajout d'événements nécessaires au seed. Utiliser une expiration et, si disponible, une restriction IP. Stocker la clé dans le coffre de l'opérateur, hors du dépôt. Masquer le champ lors de toute capture et révoquer une clé temporaire après la vérification.

Depuis la racine du dépôt, lire la clé sans l'afficher et la transmettre au script par environnement :

```powershell
python scripts/seed_misp.py validate
$mispApiSecret = Read-Host "Clé API MISP A" -AsSecureString
try {
    $env:MISP_API_KEY = [Net.NetworkCredential]::new("", $mispApiSecret).Password
    python scripts/seed_misp.py seed --url https://localhost:8443 --insecure
    if ($LASTEXITCODE -ne 0) { throw "Chargement MISP refusé ou non confirmé" }
} finally {
    Remove-Item Env:MISP_API_KEY -ErrorAction SilentlyContinue
    $mispApiSecret = $null
}
```

`--insecure` correspond au certificat auto-signé de ce laboratoire ; pour un certificat reconnu, l'omettre. Le [corpus US-004](../../tests/fixtures/cti/README.md) comprend **12 événements valides**, **27 attributs** et **8 exemples invalides jamais chargés**. Les événements restent non publiés, avec `distribution: 0`. Un second passage ajoute zéro événement. Le script exige un ID MISP positif et l'UUID attendu avant de compter une création ; un message d'erreur ou une réponse vide ne produit pas de faux succès.

Ne pas lancer ce chargement sur B. Y créer uniquement un événement local distinct pendant sa recette, pour démontrer l'isolation.

L'import et le futur partage sont deux validations distinctes : les fixtures actuelles restent à `distribution: 0`, alors que le manifeste prévoit B autorisée pour 11 cas. Le [contrat d'interface](../../Docs/contracts/v1/README.md) interdit de préparer un partage de distribution 0. Cet écart, déjà relevé dans la [passation](../../Docs/tracking/team-handoff-us006-us007.md), doit être traité avec la politique du corpus avant une recette de partage. Le seed conserve volontairement les événements déjà présents ; une modification du JSON seule ne migre pas leur politique dans MISP.

## Persistance et diagnostic

Noter l'UUID d'un événement test, redémarrer la pile avec `docker compose -p misp-a restart`, attendre le retour à l'état sain puis retrouver le même événement **sans relancer le seed**. Les volumes et dossiers sont conservés par un redémarrage normal et par `down` sans suppression des volumes. Ne pas utiliser `down -v` pour cette vérification.

Un secret obligatoire absent est diagnostiqué avant le démarrage par `config --quiet`. Pour une panne DB, vérifier le nom du service `db`, la santé de MariaDB et la cohérence des identifiants avec la base existante. Un message « Unknown server host » désigne un hôte introuvable ; un refus d'authentification désigne un compte ou mot de passe incohérent. Consulter les logs localement et ne partager qu'un diagnostic expurgé. `docker compose config` sans `--quiet` contient les valeurs d'environnement : il ne constitue pas une capture de preuve.

Les contrôles automatiques se lancent depuis la racine :

```powershell
python -m unittest discover -s tests/infra -v
python -m unittest discover -s tests/cti -v
```

Ils vérifient la configuration rendue par Compose, les images figées, les interfaces locales, la séparation des ports, réseaux et stockages, ainsi que le refus des secrets absents sans affichage de leur valeur. Ils ne démarrent pas MISP B.

## Ressources observées et preuves

Photographie de la pile A existante le **5 décembre 2026**, après retour à l'état sain, par `docker stats --no-stream` :

| Conteneur | Mémoire observée |
|---|---:|
| core | 451,6 MiB |
| modules | 438,6 MiB |
| MariaDB | 260,2 MiB |
| SMTP | 24,8 MiB |
| Valkey | 10,1 MiB |
| nginx | 8,0 MiB |
| Total A | environ 1,17 GiB |

Ce relevé concerne la pile A existante ; la consommation de B et les pics de charge restent à mesurer. Les nouveaux digests ont été vérifiés au registre ; la pile A existante n'a pas été recréée avec ces références pendant cette correction. L'essai de téléchargement du nouveau core a dépassé 240 secondes : la validation d'une installation fraîche avec ces images reste à réaliser lorsque le téléchargement aboutira.

Les [preuves US-006](../../Docs/evidence/US-006/README.md) conservent le redémarrage A et le refus DB du 3 décembre. La recette restante pour B doit montrer son événement local, l'absence des UUID de A, ses volumes propres et la persistance de son événement après redémarrage. La relecture par un autre membre reste nécessaire.
