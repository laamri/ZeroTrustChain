# ZeroTrustChain

Renouveler la clé de chiffrement : [procédure de rotation et rétention des anciennes clés](Docs/key-rotation.md).

Installation et reprise : [guide opérateur](Docs/deployment-guide.md), [profils multi-hôtes](infra/multihost/README.md). État des exigences et preuves : [matrice de recette](Docs/acceptance/README.md).

Partage de renseignements sur les menaces entre organisations : MISP pour les renseignements, registre Ethereum permissionné pour les preuves. Cadrage et état de l'art : [Docs/README.md](Docs/README.md). Contrats d'interface : [Docs/contracts/v1/README.md](Docs/contracts/v1/README.md).

Suivi des user stories, statuts Jira relevés et preuves de vérification : [backlog et suivi des changements](Docs/tracking/backlog.md).

État de clôture : [audit des 63 US, livraisons récentes et validations restantes](Docs/tracking/project-audit-2026-12-18.md).

Pour préparer le rapport : [catalogue des captures par user story](Docs/evidence/README.md), avec légendes, provenance et limites des tests.

Utiliser la plateforme : [guide illustré des utilisateurs et administrateurs (US-056)](Docs/user-guide/README.md), [atelier synthétique A → B](Docs/user-guide/workshop.md).

Diagnostic des dépendances, tâches et traces de publication/import : [guide opérateur US-046](Docs/operations.md).

Recette protégée : [HTTPS, autorité locale, renouvellement et réseaux privés (US-048)](infra/recipe/README.md).

Vérification des refus : [recette de sécurité HTTPS des API (US-051)](Docs/security-acceptance.md).

Qualification et livraison candidate : [rapport de réalisation](Docs/final-report.md), [recette de résilience](Docs/resilience.md), [protocole et pilote benchmark](Docs/benchmark.md).

Pour reprendre le travail après la fusion du registre : [passation US-006 et US-007](Docs/tracking/team-handoff-us006-us007.md). Le [guide des registres](contracts/README.md) décrit l'installation, la compilation, les tests et la démonstration locale.

## Démarrer l'environnement de développement (US-002)

Squelette exécutable : trois services sans logique métier, dupliqués pour deux organisations, une passerelle d'authentification par organisation (US-008), un point d'entrée Nginx et un front. MISP (`infra/misp`) et Besu ont leurs propres stories.

### Prérequis

- Docker Desktop (ou Docker Engine) avec Compose v2.24 ou plus récent
- Ports libres sur la machine : `5173` (front) et `8080` (passerelle), liés à `127.0.0.1` uniquement

Node et Python ne sont pas nécessaires : tout est construit dans les conteneurs.

### Démarrer

```powershell
docker compose up -d --build
```

```powershell
docker compose ps
```

Les six services, les trois passerelles `gateway-org-a|b|d` et le point d'entrée `gateway` doivent être `healthy`. Ensuite :

- choix de l'organisation et état des composants : http://localhost:5173
- connexion à l'organisation A : http://org-a.localhost:5173 (B : `org-b.localhost`, coordinateur : `org-d.localhost`)
- point d'entrée : http://localhost:8080/status/gateway

Les navigateurs résolvent `*.localhost` vers la machine locale et le traitent comme un contexte sécurisé : le cookie `__Host-cti_session` (`Secure`) y est accepté sans certificat. Hors poste de développement, la passerelle doit être servie en HTTPS.

### Se connecter (US-008)

Aucun compte ni mot de passe n'est livré. Créer les comptes de démonstration de chaque organisation ; les mots de passe aléatoires s'affichent **une seule fois** :

```powershell
docker compose exec gateway-org-a python -m app.accounts seed-demo
```

```powershell
docker compose exec gateway-org-b python -m app.accounts seed-demo
```

```powershell
docker compose exec gateway-org-d python -m app.accounts seed-demo
```

Comptes créés : `admin-a` (org_admin), `analyste-a` (contributor), `lecteur-a` (reader), `desactive-a` (désactivé) ; `admin-b`, `analyste-b`, `lecteur-b` ; `coordinateur` sur l'instance D. Détails, création d'un compte et désactivation : [services/gateway](services/gateway/README.md).

Vérification de bout en bout (mot de passe demandé en saisie masquée, rien n'est affiché) :

```powershell
python scripts/e2e_auth.py --org org-a --username analyste-a --disabled-username desactive-a
```

### Rôles et isolation (US-009)

Après connexion, l'espace n'affiche que les actions permises par la [matrice des rôles](Docs/contracts/v1/role-matrix.md). Ce masquage n'est pas une protection : chaque service refuse lui-même une action interdite (403 `ROLE_FORBIDDEN`), via la bibliothèque partagée [ztc_auth](libs/ztc_auth/README.md). Rôles : `coordinator`, `org_admin`, `contributor` (« analyste »), `reader`.

```powershell
python scripts/e2e_roles.py --reader lecteur-a --contributor analyste-a --admin admin-a
```

Après modification d'un `x-roles` dans un contrat OpenAPI, régénérer la matrice (sinon `make contracts-check` échoue) :

```powershell
python tools/contracts/gen_role_matrix.py
```

### Tester

Tests de démarrage de chaque service, dans son conteneur :

```powershell
docker compose exec cti-org-a python -m pytest -q -p no:cacheprovider
```

```powershell
docker compose exec sharing-org-a python -m pytest -q -p no:cacheprovider
```

```powershell
docker compose exec blockchain-org-a python -m pytest -q -p no:cacheprovider
```

```powershell
docker compose exec gateway-org-a python -m pytest -q -p no:cacheprovider
```

```powershell
docker compose exec gateway-org-a python -m pytest -q -p no:cacheprovider tests_ztc_auth
```

```powershell
docker compose run --rm --no-deps --entrypoint npm web test
```

Indisponibilité d'un service (critère 4) : arrêter un service, constater sur l'écran que lui seul passe à « Indisponible », puis le relancer.

```powershell
docker compose stop sharing-org-a
```

```powershell
docker compose start sharing-org-a
```

### Déployer le socle sur Besu (US-012)

Voir [tools/chain/README.md](tools/chain/README.md) : `deploy` déploie désormais les vrais contrats `OrganizationRegistry` et `PublicationRegistry`, puis écrit le manifeste ; `check` le relit sans clé.

### Arrêter

```powershell
docker compose down
```

`docker compose down -v` supprime aussi les volumes, donc les données locales des deux organisations.

En cas de problème :

```powershell
docker compose logs --tail=50
```

## Composants

| Composant | Dossier | Port interne | Santé | Préfixes réservés ([api-owners](Docs/contracts/v1/api-owners.md)) |
|---|---|---|---|---|
| cti | [services/cti](services/cti) | 8001 | `/internal/cti/health` | `/api/v1/cti`, `/internal/cti` |
| sharing | [services/sharing](services/sharing) | 8002 | `/internal/sharing/health` | `/api/v1/sharing`, `/exchange/v1`, `/internal/sharing` |
| blockchain | [services/blockchain](services/blockchain) | 8003 | `/internal/chain/health` | `/api/v1/chain`, `/internal/chain` |
| gateway (passerelle d'organisation) | [services/gateway](services/gateway) | 8000 | `/internal/gateway/health` | `/api/v1/auth`, `/internal/gateway` |
| point d'entrée Nginx (`gateway`) | [infra/gateway/nginx.conf](infra/gateway/nginx.conf) | 8080 | `/status/gateway` | `/status/<org>/<service>` (développement) ; `/api/*` relayé selon l'hôte `org-x.localhost` |
| front | [web](web) | 5173 | — | — |

## Séparation des organisations

- Chaque service existe en deux instances, `*-org-a` et `*-org-b`, sur deux réseaux Docker distincts (`org-a`, `org-b`) : un service de A ne peut pas joindre un service de B.
- Chaque instance a son propre volume (`cti-org-a-data`, `cti-org-b-data`…).
- Les paramètres viennent de `config/org-<x>.env.example`. Pour les personnaliser, copier en `config/org-<x>.env`, ignoré par Git.
- Le dépôt ne contient aucun secret. Un service refuse de démarrer sans `ORG_SLUG` valide.
- Le point d'entrée Nginx voit les réseaux des organisations pour afficher l'état et relayer `/api/*` vers la passerelle de l'organisation désignée par le nom d'hôte. Il n'authentifie rien : la session est contrôlée par `gateway-org-<x>` (US-008).
- Chaque passerelle a ses comptes, ses sessions et sa clé de session : une session ouverte chez A est refusée par B.
- La passerelle relaie `/api/v1/cti|sharing|chain` vers les services **de sa propre organisation** avec un jeton de service signé (Ed25519, 60 s). Chaque service vérifie la signature, l'audience, l'organisation et le rôle (US-009) ; l'organisation et le rôle ne sont jamais lus dans la requête du client.

## Contenu du dépôt

| Dossier | Contenu |
|---|---|
| `Docs/` | Cadrage, ADR, contrats v1, preuves (`Docs/evidence/`) |
| `services/` | Services Python (FastAPI), dont la passerelle d'organisation |
| `libs/ztc_auth/` | Middleware commun d'authentification et d'autorisation, partagé sans copie |
| `web/` | Écran d'état (React, Vite) |
| `infra/` | Passerelle de développement, MISP |
| `config/` | Paramètres d'exemple par organisation (A, B et D coordinateur) |
| `scripts/` | CI locale, chargement MISP, vérification de bout en bout de l'authentification |
| `tools/contracts/` | Validation des contrats (`make contracts-check`) |
| `tools/chain/` | deploy-core : déploiement des contrats du socle et manifeste (US-012) |
| `libs/ztc_chain/` | Manifeste de déploiement et contrôles de compatibilité de chaîne, partagés |
