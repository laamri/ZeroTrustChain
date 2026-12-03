# ZeroTrustChain

Partage de renseignements sur les menaces entre organisations : MISP pour les renseignements, registre Ethereum permissionné pour les preuves. Cadrage et état de l'art : [Docs/README.md](Docs/README.md). Contrats d'interface : [Docs/contracts/v1](Docs/contracts/v1/README.md).

Suivi des user stories, statuts Jira relevés et preuves de vérification : [backlog et suivi des changements](Docs/tracking/backlog.md).

Pour reprendre le travail après la fusion du registre : [passation US-006 et US-007](Docs/tracking/team-handoff-us006-us007.md). Le [guide du registre](contracts/README.md) décrit l'installation, la compilation, les tests et la démonstration locale.

## Démarrer l'environnement de développement (US-002)

Squelette exécutable : trois services sans logique métier, dupliqués pour deux organisations, une passerelle et un écran d'état. MISP (`infra/misp`) et Besu ont leurs propres stories.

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

Les six services et la passerelle doivent être `healthy`. Ensuite :

- écran d'état : http://localhost:5173
- passerelle : http://localhost:8080/status/gateway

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

Indisponibilité d'un service (critère 4) : arrêter un service, constater sur l'écran que lui seul passe à « Indisponible », puis le relancer.

```powershell
docker compose stop sharing-org-a
```

```powershell
docker compose start sharing-org-a
```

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
| passerelle | [infra/gateway](infra/gateway/nginx.conf) | 8080 | `/status/gateway` | `/status/<org>/<service>` (développement) |
| front | [web](web) | 5173 | — | — |

## Séparation des organisations

- Chaque service existe en deux instances, `*-org-a` et `*-org-b`, sur deux réseaux Docker distincts (`org-a`, `org-b`) : un service de A ne peut pas joindre un service de B.
- Chaque instance a son propre volume (`cti-org-a-data`, `cti-org-b-data`…).
- Les paramètres viennent de `config/org-<x>.env.example`. Pour les personnaliser, copier en `config/org-<x>.env`, ignoré par Git.
- Le dépôt ne contient aucun secret. Un service refuse de démarrer sans `ORG_SLUG` valide.
- La passerelle de développement voit les deux réseaux pour afficher l'état. Elle n'authentifie rien et n'est pas une frontière d'autorisation (US-008, US-009).

## Contenu du dépôt

| Dossier | Contenu |
|---|---|
| `Docs/` | Cadrage, ADR, contrats v1, preuves (`Docs/evidence/`) |
| `services/` | Services Python (FastAPI) |
| `web/` | Écran d'état (React, Vite) |
| `infra/` | Passerelle de développement, MISP |
| `config/` | Paramètres d'exemple par organisation |
| `tools/contracts/` | Validation des contrats (`make contracts-check`) |
