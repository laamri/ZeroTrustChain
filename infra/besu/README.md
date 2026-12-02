# Réseau privé Besu QBFT — 4 validateurs (SCRUM-12 / US-003)

Registre partagé du laboratoire : quatre nœuds Hyperledger Besu (A, B, C, D) en consensus
**QBFT**, sur un réseau Docker local, **sans frais de transaction** (pas d'ETH à acheter).

> Les quatre nœuds tournent sur une seule machine : ils *simulent* quatre organisations.
> Une indépendance réelle exigerait des machines et des administrations distinctes (hors périmètre).

## Prérequis

- Docker Desktop (ou Docker Engine) avec `docker compose` v2
- Python ≥ 3.10
- Pour la transaction de test : `pip install -r infra/besu/scripts/requirements.txt` (eth-account)

## Commandes

Toutes les commandes se lancent depuis la racine du dépôt.

```powershell
python infra/besu/scripts/besu_network.py generate        # genesis + clés de nœud + liste d'autorisation
python infra/besu/scripts/besu_network.py up              # démarre les 4 nœuds
python infra/besu/scripts/besu_network.py smoke-network   # vérification complète (voir ci-dessous)
python infra/besu/scripts/besu_network.py rogue-test      # un nœud incompatible ne rejoint pas le réseau
python infra/besu/scripts/besu_network.py restart-test    # redémarrage : données et chaîne conservées
python infra/besu/scripts/besu_network.py down            # arrêt, données conservées
python infra/besu/scripts/besu_network.py down --volumes  # arrêt + suppression des données de chaîne
```

`smoke-network --report <fichier.json>` écrit un relevé (chain_id, pairs, blocs, validateurs,
transaction de test), sans aucune clé.

### Ce que vérifie `smoke-network`

| Vérification | Critère |
|---|---|
| `eth_chainId` = 20261 sur les 4 nœuds, même bloc genesis | CA 1 |
| `net_peerCount` = 3 sur chaque nœud | CA 1 |
| Les blocs avancent et un bloc récent a le même hash partout | CA 1 |
| `qbft_getValidatorsByBlockNumber` = les 4 adresses générées | CA 1 |
| Transaction signée par un compte jetable **à solde 0**, `gasPrice` 0, confirmée | CA 2 |

`rogue-test` démarre un 5ᵉ nœud avec un genesis au chain_id 20262 qui pointe vers node-a : il
reste à 0 pair, node-a garde 3 pairs et les validateurs sont inchangés (CA 3).
`restart-test` arrête/redémarre les conteneurs sans supprimer les volumes et vérifie que le
dernier bloc connu a toujours le même hash et que la chaîne repart (CA 4).

## Configuration

| Élément | Valeur | Où |
|---|---|---|
| Image | `hyperledger/besu:26.10.2` (surchargeable par `BESU_VERSION`) | `docker-compose.yml` |
| chain_id | 20261 | `config/qbft-config.json` |
| Consensus | QBFT, bloc toutes les 2 s, epoch 30000 | `config/qbft-config.json` |
| Gas | `zeroBaseFee: true` + `--min-gas-price=0`, gasLimit de bloc élevé | genesis + options |
| Permissions réseau | `--permissions-nodes-config-file` : seules les 4 enodes générées sont acceptées | `generated/permissions_config.toml` |
| Réseau Docker | `ztc-besu-net`, 172.30.40.0/24 (A=.11, B=.12, C=.13, D=.14) | `docker-compose.yml` |
| Données | volumes nommés `ztc-besu_node-{a..d}-data` | `docker-compose.yml` |

### Ports et exposition

| Nœud | JSON-RPC HTTP (hôte) | P2P |
|---|---|---|
| node-a | `127.0.0.1:8545` | 30303, réseau Docker uniquement |
| node-b | `127.0.0.1:8546` | idem |
| node-c | `127.0.0.1:8547` | idem |
| node-d | `127.0.0.1:8548` | idem |

- Le JSON-RPC n'est publié que sur la boucle locale ; ports modifiables par `NODE_A_RPC_PORT` … `NODE_D_RPC_PORT`.
- API activées : `ETH,NET,QBFT,WEB3` uniquement (pas d'`ADMIN`, `DEBUG`, `TXPOOL`, `PERM`) ;
  WebSocket et GraphQL désactivés ; `--host-allowlist` restreint aux noms locaux et aux nœuds.
- Aucun compte n'est déverrouillé dans les nœuds : les transactions doivent être signées côté client.

### Clés

`generate` écrit dans `infra/besu/generated/` (ignoré par git) : `genesis.json`, une clé de nœud par
dossier `nodes/node-x/`, `permissions_config.toml`, `network.json` (adresses publiques et enodes)
et `network.env`. Les clés sont montées en lecture seule dans le seul conteneur concerné et ne
sont jamais affichées. Régénérer (`generate --force`) impose `down --volumes`, puisque le genesis change.

## Limites

- Quatre validateurs tolèrent la panne d'**un** nœud (QBFT : `f = ⌊(n−1)/3⌋`) ; avec deux nœuds arrêtés, plus aucun bloc n'est produit.
- Les adresses IP du réseau Docker sont fixes : le sous-réseau 172.30.40.0/24 doit être libre.
- Pas de contrats métier ni de comptes utilisateurs ici (stories suivantes).
