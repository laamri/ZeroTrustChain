# Preuve de démarrage US-002

Générée le 2026-12-02 17:44 UTC sur Windows 11, Docker 29.9.3, Compose 5.7.0, commande `docker compose up -d --build`.

Captures : [tous disponibles](ecran-tous-disponibles.jpg) · [sharing-org-a arrêté](ecran-sharing-org-a-arrete.jpg)

## 1. Conteneurs (critère 1)

```
SERVICE            STATUS                        PORTS
blockchain-org-a   Up 2 minutes (healthy)        8003/tcp
blockchain-org-b   Up 2 minutes (healthy)        8003/tcp
cti-org-a          Up About a minute (healthy)   8001/tcp
cti-org-b          Up 2 minutes (healthy)        8001/tcp
gateway            Up 51 seconds (healthy)       127.0.0.1:8080->8080/tcp
sharing-org-a      Up 28 seconds (healthy)       8002/tcp
sharing-org-b      Up 2 minutes (healthy)        8002/tcp
web                Up 2 minutes                  127.0.0.1:5173->5173/tcp
```

## 2. Santé via la passerelle (critère 2)

```
/status/gateway            200 {"service":"gateway","status":"ok"}
/status/org-a/cti          200 {"service":"cti","status":"ok","organization":"org-a"}
/status/org-a/sharing      200 {"service":"sharing","status":"ok","organization":"org-a"}
/status/org-a/blockchain   200 {"service":"blockchain","status":"ok","organization":"org-a"}
/status/org-b/cti          200 {"service":"cti","status":"ok","organization":"org-b"}
/status/org-b/sharing      200 {"service":"sharing","status":"ok","organization":"org-b"}
/status/org-b/blockchain   200 {"service":"blockchain","status":"ok","organization":"org-b"}
```

## 3. Front

```
GET http://127.0.0.1:5173/ -> 200
<title>ZeroTrustChain — État des composants
GET http://127.0.0.1:5173/status/org-b/cti (relais Vite) -> {"service":"cti","status":"ok","organization":"org-b"}
```

## 4. Tests de démarrage dans les conteneurs (critère 2)

```
cti-org-a          9 passed in 0.52s
sharing-org-a      9 passed in 0.48s
blockchain-org-a   9 passed in 0.52s
cti-org-b          9 passed in 0.54s
sharing-org-b      9 passed in 0.51s
blockchain-org-b   9 passed in 0.51s
```

## 5. Routes refusées par la passerelle

```
/status/org-c/cti        {"status":"not_found"} (404)
/internal/cti/health     {"status":"not_found"} (404)
/api/v1/cti/events       {"status":"not_found"} (404)
```

## 6. Séparation des organisations (critère 3)

```
cti-org-a -> sharing-org-a (même organisation) : {"service":"sharing","status":"ok","organization":"org-a"}
cti-org-a -> cti-org-b (autre organisation)    : urllib.error.URLError: <urlopen error [Errno -5] No address associated with hostname>

Volumes du projet :
zerotrustchain-dev_blockchain-org-a-data
zerotrustchain-dev_blockchain-org-b-data
zerotrustchain-dev_cti-org-a-data
zerotrustchain-dev_cti-org-b-data
zerotrustchain-dev_sharing-org-a-data
zerotrustchain-dev_sharing-org-b-data
Fichier écrit dans cti-org-a, visible depuis cti-org-b ? False
Après redémarrage de cti-org-a, fichier conservé ? True
Système de fichiers de l application en lecture seule : OSError: [Errno 30] Read-only file system: '/app/x'
Service lancé sans ORG_SLUG : app.config.ConfigError: ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...) — code retour 1
```

## 7. Un service arrêté est indisponible sans bloquer les autres (critère 4)

```
$ docker compose stop sharing-org-a
/status/gateway            200 en 0.012051s {"service":"gateway","status":"ok"}
/status/org-a/cti          200 en 0.011012s {"service":"cti","status":"ok","organization":"org-a"}
/status/org-a/sharing      503 en 1.011889s {"status":"unavailable"}
/status/org-a/blockchain   200 en 0.019280s {"service":"blockchain","status":"ok","organization":"org-a"}
/status/org-b/sharing      200 en 0.022662s {"service":"sharing","status":"ok","organization":"org-b"}

$ docker compose start sharing-org-a
/status/org-a/sharing      200 {"service":"sharing","status":"ok","organization":"org-a"}
```

## 8. Aucun secret versionné (critère 3)

```
Fichiers .env réels suivis par Git : 0
Clés privées hors fixtures TEST-ONLY : 0
```

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
