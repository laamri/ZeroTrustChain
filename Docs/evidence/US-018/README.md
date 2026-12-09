# US-018 / SCRUM-24 — Parcourir et consulter les événements du MISP local

**Statut : implémenté localement, relecture à faire.** Branche `SCRUM-24-us-018-evenements-misp`, construite sur `SCRUM-20-us-010-…` (US-010, adaptateur PyMISP et configuration MISP par organisation, pas encore fusionnée dans `develop`) avec `develop` fusionné. US-010 doit être fusionnée avant ou avec cette branche. Aucun statut Jira modifié.

Code : [events.py](../../../services/cti/app/events.py) (filtres, curseur, projections), [misp.py](../../../services/cti/app/misp.py) (`search_events`, `get_event`), [main.py](../../../services/cti/app/main.py) (routes), [web/src/events.js](../../../web/src/events.js) et écran `EventsBrowser` dans [main.jsx](../../../web/src/main.jsx). Contrat : `listEvents` et `getEvent` dans [cti.openapi.yaml](../../contracts/v1/openapi/cti.openapi.yaml). Tests : [test_events.py](../../../services/cti/tests/test_events.py), [events.test.mjs](../../../web/tests/events.test.mjs).

| Critère | Statut | Preuve |
|---|---|---|
| 1. A retrouve et ouvre un événement connu du corpus avec attributs et restrictions | **simulé** (faux PyMISP, deux instances A et B) : l'événement `558c4f1b-…` (evt-001 du corpus US-004) apparaît dans la liste et s'ouvre avec contexte, source, TLP, distribution, attributs directs et d'objets. Écran vérifié dans le navigateur contre une passerelle factice servant le corpus réel via les projections du service. |
| 2. Pagination et filtres stables, sans secret | **simulé** : parcours complet en pages de 2 identique sur deux passages, sans doublon ; filtres UUID, texte, dates, type d'IOC et combinés ; curseur lié aux filtres et à la taille (sinon 422) ; liste en métadonnées seules (`metadata=True`) ; ni clé API, ni référence de secret, ni URL MISP dans les réponses. |
| 3. Modifier un identifiant ou `org_id` n'ouvre pas le MISP de B | **simulé** : UUID d'un événement de B → 404 ; `org_id`, `org_slug`, `url` en paramètres ignorés (seul le MISP A est appelé) ; jeton de B → 401 ; coordinateur → 403. Le MISP appelé vient uniquement de la configuration de l'instance CTI. |
| 4. Liste vide ou MISP indisponible = état compréhensible | **simulé** : liste vide → 200 `items: []` et message « Aucun événement… » ; MISP injoignable → 503 `MISP_UNREACHABLE` ; clé refusée → 502 ; réponse invalide → 502 ; MISP non configuré → 409 ; jamais de 200 en cas d'erreur. |

Commandes :

```
cd services/cti && python -m pytest -q          # 131 tests, dont 55 pour US-018
cd web && npm test                              # 20 tests, dont 7 pour US-018
python tools/contracts/validate.py              # 108/108
```

Non vérifié : appel contre une vraie instance MISP (le paramètre `type_attribute` combiné à `metadata=True`, et l'ordre de pagination par défaut de `restSearch`, sont à confirmer sur `misp-a` avec le corpus chargé par `seed-misp`).

Décisions :

- `q` unique : un UUID filtre exactement l'événement, tout autre texte cherche dans le titre (`eventinfo`).
- `tlp` et `distribution` deviennent nullables dans le contrat (événement sans étiquette TLP) ; `shareable` suit les règles de la préparation filtrée (distribution 1–4 et TLP hors red).
- Le détail plafonne à 5000 attributs (limite du profil filtré) et le signale (`attributes_truncated`).
