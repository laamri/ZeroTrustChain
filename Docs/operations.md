# Exploitation et traces techniques — US-046

La page **Exploitation** (`#/exploitation`) montre les services de **l'organisation de la session**.
Elle est accessible à `org_admin` ; le coordinateur voit les diagnostics de son seul service blockchain.
Lecteurs et contributeurs n'ont ni entrée de navigation ni accès API. Chaque service vérifie le jeton, l'audience,
l'organisation et les rôles de la matrice, même lorsqu'il est appelé sans passer par l'écran.

## Lire l'état courant

Les routes `/internal/*/health` restent des contrôles de vie du processus pour Docker. Un processus vivant ne
signifie pas que MISP ou Besu fonctionne. L'écran public d'état précise cette distinction.

Dans Exploitation, **Actualiser les diagnostics** effectue des vérifications réelles :

- CTI : diagnostic PyMISP frais, sans réutiliser un diagnostic précédent ; échec réseau, clé refusée ou réponse
  illisible → dépendance indisponible ; configuration absente → non configuré. Ni URL ni référence de secret ne sont rendues.
- Partage : lecture du registre pour sa propre organisation et contrôle du processus CTI. Ce dernier ne prétend
  pas contrôler MISP ; son état MISP est dans la carte CTI. Les tâches publication/réception sont comptées dans
  les bases locales, sans charger leur contenu.
- Blockchain : nouveau contrôle du chain ID et lecture de la tête RPC, même avec un manifeste en cache.
  Le retard est `max(0, tête - confirmations - checkpoint)`. Absence de checkpoint ou RPC inaccessible : retard
  inconnu, jamais zéro par défaut. Une panne RPC ou un index en retard dégrade la carte.

Les compteurs HTTP (requêtes, réponses 4xx/5xx, requêtes en cours, temps moyen/maximal) portent sur **ce processus
depuis son démarrage**, y compris les diagnostics eux-mêmes. Les temps des appels de tâches sont des durées
observées, sans objectif de performance ni comparaison avec MISP seul. Les états des tâches viennent du stockage
persistant ; un comptage impossible est affiché comme inconnu. Un HTTP 202 n'est pas une confirmation blockchain.

## Retrouver une opération

La passerelle génère un UUID v4 et le rend dans **`X-Trace-Id`**. Une valeur envoyée par le navigateur n'est pas
reprise. Cet en-tête est propagé aux clients CTI, partage, service blockchain et échange signé entre organisations.
Les services acceptent uniquement un UUID v4 valide comme référence technique ; leur authentification reste
indépendante de cet en-tête. Le trace ID n'est ni une identité, ni une autorisation, ni une preuve de vérité.

1. Copier l'UUID d'une réponse `X-Trace-Id` et le saisir dans **Identifiant de trace**.
2. Lire les événements conservés dans chaque service autorisé : opération d'API, référence de brouillon/import,
   opération ledger, publication et transaction.
3. Une création de brouillon, sa publication et ses reprises suivent la trace initiale persistée. Les nouvelles
   requêtes de suivi sont reliées à cette trace par des événements `task_linked`. Ce lien est aussi établi avant
   le lancement d'un worker en arrière-plan. Les suivis de reçus réutilisent la trace de l'opération ledger.
4. Une réception et son import forment une nouvelle opération locale : la même trace suit les téléchargements
   chez le producteur et l'écriture CTI ; une référence à la transaction de la preuve relie ce diagnostic au registre.

`X-Correlation-Id` conserve ses usages antérieurs (idempotence et réponses problem+json), sans changer leur
signification. Les traces techniques ne remplacent pas le journal d'audit utilisateur US-059.

Recherche dans les sorties des services, par exemple sous PowerShell :

```powershell
docker compose logs --since 30m gateway-org-a cti-org-a sharing-org-a blockchain-org-a | Select-String -SimpleMatch '<UUID de trace>'
```

Les lignes du logger `ztc.operations` sont des objets JSON. Elles ne contiennent que date, service, organisation,
UUID de trace, événement technique, opération de la matrice, références typées, état, statut HTTP et durée.
Les champs libres, corps, URL, requêtes, clés, mots de passe, cookies, jetons et contenu CTI n'y sont pas copiés.
HTTP 5xx et états failed/reverted/rejected : ERROR ; HTTP 4xx : WARNING ; autres événements : INFO.
Les logs DEBUG/INFO des transports et l'access log Uvicorn contenant le chemin brut sont désactivés au profit de
ce résumé de requête. Cette politique concerne les applications instrumentées, pas les logs externes MISP/Besu.

## API et conservation

| Service | État opérateur | Recherche |
|---|---|---|
| CTI | `GET /api/v1/cti/operations/status` | `GET /api/v1/cti/operations/traces/{trace_id}` |
| Partage | `GET /api/v1/sharing/operations/status` | `GET /api/v1/sharing/operations/traces/{trace_id}` |
| Blockchain | `GET /api/v1/chain/operations/status` | `GET /api/v1/chain/operations/traces/{trace_id}` |

Réponses `Cache-Control: no-store`. Le [schéma](contracts/v1/schemas/operations.schema.json), les contrats
OpenAPI et la matrice des rôles sont versionnés. Aucun paramètre ne permet de choisir une autre organisation.

Chaque instance a sa base privée `operations.sqlite3`, distincte des données métier : au plus **10 000 événements**
et **10 000 liaisons de tâches**, conservés au plus **14 jours**. Les enregistrements expirés sont masqués en lecture
et purgés lors des écritures suivantes. L'écran et la recherche montrent au plus les **30 derniers événements**
pertinents. Après expiration ou éviction d'une liaison, une reprise peut avoir une nouvelle trace ; les données métier
et leurs identifiants ne sont pas affectés.

Une erreur du stockage de diagnostic n'interrompt pas une action métier déjà autorisée : le diagnostic signale
qu'il a été dégradé depuis le démarrage et que les traces peuvent être incomplètes. Ce témoin reste actif jusqu'au
redémarrage du processus. Les traces locales sont modifiables par l'opérateur du volume ; elles ne sont pas des
preuves immuables et ne sont jamais ancrées sur la blockchain. Aucune pile de monitoring externe n'est nécessaire.

## Vérifier la livraison

```powershell
python tools/contracts/validate.py
npm --prefix web test
npm --prefix web run build
```

Les suites Docker de chaque service couvrent les refus de rôle, l'isolation, la propagation et les dépendances.
La recette navigateur [e2e_operations_ui.mjs](../scripts/e2e_operations_ui.mjs) emploie React réel et une API
synthétique ; versions, commandes, résultats, captures et limites figurent dans les [preuves US-046](evidence/US-046/README.md).
