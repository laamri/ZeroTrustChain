# Audit des stories terminées du backlog

Date : **3 décembre 2026**. Branche : `develop`. Révision : `052bea342073d2237c5e8d1fae9d955ea88c8aa4`.

Les quatre stories actuellement marquées **Done** dans Jira sont US-001, US-002, US-003 et US-004. **US-001 et US-002 sont acceptées pour poursuivre à la demande explicite de l'utilisateur**, avec les réserves ci-dessous conservées. Cette acceptation ne constitue pas les deux relectures de l'ADR. Les tickets étaient déjà Done ; aucun changement de statut Jira n'a été nécessaire.

**US-004 a maintenant été vérifiée sur MISP A actif.** L'instance contenait un événement, extérieur au corpus. Les 12 événements manquants ont été chargés avec le script du dépôt, puis relus : leurs 27 attributs, UUID, tags, distributions et autres champs contrôlés correspondent aux fixtures. L'événement préexistant est inchangé. Le second chargement ajoute zéro événement ; le total reste de **13**. Les huit exemples invalides sont absents. L'incohérence entre la distribution 0 et les destinataires autorisés du manifeste reste un écart pour le futur partage A vers B.

## Vérification avec Docker actif

La [preuve US-002](../evidence/US-002/live-verification-2026-12-03.json) couvre un démarrage réel des huit conteneurs du squelette, **54 tests réussis** dans les six instances, sept routes de santé, le frontend HTTP 200, l'isolation réseau et des volumes, la conservation après redémarrage et le refus HTTP 503 d'un service arrêté sans perte des autres. Les ports de vérification étaient 18080 et 15173, car MISP A utilise déjà 8080. Les conteneurs et volumes temporaires de vérification ont été retirés après les contrôles ; MISP A est resté actif.

La [preuve US-004](../evidence/US-004/README.md) et son [relevé JSON](../evidence/US-004/live-import-2026-12-03.json) donnent les résultats du chargement réel et la correspondance des 12 fixtures aux identifiants MISP 2 à 13. Une clé API temporaire, créée pour la vérification sans réinitialiser les clés existantes, a été supprimée à la fin. Aucun code applicatif ni fichier de fixture n'a été modifié.

## Périmètre et sources

Requête Jira : `project = SCRUM AND issuetype = Story AND statusCategory = Done ORDER BY key ASC`. La réponse est complète (`isLast: true`), avec quatre stories pour l'ensemble du projet, pas seulement une sélection du sprint. Les descriptions, critères et commentaires ont été lus directement dans Jira.

| Story | Ticket | PR fusionnée | Verdict |
|---|---|---|---|
| US-001 — Contrats et décisions du socle | [SCRUM-10](https://zerotrustchain.atlassian.net/browse/SCRUM-10) | [PR 5](https://github.com/laamri/ZeroTrustChain/pull/5) | Acceptée pour poursuivre par l'utilisateur ; contrats testés ; relectures et écarts documentaires conservés en réserve. |
| US-002 — Applications minimales exécutables | [SCRUM-11](https://zerotrustchain.atlassian.net/browse/SCRUM-11) | [PR 8](https://github.com/laamri/ZeroTrustChain/pull/8) | Acceptée pour poursuivre ; contrôle Docker réel réussi, 54 tests dans les six instances ; relecture et alignement des routes restent en réserve. |
| US-003 — Quatre validateurs Besu QBFT | [SCRUM-12](https://zerotrustchain.atlassian.net/browse/SCRUM-12) | [PR 6](https://github.com/laamri/ZeroTrustChain/pull/6) | Implémentation présente ; preuve conservée pour les critères 1 et 2 ; critères 3 et 4 encore à démontrer. |
| US-004 — Corpus synthétique A B C | [SCRUM-17](https://zerotrustchain.atlassian.net/browse/SCRUM-17) | [PR 7](https://github.com/laamri/ZeroTrustChain/pull/7) | Chargement réel et rechargement vérifiés : 12 événements et 27 attributs conformes ; incohérence de diffusion et robustesse du validateur à traiter séparément. |

Les PR 5, 6, 7 et 8 ne contiennent aucune soumission de revue ni commentaire renvoyé par GitHub au moment de l'audit. Une fusion seule ne démontre pas la relecture demandée par la définition de terminé. Une éventuelle revue réalisée ailleurs reste à rattacher aux tickets.

Le fichier existant [backlog.md](backlog.md) est un relevé antérieur provisoire : sa limitation d'accès Atlassian ne s'applique pas au présent audit. Il a été conservé sans modification, comme les changements locaux préexistants du README.

## Écarts à traiter

### US 004 Les restrictions du corpus contredisent les contrats

**Priorité haute pour la démonstration A vers B.** Les 12 événements de `tests/fixtures/cti/valid/` ont `Event.distribution = "0"`, et leurs attributs héritent de cette distribution avec la valeur 5. Le manifeste attend pourtant B comme destinataire autorisée pour 11 événements. Le README du corpus précise que la plateforme appliquerait les droits A/B/C.

Or [ADR-001, décision D4](../adr/ADR-001-contrats-socle.md) et le [contrat de diffusion](../contracts/v1/README.md) interdisent d'élargir `distribution = 0` : ces événements doivent être refusés avec `DISTRIBUTION_VIOLATION`. Les droits du manifeste ne peuvent donc pas rendre les événements partageables. Le [schéma filtered-event](../contracts/v1/schemas/filtered-event.schema.json) n'accepte que les distributions 1 à 4 et refuse TLP:RED.

Il faut aligner les fixtures destinées au parcours positif avec une politique de diffusion du laboratoire compatible avec les contrats, puis adapter le manifeste et ses contrôles. Conserver un cas négatif organisation seule/TLP:RED, notamment `evt-009`. Cette correction concerne les données synthétiques ; elle ne doit pas élargir les droits de données existantes.

### US 004 Le chargeur peut annoncer des ajouts sans événement créé

**Priorité haute pour la fiabilité du chargement.** Dans [seed_misp.py](../../scripts/seed_misp.py), lignes 237 à 242, l'absence d'UUID dans la réponse est acceptée par `ev.get("uuid") not in (None, f.uuid)`. Une réponse JSON vide ou contenant seulement un objet d'erreur est donc comptabilisée comme un ajout, sans identifiant MISP ni confirmation de création.

Reproduction hors ligne : un client dont `find_event()` renvoie `None` et `add_event()` renvoie `{"name":"Could not save event","message":"Validation error","errors":{"Event":{"info":["rejected"]}}}` conduit `seed()` à annoncer **12 ajouts**. Ce test injecte une réponse au client ; il ne prétend pas démontrer qu'une version particulière de MISP renvoie cette erreur avec HTTP 200.

Exiger une réponse de création valide, l'UUID attendu et un identifiant d'événement ; traiter explicitement les objets d'erreur. Une lecture de confirmation doit vérifier les événements et attributs réellement sauvegardés avant de conserver une preuve de livraison.

### US 004 La validation ne couvre pas suffisamment les nouveaux événements

**Priorité moyenne avant l'ajout de nouvelles fixtures.** `validate_event()` vérifie surtout les marqueurs synthétiques, dates et valeurs réservées. Il vérifie seulement que l'UUID est non vide et laisse passer les types d'attribut inconnus.

Deux reproductions sur des copies temporaires du corpus passent `check_corpus()` sans aucun problème : remplacer l'UUID d'un événement et du manifeste par `not-a-uuid` ; remplacer le type d'un attribut par `not-a-misp-type`. Les 12 fixtures actuelles passent, elles, la validation stricte du schéma PyMISP. Le problème concerne la protection apportée par la commande lors des prochains ajouts.

Compléter la validation des UUID, types/catégories, champs obligatoires et distributions, avec des cas négatifs qui démontrent le refus avant tout appel d'écriture à MISP.

### US 001 Les relectures et certains contrats restent ouverts

[ADR-001](../adr/ADR-001-contrats-socle.md), lignes 5 et 9, porte toujours le statut « Proposé » et deux cases de relecteurs vides. Le dernier commentaire Jira du 2 décembre demande encore ces relectures. Le critère d'acceptation 3 n'est donc pas démontré malgré le statut Done.

Les routes implémentées `GET /internal/sharing/health` et `GET /internal/chain/health` manquent dans OpenAPI et dans [api-owners.md](../contracts/v1/api-owners.md). L'écart est déjà suivi par [SCRUM-70](https://zerotrustchain.atlassian.net/browse/SCRUM-70), encore To Do, sans responsable ni sprint au dernier relevé. Il concerne la cohérence entre US-001 et US-002.

### US 001 La commande de validation échoue avec les fichiers MISP locaux

[Le scanner](../../tools/contracts/validate.py), lignes 263 à 268, parcourt tout le répertoire de travail, y compris les répertoires ignorés de MISP, et tente de lire chaque fichier. Dans cet environnement, il échoue avec `OSError: [Errno 22] Invalid argument` sur `infra/misp/misp-a/gnupg/S.gpg-agent`.

Résultat de la révision propre : **97/97**. Résultat dans ce répertoire de travail : **96/97**, le contrôle des secrets échouant avant de terminer. Le scanner devrait cibler les fichiers versionnés pour cette vérification, ou exclure explicitement les fichiers spéciaux et données locales sans ignorer silencieusement un contrôle requis. L'échec observé ne démontre pas la présence d'un secret versionné.

## Vérification des critères Jira

« Vérifié hors ligne » valide les fichiers et comportements testés localement. « Preuve historique » désigne une exécution conservée dans le dépôt au 2 décembre, non réexécutée avec Docker pendant cet audit.

### US 001 Contrats et décisions du socle

| Critère | Résultat | Preuve ou travail restant |
|---|---|---|
| 1. Schémas et exemples valides/invalides vérifiables localement | Vérifié sur révision propre | 11 schémas, 15 exemples valides, 25 invalides ; contrôles de couverture réussis. Le lancement dans le répertoire courant reste affecté par le scanner. |
| 2. Routes, erreurs, responsabilités et propriétaire unique | Partiel | Six contrats OpenAPI et 33 routes contrôlés avec propriétaire unique ; deux routes de santé implémentées restent absentes des contrats et de la matrice, voir SCRUM-70. |
| 3. Deux membres relisent les formats et frontières de confiance, ADR avec alternatives | Incomplet | ADR et alternatives présents ; deux relectures toujours en attente dans l'ADR et le commentaire Jira. |
| 4. Fixtures compatibles de signature et de paquet | Vérifié hors ligne | Recalcul du paquet CTI1, empreinte, enveloppes RSA, signatures Ed25519, refus crypto, horloge et rejeu dans le validateur. |

### US 002 Applications minimales exécutables

| Critère | Résultat | Preuve ou travail restant |
|---|---|---|
| 1. Commande documentée démarre les trois services et le frontend | Vérifié avec Docker | Huit conteneurs démarrés avec le Compose du dépôt et une surcharge temporaire de ports ; frontend HTTP 200. Le port 8080 par défaut est déjà utilisé par MISP A sur cette machine. |
| 2. Santé, configuration d'exemple et test de démarrage par service | Vérifié dans les six conteneurs | 9 tests par instance, soit 54 tests réussis ; sept routes de santé HTTP 200. Documenter aussi les deux routes manquantes. |
| 3. Volumes et paramètres séparés, aucun secret réel versionné | Vérifié avec Docker et scanner sur révision propre | Résolution DNS de B refusée depuis A ; fichier témoin de A absent chez B et conservé après redémarrage de A. Fichier témoin retiré après le contrôle. |
| 4. Service arrêté affiché indisponible sans bloquer les autres | API vérifiée et preuve visuelle historique | Arrêt de sharing A : HTTP 503 ; passerelle et routes des autres composants HTTP 200 ; retour HTTP 200 après relance. Le comportement de l'écran est couvert par le code et les captures du 2 décembre ; aucune nouvelle capture UI. |

Le dossier `services/blockchain` remplace `services/ledger` dans la story, conformément aux contrats v1. Ce choix est expliqué dans Jira ; la relecture de livraison reste à enregistrer. Les fonctions métier ne font pas partie de US-002.

### US 003 Quatre validateurs Besu QBFT

| Critère | Résultat | Preuve ou travail restant |
|---|---|---|
| 1. Genesis commun, même chaîne qui avance, quatre validateurs attendus | Preuve historique et configuration vérifiée | [Relevé JSON](../../infra/besu/preuves/smoke-network-2026-12-02.json), [journal](../../infra/besu/preuves/smoke-network-2026-12-02.log) : chain_id 20261, trois pairs par nœud, quatre validateurs, blocs 150 à 154. Sept tests de configuration réussis pendant l'audit. |
| 2. Transaction de test confirmée sans dépense réelle | Preuve historique | Même relevé : transaction confirmée au bloc 156, prix du gas effectif et solde de l'émetteur à zéro. |
| 3. Nœud incompatible refusé | Non vérifié à l'exécution | La commande `rogue-test` existe ; aucun relevé d'exécution de ce scénario dans les preuves disponibles. |
| 4. Redémarrage conserve les données et retrouve la chaîne ; ports et limites documentés | Partiel | Commande `restart-test`, volumes et documentation présents ; aucune preuve d'exécution de ce scénario dans les fichiers disponibles. |

### US 004 Corpus synthétique A B C

| Critère | Résultat | Preuve ou travail restant |
|---|---|---|
| 1. Événements importables dans un MISP de test avec marqueur synthétique | Vérifié dans MISP A | 12 événements chargés et relus ; marqueurs, 27 attributs et champs des fixtures conformes. La lecture indépendante confirme les créations malgré la robustesse insuffisante du contrôle de réponse dans le script. |
| 2. Résultat attendu et restrictions pour chaque fixture | Partiel | Manifeste complet, A productrice, C refusée, B autorisée pour 11 cas ; la distribution 0 contredit ces parcours positifs. |
| 3. Exemples invalides séparés et exclus du chargement | Vérifié hors ligne et dans MISP A | Huit fichiers dans `invalid/`, erreurs attendues contrôlées ; aucun de leurs UUID dans MISP après les deux chargements. |
| 4. Second chargement sans doublon logique | Vérifié dans MISP A | Premier passage : 12 ajouts. Second : zéro ajout, 12 déjà présents, zéro conflit. Total maintenu à 13 ; contenu du corpus et événement préexistant inchangés. |

Le scénario `evt-011` est volontairement un événement distinct reproduisant les indicateurs de `evt-001` ; ce doublon métier attendu ne doit pas être confondu avec une duplication indésirable lors du rechargement du même corpus. `evt-012` fournit la correction V2 de `evt-003`, et `evt-010` le faux positif volontaire. Leur traitement métier ultérieur est hors du périmètre de US-004.

## Contrôles initiaux hors ligne

Les dépendances Python ont été installées dans un environnement temporaire externe au dépôt. Le frontend a été construit dans une copie temporaire de `web/`. Les fichiers de code et le rapport de contrats existant n'ont pas été modifiés.

| Contrôle | Résultat |
|---|---|
| `python -m unittest discover -s tests -t . -v` | 23/23 réussis à la réexécution : 16 tests corpus/chargement simulé et 7 tests de configuration Besu. Une première exécution a eu une erreur Windows 10053 sur le test de clé incorrecte ; le test isolé puis la suite complète ont réussi, avec un ResourceWarning sur HTTPError 403. |
| `python scripts/seed_misp.py validate` | Corpus OK : 12 événements chargeables et 8 exemples invalides. |
| PyMISP 3.0.0, `MISPEvent(strict_validation=True).load(document, validate=True)` | 12/12 réussis. Validation locale du schéma, sans serveur MISP ; PyMISP signale ce paramètre comme déprécié. |
| `python -m pytest -q -p no:cacheprovider` dans chacun des trois services | 9/9 pour cti, 9/9 pour sharing, 9/9 pour blockchain. |
| `npm ci --no-audit --no-fund` puis `npm run build` | Réussite avec le verrou de dépendances existant, dans la copie temporaire de web. |
| Validateur de contrats sur une extraction de `git archive HEAD` | 97/97 réussis. |
| Même logique de validation sur le répertoire courant, sortie redirigée vers un rapport temporaire | 96/97 : échec du scanner sur le socket GPG local. Seul le chemin de sortie du rapport a été redirigé en mémoire. |
| Injections d'une réponse d'erreur sans événement, d'un UUID mal formé et d'un type inconnu | Anomalies reproduites : 12 faux ajouts ; deux corpus altérés acceptés par le validateur. Aucune écriture dans MISP. |
| Docker et ports locaux | API Docker indisponible ; Docker Desktop arrêté ; aucun des ports MISP/Besu/squelette recherchés n'écoute. Aucun conteneur démarré ou arrêté pendant l'audit. |

Cette suite ne comprend pas la vérification de US-005 ni des stories en cours : elles ne figurent pas parmi les stories Done renvoyées par Jira.

## Suite de US 004 après le chargement vérifié

Le chargement des 12 fixtures et sa répétition sont maintenant terminés et prouvés dans MISP A. Les étapes ci-dessous conservent la procédure à suivre pour une nouvelle instance et les corrections encore nécessaires pour les futurs parcours de partage.

1. Corriger l'incohérence de diffusion des fixtures et la reconnaissance des réponses d'erreur avant de conserver une preuve de succès du chargement. Renforcer aussi la validation des prochaines fixtures.
2. Démarrer le MISP de laboratoire désigné, récupérer sa clé API par le mécanisme local prévu et vérifier la version et les droits de l'utilisateur. Conserver la clé hors des commandes enregistrées et des preuves.
3. Lancer `python scripts/seed_misp.py validate`, puis `seed --url <URL_MISP_A> --dry-run` avec la configuration TLS adaptée au laboratoire. Le dry-run interroge MISP : ce n'est pas une validation purement hors ligne.
4. Comparer les UUID déjà présents au manifeste avant toute écriture. Le chargeur actuel laisse un événement synthétique existant inchangé : corriger le JSON local puis relancer ne mettra pas à jour sa distribution ni ses attributs dans MISP. Utiliser une instance de test propre ou une procédure de correction explicitement ciblée pour les seuls événements synthétiques concernés.
5. Effectuer le chargement réel, puis relire les événements créés : UUID, marqueurs, attributs, distributions et correspondance au manifeste. Sur une instance vierge, attendre 12 événements du corpus ; sur une instance déjà partiellement chargée, ajouter seulement ceux qui manquent.
6. Relancer le même chargement : attendre zéro ajout, 12 événements du corpus déjà présents et aucune modification des données préexistantes. Confirmer aussi que les huit exemples invalides sont absents. Conserver le relevé expurgé dans `Docs/evidence/US-004/` et enregistrer la relecture.

Les ajouts du corpus se font actuellement par script/API MISP. Le service CTI et le frontend de cette révision n'offrent pas encore d'écran ni de route métier fonctionnelle de création d'événements : les services exposent uniquement leurs routes de santé. La création applicative d'un événement relève de **US-019**, [SCRUM-29](https://zerotrustchain.atlassian.net/browse/SCRUM-29), actuellement **To Do**. La consultation des événements relève de US-018, [SCRUM-24](https://zerotrustchain.atlassian.net/browse/SCRUM-24), également To Do. Ces fonctions ne doivent pas être exigées pour clore US-004.
