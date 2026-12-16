# US-050 — Quotas et purge des préparations

Story : [SCRUM-66](https://zerotrustchain.atlassian.net/browse/SCRUM-66), passée de To Do à In Progress.
Date : **16 décembre 2026**. Branche : `SCRUM-66-us-050-storage-limits`, depuis `develop` à `ffe3b2c`.
Prérequis Done vérifiés dans Jira : SCRUM-33 / US-024, SCRUM-34 / US-025 et SCRUM-46 / US-037.

## Périmètre livré

[Stockage](../../../services/sharing/app/storage.py) : plafond CTI1 configurable sous la limite existante de 10 Mio,
quotas en octets et en nombre, calcul du coût des métadonnées/enveloppes avant écriture, verrou interprocessus
Linux/Windows commun à l'écriture, confirmation, suppression et reprise de temporaires.
Un nouveau code contractuel `STORAGE_QUOTA_EXCEEDED` (507 dans une réponse problem+json) est déclaré dans
le schéma d'erreur et la bibliothèque partagée. Dans le flux asynchrone de publication existant, il est exposé
dans `failure.code` de la tâche renvoyée avec 202 ; il ne transforme pas ce suivi en succès disponible.

[Commande](../../../services/sharing/app/maintenance.py) : simulation par défaut, limites de balayage et de
réconciliation, validation des chemins, lecture seule de la base en simulation, verrou SQLite en application,
réconciliation des tâches/transactions et du registre, diagnostics assainis. Les bases et l'historique des tâches
ne sont jamais purgés. Aucune route HTTP n'est ajoutée ; l'accès reste celui de l'opérateur système du conteneur.

## Critères d'acceptation

| Critère | Preuve dans [test_storage_limits.py](../../../services/sharing/tests/test_storage_limits.py) | Résultat |
|---|---|---|
| CA1 : refuser un paquet trop grand sans tâche disponible | Refus avant écriture, limites invalides ; deux parcours API réels de publication (taille/quota), aucune commande ledger envoyée, tâche failed | Vérifié |
| CA2 : simulation limitée aux orphelins éligibles et sans écriture | Comparaison empreintes, noms et dates de tous les fichiers du stockage avant/après ; pas de génération de clé ou migration ; stockage absent non créé | Vérifié |
| CA3 : purger un temporaire expiré et conserver confirmations/tâches actives | Temporaires expirés, bornes, états draft/prepared/submitted/confirmed/available/unavailable, paquets confirmés, baux, reprises programmées, stockage récent/altéré, lien symbolique extérieur | Vérifié |
| CA4 : registre inaccessible ou réconciliation incertaine bloquent la suppression risquée | Registre inaccessible ; preuve active/retirée/inattendue ; transaction pending/submitted/failed/confirmed/injoignable ; tâche absente/incohérente ; base verrouillée ; erreur de balayage assainie | Vérifié |

Concurrence : deux **processus distincts** se disputent un quota d'un seul paquet ; un seul est admis.
Une reprise de temporaires par une seconde instance attend la fin d'une écriture active sans en supprimer
le répertoire temporaire. La purge conserve toute tâche sous bail, et une base occupée bloque la suppression.
Les écritures et confirmations des anciennes stories restent couvertes par la suite Sharing.

## Commandes de reproduction

Voir le [guide du service](../../../services/sharing/README.md) pour la configuration et la politique complète.

```powershell
docker compose build sharing-org-a
docker compose run --rm --no-deps --entrypoint python sharing-org-a -m pytest -q -p no:cacheprovider
docker compose exec sharing-org-a python -m app.maintenance --older-than-hours 24 --limit 20 --scan-limit 1000
```

La dernière commande simule sur le volume de l'organisation ; seul `--apply` demande la suppression.
Les essais de cette livraison ont utilisé des répertoires temporaires et un conteneur isolé sans réseau,
sans purger les données réelles de l'environnement.

Vérifications locales : suite Sharing finale **617 réussites / 3 ignorés**, dont **46 scénarios US-050 réussis
sous Linux**. Bibliothèque partagée `ztc_auth` : **98 tests réussis**. Sous Windows, la première série stockage/quotas
comptait **88 réussites / 2 ignorés** ; les deux ignorés demandent le privilège de création de liens symboliques.
La révision finale et son pipeline complet sont indiqués dans la PR de livraison.
`docker compose config --quiet` réussit. Le premier commit testé et poussé est `48848a8`.

## Limites et livraison

Les quotas mesurent les tailles logiques des fichiers de `packets/` et `tmp/`, pas l'occupation physique du disque
ni les bases, brouillons, clés et réceptions. Des écritures manuelles par un administrateur du volume peuvent
modifier son contenu ; les protections de concurrence visent les services/commandes de cette version.
Une baisse de quota ne provoque aucune suppression : les données existantes restent lisibles et les nouvelles
écritures attendent une libération ou une hausse de quota. Aucun paquet confirmé n'est éligible à la purge.

Une préparation sans tâche ou comportant une transaction non réconciliée est volontairement conservée.
Les appels de réconciliation passent par les clients US-025/US-013 existants ; ils sont simulés dans les tests.
Les primitives crypto, l'indexeur, le worker de publication et le défaut de gouvernance SCRUM-75 ne sont pas
réimplémentés. La recette ne certifie pas la résistance à une altération concurrente par un administrateur local.

La relecture par un autre membre reste à enregistrer avant Done. Une seule user story est implémentée ici.
La [PR #56](https://github.com/laamri/ZeroTrustChain/pull/56) est ouverte vers develop, la branche est poussée et
le ticket Jira est **In Review**. Les contrôles de la dernière révision sont ceux de la PR.
