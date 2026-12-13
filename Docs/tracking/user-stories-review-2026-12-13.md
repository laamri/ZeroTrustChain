# Relevé Jira et choix de story — 13 décembre 2026

Lecture du projet [SCRUM](https://zerotrustchain.atlassian.net/jira/software/projects/SCRUM/boards/1/backlog), avec toutes les pages de résultats (`isLast=true`) : **74 tickets**, dont **63 stories : 42 Done et 21 To Do**, 9 épiques et 2 tâches. Les statuts indiquent le suivi Jira, sans certifier à eux seuls tous les critères techniques.

Stories marquées Done : **US-001 à US-035**, **US-037**, **US-039**, **US-041**, **US-043**, **US-061 à US-063**. Les 21 autres stories figurent dans le tableau ci-dessous.

Le dépôt `laamri/ZeroTrustChain` était propre sur `develop` à `7f1a996`. `git fetch --prune origin` puis `git pull --ff-only origin develop` ont récupéré **31 commits**, jusqu'à **`ffbb6ba`**. Aucune pull request ouverte n'a été trouvée lors de la consultation GitHub.

Les ajouts récents de develop couvrent publication, échange, catalogue, réception/import MISP, premier partage A/B, suspension, reprise, navigation, explorateur blockchain, gouvernance multisignatures, registre d'évaluations, chronologie et retrait. Les critères de trois stories encore ouvertes (US-038, US-040 et US-044) ont été lus avant le choix.

## Travail retenu

**[SCRUM-52 / US-040](https://zerotrustchain.atlassian.net/browse/SCRUM-52)** : modifier les destinataires d'une publication. Statut Jira relevé : **To Do**, non assignée. Ses prérequis US-011, US-023, US-025, US-026 et US-029 sont Done et leurs modules sont présents dans develop. La primitive `updateRecipients` du contrat est déjà livrée.

Branche créée : **`SCRUM-52-us-040-destinataires`**, depuis `ffbb6ba`. Seule cette story est implémentée : écran/API, préparation persistante des enveloppes avant activation, commande utilisant le contrat existant, confirmation et application des droits à l'échange. Les adaptations des dépendances se limitent au raccord de la commande, des enveloppes et de la matrice de rôles. [Critères, commandes et preuves](../evidence/US-040/README.md).

La relecture humaine demandée par la définition de terminé reste à faire. Aucun ticket Jira n'a été modifié et les autres stories n'ont pas été commencées.

## Stories encore To Do dans Jira au moment du relevé

| Ticket | Story | Sujet |
|---|---|---|
| SCRUM-37 | US-048 | TLS et règles réseau |
| SCRUM-47 | US-049 | Laboratoire sur plusieurs machines |
| SCRUM-48 | US-036 | Rotation des clés et conservation des anciennes versions — assignée à Hiba |
| SCRUM-50 | US-038 | Correction liée à la version précédente |
| **SCRUM-52** | **US-040** | **Destinataires — implémentation sur cette branche, relecture à faire** |
| SCRUM-53 | US-046 | Corrélation et surveillance des services |
| SCRUM-54 | US-047 | Sauvegarde/restauration hors chaîne et secrets |
| SCRUM-55 | US-058 | Reprise d'une réception sans double import |
| SCRUM-56 | US-059 | Audit des actions utilisateur |
| SCRUM-58 | US-042 | Import de version sans écraser l'analyse locale |
| SCRUM-59 | US-044 | Évaluation justifiée d'un renseignement reçu |
| SCRUM-60 | US-045 | Affichage des évaluations et limites |
| SCRUM-61 | US-051 | Recette de sécurité des API et isolation |
| SCRUM-62 | US-052 | Invariants des contrats face aux abus |
| SCRUM-63 | US-053 | Reprise après panne et contenu indisponible |
| SCRUM-64 | US-054 | Mesure des coûts par rapport à MISP seul |
| SCRUM-65 | US-060 | Traçabilité exigences/preuves |
| SCRUM-66 | US-050 | Bornage du stockage et préparations orphelines |
| SCRUM-67 | US-055 | Guide de déploiement et récupération |
| SCRUM-68 | US-056 | Guide utilisateur/administrateur |
| SCRUM-69 | US-057 | Rapport final et démonstration |

La tâche [SCRUM-70](https://zerotrustchain.atlassian.net/browse/SCRUM-70) est Done. [SCRUM-74](https://zerotrustchain.atlassian.net/browse/SCRUM-74), test concurrent de stockage instable, reste To Do ; aucune correction distincte de cette tâche n'est entreprise ici.
