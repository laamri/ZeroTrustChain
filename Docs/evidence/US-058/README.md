# US-058 — suivi et reprise des réceptions

16 décembre 2026, [SCRUM-55](https://zerotrustchain.atlassian.net/browse/SCRUM-55).
Branche `SCRUM-55-us-058-reception-resume`, créée depuis `develop` `4d573b8` après fusion TLS #58.

- **7 tests ciblés réussis** : tâche retrouvée après réouverture du stockage, reprise signée
  validée par l'authentificateur réel du producteur (nonces non rejoués), retrait/révocation/
  suspension avant réseau, suppression du matériel altéré, réponse MISP perdue et événement
  logique unique, lecteur autorisé au suivi mais refusé en écriture.
- Paquets, chiffrement, déchiffrement et signatures réels ; registre, annuaire et CTI simulés.
  Les tests de reprise réutilisent les modules US-031/032, sans réimplémenter ces primitives.
- **113 tests frontend réussis**, build Vite réussi. Edge headless rend le vrai React compilé
  avec des API synthétiques : état récupéré retrouvé, une seule relance sur la même tâche,
  état vérifié retrouvé après rechargement, puis état importé distinct. Zéro nouvelle demande
  de réception dans ce parcours et zéro erreur JavaScript.
- **111/111 contrôles de contrats** réussis : OpenAPI, matrice des rôles et scan de secrets.

La CI de la PR exécute la suite complète Sharing et les validations du dépôt. Le résultat du
dernier commit est lié depuis Jira et la PR. [Procédure opérateur](../../reception-recovery.md).

La suite complète Sharing exécutée dans Docker, avec code et matrice courants montés en
lecture seule, termine avec **652 réussis, 3 ignorés**. Le contrôle d'exposition du stockage
reconnaît la route JSON de reprise ; aucune route de téléchargement direct n'est ajoutée.
La première CI est bloquée avant les tests Docker par les téléchargements d'images
publiques (Docker Hub : 401/429). Ce blocage d'infrastructure ne constitue pas un résultat
de test applicatif ; consulter la PR pour l'état du dernier passage.

Limites : orchestration synchrone ; la relance est manuelle et sérialisée dans le processus
Sharing, comme l'import existant. Aucun transfert partiel n'est repris octet par octet.
Ce test ne représente pas une panne sur plusieurs hôtes ni un test sur les MISP réels.
La relecture par un autre membre reste nécessaire avant Done.
