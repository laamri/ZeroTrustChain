# US-047 — sauvegarde chiffrée et restauration isolée

17 décembre 2026. [SCRUM-54](https://zerotrustchain.atlassian.net/browse/SCRUM-54), branche
`SCRUM-54-us-047-backup-restore`, [PR #61 vers develop](https://github.com/laamri/ZeroTrustChain/pull/61).
Base : `develop` `489ae60`, après fusion de la PR #60.

## Exécution et critères

[Rapport assaini](../../../reports/us047-recovery.json), révision testée
`f52717b9f320b83ae25474b1d8c702eb38c9d185`. Le rapport identifie les empreintes des sources,
les images DB/MISP épinglées et le schéma SQL effectivement extrait. Les données, clés et
mots de passe sont synthétiques et ne sont pas publiés. Les volumes des projets jetables
sont supprimés à la fin : **10 contrôles réussis**, `cleanup_completed: true`.

| Critère | Preuves et portée |
|---|---|
| CA1 — événement A et import B retrouvés avec leurs liens | Deux bases sources sont chargées avec le schéma complet de l'image MISP épinglée. Le vrai code Sharing publie, reçoit et confirme l'import ; le vrai parseur CTI construit l'événement de B. Après dump/chiffrement, arrêt et suppression du volume source, les bases neuves retrouvent UUID, attributs et tags de provenance. Le stockage de réception retrouve l'UUID d'import MISP. |
| CA2 — paquet confirmé et déchiffrement destinataire | Après restauration des fichiers et clés, le paquet conserve son état confirmé et son SHA-256 ; la clé privée RSA restaurée ouvre l'enveloppe et le paquet avec le code cryptographique réel. |
| CA3 — protection et corruption | Chiffrement authentifié AES-256-GCM, manifeste SHA-256, fichiers privés, clé de sauvegarde séparée. Les tests refusent mauvaise clé/organisation, données/tag altérés, troncature, traversées, liens et écrasements. Une archive corrompue est refusée avant SQL ; les empreintes DB restent identiques. |
| CA4 — secrets et validateurs | Aucun secret, SQL ou contenu de paquet dans le rapport. La CLI masque les chemins privés et erreurs brutes. Les clés de validateurs connues et chemins Besu/nodes sont refusés, y compris via un autre label de composant. La restauration ne démarre aucun service ni validateur ; l'adaptateur SQL n'accepte qu'un projet isolé, une seule DB active et son volume propre. |
| Reconstruction de l'index | Le vrai `EventIndexer.rebuild()` reconstitue l'index et le checkpoint depuis des logs confirmés simulés ; un nouveau rattrapage n'ajoute aucun doublon. Aucun Besu réel n'est lancé. |

**20 tests Docker réussis** sous Linux (archives, SQLite/WAL, permissions POSIX, garde des
volumes et des projets), **111/111 contrôles de contrats et secrets réussis**. Le nouveau
job CI `Encrypted backup and isolated restore (US-047)` rejoue tests et recette MariaDB ;
[état du dernier commit](https://github.com/laamri/ZeroTrustChain/pull/61/checks).

## Reproduire et qualifier

[Guide, commandes et mise au repos](../../backup-restore.md). La recette n'accède à aucune
base ni clé du laboratoire utilisateur. Ses projets aléatoires n'exposent aucun port ; elle
n'arrête et ne supprime que leurs propres ressources. Le contrôle de refus d'une base non
vide passe après chaque restauration réussie.

Le schéma MISP et MariaDB sont réels ; l'interface HTTP MISP est remplacée par un adaptateur
de fixture, et le fournisseur des logs du registre est simulé. La recette ne valide donc pas
un démarrage complet de MISP ni une connexion au registre Besu déployé. Le guide couvre
les autres volumes/configurations et toutes les anciennes clés nécessaires ; l'essai synthétique
porte sur le noyau MISP/Sharing et les clés de chiffrement. La coordination d'arrêt des écrivains,
la copie hors hôte, la garde de clé et la bascule restent des opérations d'exploitation.

La story est livrée pour **In Review** : relecture indépendante et qualification sur la
topologie cible avant Done. La PR reste ouverte, sans fusion automatique.
