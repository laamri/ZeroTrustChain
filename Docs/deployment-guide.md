# Installation et récupération du laboratoire — US-055

Ce guide assemble les procédures existantes dans leur ordre d'exécution. **Relecture sur environnement propre en attente** ; ne pas présenter cette fiche comme une installation indépendante déjà réussie. Aucun abonnement cloud n'est requis. Utiliser un clone et des volumes distincts de l'environnement de travail.

## Ordre de préparation

1. Relever `git rev-parse HEAD`, système, RAM/disque disponibles, versions `docker version`, `docker compose version`, `python --version` et `node --version`. Les profils TLS demandent Compose 2.24.4+, les scripts Python 3.12+ ; la CI utilise Node 24.15.0. Conserver les versions d'images épinglées dans les profils.
2. Installer les dépendances de validation via `python -m pip install -r requirements-ci.txt`. Le provisionnement possède son environnement séparé, décrit dans le [guide des secrets](security/secrets-guide.md). Initialiser uniquement des secrets neufs de laboratoire, jamais ceux d'un autre membre. Ne pas relancer une initialisation sur les données existantes.
3. Pour une recette locale, suivre le [réseau Besu](../infra/besu/README.md) : génération initiale, démarrage, `smoke-network`. Pour plusieurs machines, suivre le [profil multi-hôtes](../infra/multihost/README.md) : inventaire public commun, identité locale par hôte et relevés réseau.
4. Suivre le [déploiement des contrats](../contracts/README.md) : compiler, déployer une fois, vérifier le manifeste et la compatibilité. Ne pas utiliser un manifeste d'une autre chaîne. Relever les transactions publiques sans copier les clés de déploiement.
5. Préparer MISP A/B selon [infra/misp](../infra/misp/README.md), puis les certificats et réseaux de la [recette HTTPS](../infra/recipe/README.md). Les noms de certificat doivent correspondre aux origines effectivement utilisées.
6. Adapter les configurations publiques `config/org-*.env.example` en fichiers privés propres à l'organisation : MISP, annuaire, clés/kid, manifeste de contrats, RPC et CA. Les paramètres obligatoires et formats restent documentés dans les README des services. Lancer `docker compose ... config --quiet` avec exactement les fichiers de son profil, puis `up -d --build` et `ps`.
7. Créer les comptes depuis les [commandes de passerelle](../services/gateway/README.md), réaliser admission et publication des clés avec le [guide utilisateurs](user-guide/README.md), puis suivre l'[atelier A → B](user-guide/workshop.md). Noter le premier import MISP, la preuve et les refus attendus. Une réponse de santé seule ne valide pas le partage.

## Exploiter et reprendre

Conserver les mêmes fichiers Compose et le même nom de projet pour toutes les commandes. `stop` arrête les conteneurs en conservant leurs volumes ; `start` les relance ; `restart` redémarre les services existants sans appliquer une nouvelle configuration. Après une modification de configuration utiliser `up -d`, puis vérifier la santé et les tâches. Ne pas changer de nom de projet pour retrouver les données : cela crée un autre jeu de volumes.

Avant l'arrêt planifié, bloquer les nouveaux travaux et suivre les opérations en cours dans [Exploitation](operations.md). Après redémarrage, retrouver les mêmes tâches de publication et de [réception](reception-recovery.md), puis vérifier les identifiants d'import. Une erreur de suivi ne justifie pas la modification manuelle des bases.

La [gestion des quotas](../services/sharing/README.md) décrit les limites de stockage et la purge des préparations orphelines : vérifier la configuration avant de remplir le disque. Un paquet confirmé ou une copie reçue n'est pas une préparation jetable. Les suppressions doivent suivre les commandes existantes et leur périmètre, jamais une purge générale des volumes.

## Sauvegarder et restaurer

La procédure complète est [Sauvegarde et restauration](backup-restore.md). Elle fait autorité pour les commandes exactes : mise au repos de tous les écrivains, dump logique MISP, sélection des fichiers propres à l'organisation, archive chiffrée, vérification, extraction dans un dossier neuf et reprise isolée. Conserver séparément la clé dédiée de sauvegarde et l'archive. Ne pas copier un volume SQL actif.

**La restauration écrit des données : utiliser des volumes et un projet neufs.** Vérifier l'organisation, le manifeste, les empreintes et les chemins de destination avant de connecter les services restaurés. Ne pas démarrer deux validateurs avec la même clé. Après restauration, comparer publications, enveloppes, anciennes clés encore nécessaires et identifiants d'import, puis effectuer les contrôles du guide US-047.

**Destructif :** `docker compose down --volumes`, `docker volume rm`, les options de remplacement et toute suppression récursive de données. Ces commandes ne font pas partie d'un simple redémarrage ni de cette recette. Avant une suppression décidée par l'opérateur, inventorier les volumes, vérifier la sauvegarde et son essai de récupération ; ne jamais utiliser le projet du laboratoire courant comme cible de test.

## Diagnostic

| Observation | Vérifier |
|---|---|
| Compose refuse un fichier/chemin | Fichiers privés locaux requis, chemin absolu, droits, ordre des profils |
| Certificat refusé | CA approuvée explicitement, SAN du nom réel, date, chaîne de certificats ; aucun contournement TLS |
| Aucun pair ou chaîne différente | Inventaire, genesis, enodes, autorisations TCP/UDP, chain ID |
| MISP indisponible | Connecteur et diagnostic admin, certificat MISP, compte technique, réseau privé |
| Clé ou destinataire refusé | Statut membre, annuaire authentifié, kid courant et empreinte |
| Disque saturé | Quota, tâches et fichiers orphelins ; conserver les données confirmées |

## Fiche de relecture sur environnement propre

À remplir par une autre personne, sans secrets : nom du relecteur, date, révision, machine, versions, étapes suivies, santé obtenue, premier partage/import et transaction, restauration sur volumes neufs, refus observés, erreurs et corrections du guide. **Aucune exécution de ce relecteur n'est encore enregistrée.** Une étape omise reste « non réalisée ». L'accès aux machines multi-hôtes et la relecture restent nécessaires avant clôture.
