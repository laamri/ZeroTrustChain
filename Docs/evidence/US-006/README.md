# Vérification de US 006

**Actualisation du 5 décembre 2026 :** les correctifs de revue figent les images par digest, limitent les ports à loopback, imposent les secrets de démarrage et livrent le [guide MISP](../../../infra/misp/README.md). Les tests de configuration vérifient les deux piles et les diagnostics sans démarrer B. La pile A existante n'a pas été recréée avec les nouveaux digests. Le déploiement distant et la preuve d'isolation de B restent différés. Les écarts et statuts ci-dessous décrivent le relevé historique du **3 décembre**, pas la configuration corrigée.

Date : **3 décembre 2026**. Ticket : [SCRUM-18](https://zerotrustchain.atlassian.net/browse/SCRUM-18), **In Review**. Révision de `develop` : `052bea342073d2237c5e8d1fae9d955ea88c8aa4`. Branche complémentaire examinée sans changer le checkout : `scrum-18`, révision `8bf12d74f9fa795fb03ff3d1f21473b13c802fdb`.

**US-006 ne peut pas encore être acceptée.** La persistance de MISP A est vérifiée après un redémarrage de ses six conteneurs. Les 13 événements sont toujours présents, dont les 12 fixtures US-004 et leurs 27 attributs conformes au dépôt. La seconde instance et son événement local distinct restent à vérifier : aucun conteneur B ni fichier local `misp-b/.env` n'est présent ; aucune URL d'une instance distante B n'a été fournie.

Pour la transmission actuelle, l'utilisateur accepte de différer le déploiement et les tests de B distante. Cette décision permet de poursuivre le développement ; les critères ouverts ci-dessous restent documentés dans la [passation de l'équipe](../../tracking/team-handoff-us006-us007.md).

La branche `scrum-18` décrit un déploiement de B sur le PC d'un collègue par VPN. L'absence de B sur cette machine ne prouve donc pas son absence ailleurs. Il faut son adresse réelle pour vérifier l'isolation. Les changements supplémentaires de cette branche ne sont pas intégrés à la révision de `develop` examinée. La [PR 1](https://github.com/laamri/ZeroTrustChain/pull/1), déjà fusionnée, ne contenait que le premier commit `0380c40`, pas les deux commits suivants de cette branche.

## Résultat par critère

| Critère Jira | Résultat | Éléments vérifiés et travail restant |
|---|---|---|
| 1. Les événements de A ne sont pas visibles dans B avant import autorisé | Non vérifié | A contient 13 événements ; l'URL de B, son organisation, sa base, ses volumes et son événement distinct restent à contrôler. Aucun transfert A vers B ni synchronisation directe n'a été activé. |
| 2. Un événement persiste après redémarrage de sa pile | Vérifié sur A | Six conteneurs A redémarrés sans suppression des volumes. Les 13 UUID sont conservés ; les 12 événements du corpus et leurs 27 attributs correspondent toujours aux fichiers sources. B reste non vérifiée. |
| 3. Mauvaise connexion DB ou secret absent : diagnostic exploitable sans valeur sensible | Partiel dans develop | Un conteneur de test isolé avec un hôte DB inexistant émet un diagnostic clair sans révéler le mot de passe de test. Le template develop accepte l'absence de secrets et utilise des valeurs de repli. Les contrôles de secrets obligatoires de scrum-18 ont été testés et passent. |
| 4. Guide avec URLs, ressources observées et commande de chargement | Incomplet | `infra/misp/README.md` est vide dans develop. Le guide de scrum-18 décrit les URLs et le VPN, mais pas les ressources observées, le chargement du corpus ni la procédure de gestion des clés API. |

La définition de terminé demande aussi une relecture. Aucun commentaire Jira de livraison ou de revue n'accompagne actuellement SCRUM-18.

## Configuration réellement observée sur A

| Élément | Valeur |
|---|---|
| URL | `https://localhost:8443` |
| Ports publiés | `127.0.0.1:8080` et `127.0.0.1:8443` |
| Image core et nginx | `v2.5.53` |
| Image modules | `v3.1.6` |
| Réseau Docker | `misp-a_default` |
| Base | `misp_a` ; volume Docker `misp-a_mysql_data` |
| Cache persistant | `misp-a_cache_data` |
| Configuration, fichiers, logs, GPG, certificats | Montages locaux dans `infra/misp/misp-a/` |
| Exposition DB et Redis | Aucune publication de port sur l'hôte |
| Impression des identifiants | `DISABLE_PRINTING_PLAINTEXT_CREDENTIALS=true` dans le conteneur actif |

Cette configuration active dépend des paramètres locaux et de la configuration utilisée pour créer les conteneurs. Elle n'est pas identique aux valeurs par défaut d'un checkout neuf de `develop`. Le conteneur core actif utilise notamment un délai de démarrage de 15 minutes, présent dans `scrum-18`, alors que le fichier de `develop` indique 60 secondes.

Avant le redémarrage, `docker stats --no-stream` observait environ **1,21 Gio** pour les six conteneurs : core 492,7 Mio, DB 263,6 Mio, Redis 10,64 Mio, nginx 11,04 Mio, modules 438,3 Mio et mail 26,39 Mio. Il s'agit d'un relevé ponctuel, pas d'une mesure de capacité ni d'un besoin minimal garanti.

## Preuve de persistance

Le [relevé final](restart-a-2026-12-03.json) confirme la récupération de l'API, la présence des 13 UUID attendus, de l'événement préexistant et des 12 fixtures. La comparaison des fixtures comprend leurs 27 attributs, les UUID, tags, distributions, dates et autres champs attendus.

Le premier contrôle avait une fenêtre de récupération de cinq minutes et a expiré pendant la synchronisation des fichiers sur les montages Windows. La base contenait déjà les 13 événements après son redémarrage. Le core est ensuite redevenu sain ; une nouvelle lecture de l'API a confirmé les données. Le [premier relevé](restart-a-first-window-2026-12-03.json) conserve cet incident de délai ; il ne constitue pas une perte de données.

La clé API temporaire du premier contrôle et celle de la confirmation ont été supprimées. Aucune clé existante n'a été réinitialisée. MISP A est resté en fonctionnement après les contrôles.

## Diagnostics de panne

Le [test de mauvaise connexion DB](database-failure-2026-12-03.json) a utilisé l'image core `v2.5.53` dans un conteneur séparé, sans réseau partagé ni montage de données de A. Le mot de passe était une valeur synthétique propre au test.

Diagnostic observé :

```text
ERROR 2005 (HY000): Unknown server host 'ztc-us006-missing-db.invalid' (-3)
```

La valeur de test n'apparaît pas dans les logs capturés. Le conteneur de test et ses volumes temporaires ont été retirés. Les logs bruts n'ont pas été enregistrés dans le dépôt.

Dans `develop`, une validation Compose à partir du template de B réussit sans configuration de mot de passe administrateur et avec le mot de passe DB de repli. Ce n'est pas un diagnostic de secret obligatoire manquant. Le [relevé des contrôles de scrum-18](branch-secret-checks-2026-12-03.json) montre au contraire un échec explicite pour chacune des variables absentes `ADMIN_PASSWORD`, `MYSQL_PASSWORD` et `REDIS_PASSWORD`, sans afficher sa valeur.

## Écarts de livraison dans develop

1. **B n'est pas vérifiée.** Obtenir son URL et contrôler ses comptes, sa base et ses volumes propres. Conserver un événement synthétique local distinct sur B et démontrer l'absence des événements de A avant tout import autorisé.
2. **Les versions d'exécution ne sont pas fixées par les templates.** Les images core, nginx et modules utilisent respectivement `CORE_RUNNING_TAG` et `MODULES_RUNNING_TAG` avec `latest` en repli. `CORE_TAG=v2.5.53` et `MODULES_TAG=v3.1.6` ne fixent que des arguments de build. Les dossiers de build `core/`, `nginx/` et `modules/` référencés ne sont pas livrés à ces emplacements.
3. **Les interfaces ne sont pas limitées au laboratoire par défaut.** Les ports de `develop` n'indiquent pas d'adresse d'écoute ; le template ne fournit pas de binding loopback. A est actuellement limitée à loopback, et `scrum-18` corrige le binding par défaut, mais cette correction manque dans `develop`.
4. **Les protections de configuration doivent être intégrées.** Les secrets obligatoires de `scrum-18` passent leurs contrôles ; la désactivation de l'impression en clair des identifiants reste commentée dans les templates des deux branches, même si elle est activée dans A.
5. **Le guide de livraison reste à compléter et intégrer.** Il doit réunir les URLs réelles de A et B, leurs paramètres distincts, les versions testées, les commandes démarrer/arrêter/redémarrer, les ressources observées, la gestion des clés API et la commande de chargement du corpus.

Le chargement de A est déjà démontré par [US-004](../US-004/README.md). La commande à documenter est :

```powershell
python scripts/seed_misp.py validate
python scripts/seed_misp.py seed --url https://localhost:8443 --insecure
```

La clé doit être fournie par `MISP_API_KEY` dans l'environnement et absente des preuves. `--insecure` correspond ici au certificat du laboratoire local.

La commande de chargement de A ne doit pas être utilisée pour remplir B : B doit conserver son événement distinct pour le test d'isolation. L'utilisation des mêmes ports sur deux PC différents est possible ; deux instances sur le même PC demandent des ports hôte différents.

## Sources et changements

Le [relevé de synthèse](verification-2026-12-03.json) relie les constats aux preuves. Les descriptions et critères ont été comparés au ticket Jira actuel et au texte fourni par l'utilisateur. Les fichiers de `scrum-18` ont été examinés avec `git show` et validés dans un répertoire temporaire, sans changer de branche ni fusionner de code.

Cet audit ajoute uniquement des preuves. Il ne crée pas d'instance B, ne modifie pas les fixtures, les configurations applicatives ou le statut Jira. L'emplacement réel de B reste à confirmer avec l'utilisateur.
