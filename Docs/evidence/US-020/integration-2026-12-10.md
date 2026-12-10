# Synchronisation et validation de l'assemblage US-020 — 10 décembre 2026

La version US-020 acceptée sur Besu est préservée dans le commit local **580c5c2** et la branche **restore/us020-besu-validated-2026-12-10**. Le patch complet, l'inventaire et les preuves initiaux sont également sauvegardés hors Git. Le scan avant ce commit ne détectait aucun secret dans les 62 fichiers changés.

## Cibles réellement intégrées

1. Le fetch initial confirme **5355ac09266b24a276a9ce82ab44f39ecb63b393**. Fusion locale : **e879e250759f26c2f04804e4296cfe8b6583f25b**.
2. Pendant la validation, develop avance à **96f86ea5b98895c9092911c234b7a8ed9400140c** : PR #28 (référentiel ATT&CK manquant, correctif ea3fc90) et PR #29 (US-021 brouillons). Fusion locale : **171c5d4c9a71dcc389a2545c0cf4273ea9c61c12**.

Le demandeur a aussi autorisé explicitement ea3fc90 ; ce correctif est finalement intégré par son inclusion dans develop, sans cherry-pick supplémentaire. Les fonctionnalités entrantes couvrent collaborateurs US-016, événements US-018, création US-019, contexte ATT&CK US-034 et brouillons US-021. L'analyse historique de 8b84cec ne décrit plus la cible courante. Aucun rebase ni push n'est effectué.

## Conflits réels et résolutions

La première fusion rencontre **quatre conflits** ; la seconde **neuf**, soit dix fichiers distincts au total. Aucune résolution globale ours/theirs n'est utilisée.

| Fichier | Résolution appliquée |
|---|---|
| web/package.json | Réunion des huit suites : autorisations, adhésion, annuaire, événements, collaborateurs, création, enrichissement et brouillons. |
| web/src/main.jsx | DirectoryPanel conservé avec création d'événement, consultation, collaborateurs, enrichissement et parcours de brouillon. La seconde fusion combine les changements sans nouveau conflit de ce fichier. |
| web/src/style.css | Conservation de tous les blocs de styles, dont annuaire, US-019, US-034 et US-021. |
| reports/contracts-validation.md | Régénération depuis les contrats fusionnés, sans sélectionner un ancien résultat. |
| compose.yaml | Contexte crypto sharing conservé avec les montages MISP séparés et les nouveaux volumes de clés publiques d'appelant sharing vers CTI. |
| services/admin/app/directory/store.py | Conservation des enrôlements/audits immuables et de la lecture current(org_id) nécessaire à US-021. |
| services/sharing/app/config.py | Identifiant local et configuration US-020 conservés ; configuration historique US-021 explicite maintenue, sans repli depuis un matériel US-020 partiel. |
| services/sharing/app/directory.py | Collision entre les deux nouveaux modules : publication conservée ; composant destinataire US-021 déplacé, inchangé, dans recipient_directory.py et son API réexportée. |
| services/sharing/app/main.py | Les routes annuaire et brouillon coexistent. Le brouillon réutilise le transport signé et le matériel provisionné US-020 quand cette configuration existe. Les injections de tests restent distinctes des valeurs de production. |
| services/sharing/tests/test_storage.py | Allowlist composée des seules routes authentifiées annuaire/brouillon ; tous les refus de servir les fichiers de paquets restent testés. |

Les matrices JSON/Markdown sont régénérées depuis OpenAPI : **52 opérations**. Les contrôles de propriétaires des routes, de rôles, de contrats et de Compose passent ensemble. Le GET public d'entrée d'organisation apporté par US-021 est conservé, avec admission confirmée, compte/statut on-chain et clé immuable. Le GET de liste demeure hors du raccord.

Deux tests d'intégration sont ajoutés : lecture de destinataire avec le même signataire provisionné et réponse publique contrôlée ; compatibilité de l'ancienne configuration explicite avec refus d'un repli depuis une configuration US-020 incomplète. Aucun changement de contrat Solidity ou d'ABI, aucune réimplémentation de membership, aucune régénération de clé.

## Résultats sur l'assemblage courant

| Suite | Résultat |
|---|---|
| Admin, dont US-014/US-015 et entrée publique US-021 | 96 réussites |
| Gateway et bibliothèque auth, dont US-016 | 170 réussites |
| CTI, dont US-018/019/021/034 | 245 réussites |
| Sharing, dont US-020/021/022/024 | 240 réussites |
| Blockchain et bibliothèque chain | 97 réussites |
| Frontend, huit suites | 47 réussites |
| Solidity et ABI | 53 réussites |
| Contrats annuaire | 25 réussites |
| Provisionnement des secrets | 7 réussites |
| Périmètre du scanner | 2 réussites |
| Corpus CTI | 17 réussites |
| Configurations Besu/MISP | 12 réussites |
| Parcours simulé de CI | 1 réussite |
| Validation globale contractuelle | 108/108 contrôles |
| Matrice générée | 52 opérations, à jour |
| React/Vite, local et image Node 22 | builds réussis |

Les sept images sont reconstruites : CTI, sharing, blockchain, Gateway, admin, web et outil d'intégration. Les tests de services utilisent Python 3.12, des fichiers système en lecture seule et des données/caches éphémères ; aucun volume applicatif réel n'est monté pour les tests unitaires. Les deux tests sharing qui requièrent le dépôt sont exécutés depuis une copie des sources Git : les deux skips de l'image sont donc couverts, et aucun cas de la suite ne reste non exécuté.

La première construction parallèle a rencontré une erreur de snapshot du cache Docker ; les constructions séquentielles réussissent sans purge globale ni suppression de volume. Le premier essai CTI sur 5355ac0 donnait 189 réussites et 32 échecs dus au fichier ATT&CK absent ; l'intégration du correctif upstream rétablit la suite, ensuite étendue par US-021 à 245 réussites. Les avertissements restants sont des dépréciations, sans échec.

## Recette réelle et conservation des données

Le [parcours final](besu-latest-journey-2026-12-10.json) réussit **40/40 contrôles** et reprend les mêmes demandes, admissions A/B, coordinateur D, comptes, kid, clés, certificats, manifeste et bases : aucune nouvelle organisation n'est créée pour simuler une première admission. Les publications reprises restent idempotentes. Les refus, les suspensions/réactivations réelles et le redémarrage des processus applicatifs sont rejoués.

Les [refus complémentaires](besu-latest-refusals-2026-12-10.json) réussissent **37/37 contrôles**, dont la vérification réelle du destinataire US-021 : le client configuré de A retrouve la clé déclarée US-020 de B avec le même kid et la même empreinte. La vérification finale de ces rapports est enregistrée dans [le résultat structuré](integration-verification-2026-12-10.json). Le [contrôle indépendant de l'état final](besu-assembled-final-state-2026-12-10.json) relit les 22 reçus métier distincts conservés dans l'ensemble des rapports, confirme trois pairs par nœud et les mêmes identités actives, clés et enrôlements.

Les contrôles initiaux avant première publication restent dans les rapports du 9 décembre (52/52 et 36/36). Ils sont volontairement sautés lors d'une reprise déjà publiée ; leurs opérations ne sont pas réinitialisées pour reproduire le même nombre de contrôles. Le premier essai de reprise sur e879e25 est conservé séparément dans besu-assembled-journey-2026-12-10.json ; il ne remplace pas les preuves de la version finale.

Les nœuds ne sont ni arrêtés ni réinitialisés. Une sauvegarde privée de l'état applicatif est conservée avant la reprise. La chaîne ajoute seulement les transactions de suspension/réactivation prévues ; les identités restent les mêmes et sont remises actives. Les clés, certificats, genesis et manifeste sont vérifiés inchangés ; les données d'historique sont conservées et complétées. Aucun secret ni sauvegarde privée n'est destiné au commit.

## Points restant à faire valider

D14 est techniquement validée par le demandeur ; sa validation officielle par l'équipe reste à obtenir. Maryam et Hiba doivent confirmer la procédure indépendante d'enrôlement Gateway et les opérateurs habilités. Aya conserve la migration explicite des métadonnées RSA, sans changement de clé ni de kid. Maryam doit coordonner séparément le générateur TLS de développement sans Authority Key Identifier sous Python 3.14 ; la recette actuelle utilise Python 3.12 avec TLS/CA vérifiés.

Le raccord du client de destinataires US-021 au matériel provisionné US-020 et la séparation des modules sont à relire avec le propriétaire d'US-021. Les liens documentaires sont relatifs au dépôt. La recette prouve des appels HTTP réels et sessions, sans mocks de chaîne ; elle ne certifie pas un déploiement multi-machines ni une recette visuelle du navigateur branchée à Besu.

La [procédure de démarrage et de reprise](../../contracts/public-key-directory/integration.md) conserve l'environnement. La [description de PR actualisée](pull-request.md) est préparée pour relecture. Aucun push, force push, création de PR distante ou fusion de la branche dans develop n'est effectué.
