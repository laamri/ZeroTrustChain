# US-053 / SCRUM-63 — panne et reprise

[PR #68](https://github.com/laamri/ZeroTrustChain/pull/68), [recette](../../resilience.md), [rapport QBFT avec provenance](qbft-local.json).

L'essai réel local a réussi : quatre validateurs Besu 26.10.2, même genesis et trois pairs chacun ; D arrêté, A continue de 34 à 35 ; D redémarré, convergence vérifiée sur le bloc récent 44. Les seules ressources Docker du projet jetable ont été nettoyées. Le rapport indique sa base `44f81ac`, le hash de la nouvelle recette exécutée et son premier commit `c704635` ; la recette était encore nouvelle dans l'arbre de travail lors de cet essai. Aucune réécriture rétroactive de la révision n'est effectuée.

Le [rejeu composé US-057](../US-057/README.md) couvre aussi les refus, pertes de producteur et reprises avec doubles de MISP/registre ; ces résultats ne prouvent pas une panne du producteur dans le laboratoire distribué. Les scénarios de tests gardent SQLite et les mécanismes de crypto/persistance réels.

**Statut partiel :** le test QBFT est mono-hôte ; accès aux hôtes US-049, arrêt du producteur et de l'indexeur dans cette topologie et relecture indépendante restent nécessaires. Aucune modification manuelle de base opérateur ni arrêt de MISP existant n'a été effectué.
