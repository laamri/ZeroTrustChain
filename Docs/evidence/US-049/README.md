# US-049 / SCRUM-47 — profils multi-hôtes

[PR #66](https://github.com/laamri/ZeroTrustChain/pull/66), branche `SCRUM-47-us049-us055-us060-delivery`. **Implémentation préparée, validation multi-hôtes en attente d'accès aux machines.**

Livrables : [générateur et observation réseau](../../../tools/multihost.py), [guide d'inventaire et déploiement](../../../infra/multihost/README.md), [tests](../../../tests/test_multihost.py).

| Critère | Réalisé | Reste à démontrer |
|---|---|---|
| A/B sur deux hôtes, échange TLS vérifié | Profils isolés et origines DNS configurables, guide de confiance/pare-feu | Échange réel et import MISP B ; aucun hôte distant fourni |
| Quatre validateurs, même chaîne et preuves | Contrôle RPC chain ID, pairs, validateurs et relevé genesis | Relevés des quatre machines, comparaison des blocs et preuve métier |
| Pas de diffusion des secrets d'autrui | Génération publique sans copie de clés, filtrage services/env/montages contrôlé pour les quatre profils | Inspection du provisionnement réellement distribué par l'opérateur |
| Diagnostic adresses/routes | Rejet d'inventaire/genesis incohérents, commande observe et diagnostic DNS/TLS/ports | Panne réseau contrôlée sur les hôtes réels |

[Résultat structuré](validation.json), [sortie brute des cinq tests](local-tests.txt), [117/117 contrôles du dépôt](contracts-validation.md). La révision exécutée est indiquée dans le JSON. Les quatre profils ont été validés par la vraie CLI Docker Compose ; les lectures RPC sont simulées dans les tests. Aucun conteneur applicatif du laboratoire n'a été arrêté ou modifié. Pas de capture d'écran inventée pour une recette réseau non exécutée.

Relecture indépendante : en attente. Statut conservé **In Progress**, aucune garantie multi-hôtes déclarée validée.
