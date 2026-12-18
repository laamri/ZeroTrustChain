# US-054 / SCRUM-64 — protocole et pilote de mesure

[PR #68](https://github.com/laamri/ZeroTrustChain/pull/68), [protocole et configuration](../../benchmark.md), [pilote](../../../tools/benchmark_lab.py), [état d'exécution](execution-status.json).

Le pilote implémente création MISP A, import MISP B pour le baseline, puis préparation/publication/récupération/import via les services pour le parcours avec registre. TLS est vérifié et les secrets restent dans des fichiers privés. Le protocole est sauvegardé avant les appels ; les lots produisent données par événement, échecs, médiane/p95 et échantillons Docker.

Deux tests unitaires passent : rang p95/médiane et échecs, enchaînement des deux parcours avec HTTP simulé, refus d'une erreur MISP retournée en HTTP 200 et absence de secret/URL dans les lignes mesurées.

**Non exécuté :** aucun volume réel 10/100/1 000, aucune mesure CPU/RAM ou tableau de latence réelle. MISP B et les accès HTTPS/API de recette ne sont pas fournis. Les temps des tests simulés ne sont pas des performances du produit. Vérifier aussi la taille du paquet chiffré séparément et compléter les relevés de ressources distants ; le pilote ne mesure que la taille du JSON source et des échantillons instantanés de conteneurs accessibles. US en cours, pas Done.
