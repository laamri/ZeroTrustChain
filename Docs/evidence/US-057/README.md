# US-057 / SCRUM-69 — livraison candidate

[PR #68](https://github.com/laamri/ZeroTrustChain/pull/68), [rapport candidat](../../final-report.md), [script de rejeu](../../../scripts/project_demo.py).

Les premières tentatives sont conservées : [échec initial](failed-initial.json) et [reprise après correction du premier scénario](failed-paths-retry.json). Elles ont révélé le nettoyage SQLite CTI et le conflit de chemin des suites. Le complément CreationStore est suivi avec SCRUM-77 ; ses connexions sont fermées avec `closing` et un test conserve des références fortes pour vérifier leur fermeture. **278 tests CTI réussis** après correction.

Le rejeu suivant a réussi : assertions A publie/B importe/C refusée et **106 tests** de paquets altérés, reprises, corrections et évaluations. La première recette compose les vrais services et leur cryptographie avec MISP/annuaire/registre simulés ; la seconde est une suite de scénarios indépendants. Le dossier de rejeu conserve la révision et les résultats, sans transformer cette succession en démonstration distribuée unique.

Un nouveau rejeu depuis la source committée est conservé dans les rapports de qualification et par le job CI dédié, avec la recette QBFT réelle. La validation des cinq membres et le rejeu par un autre membre ne sont pas inventés ; ils restent ouverts dans le rapport. Le tag candidat identifie seulement les outils et preuves de cette branche : les propositions #66 et #67 restent des dépendances séparées avant une livraison finale intégrée.

Rejeu de la révision `9df1544` : [résumé](../../../reports/us057-committed-demo/demo.json), [22 assertions du premier partage](../../../reports/us057-committed-demo/first-share.json), [vérifications complémentaires](verification.json). Les commits suivants n'ajoutent que les preuves et références documentaires.
