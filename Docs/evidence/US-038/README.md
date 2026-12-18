# US-038 / SCRUM-50 — publier une correction liée à la version précédente

Implémentation du **13 décembre 2026**, branche `SCRUM-50-us-038-correction`. Ticket : [SCRUM-50](https://zerotrustchain.atlassian.net/browse/SCRUM-50). Story choisie après confirmation du statut Done de [SCRUM-52 / US-040](https://zerotrustchain.atlassian.net/browse/SCRUM-52), poussée dans [PR #51](https://github.com/laamri/ZeroTrustChain/pull/51). Les prérequis US-011, US-025 et US-026 sont Done et présents dans `develop` (`ffbb6ba`).

## Livraison

L'action **Corriger cette publication…** est proposée dans la chronologie d'une publication active du producteur aux analystes et administrateurs. Le service relit le registre pour vérifier l'auteur, la dernière version confirmée et les destinataires courants. Le formulaire charge le MISP local actuel, reprend les anciens attributs encore présents et partageables, puis demande une **confirmation explicite des destinataires**. Une correction déjà préparée est reprise avec son instantané et sa tâche, sans nouvelle lecture MISP ni seconde V2.

`GET /api/v1/sharing/publications/{publication_id}/versions/{version}/correction` renvoie la source locale, la sélection, les options et les droits courants. `POST /api/v1/sharing/drafts` réutilise `previous` et impose `confirm_recipients: true` pour une correction. La source doit être celle de la publication et la liste doit correspondre aux destinataires courants ; une modification de politique exige une nouvelle relecture et confirmation. L'en-tête `Idempotency-Key` conserve une seule création logique.

La préparation et la publication réutilisent **DraftStore → CTI → Publisher → paquets/enveloppes/stockage → commande publish**. Un nouvel instantané est figé ; le numéro de publication reste identique, la version augmente de un et le nouveau paquet a son empreinte propre. L'adaptateur blockchain appelle déjà `publishNextVersion` avec la version précédente ; aucun contrat, ABI ni primitive crypto n'est réécrit.

Les droits et la séquence sont contrôlés avant la création, après la lecture MISP et avant un nouvel envoi de transaction. Une transaction déjà connue est suivie avant tout contrôle de nouvelle soumission, pour pouvoir reconnaître la confirmation de V2 sans la confondre avec une correction concurrente. L'unicité locale publication/version et la vérification de séquence du contrat refusent les préparations concurrentes et les bases périmées.

Le panneau suit V2 séparément et rappelle que V1 conserve son paquet et sa preuve, y compris si V2 échoue. La chronologie affiche les versions confirmées avec leurs empreintes distinctes ; une correction en attente ou échouée n'y remplace pas V1. Aucun import ou changement du MISP des destinataires n'est déclenché.

## Critères d'acceptation

| Critère Jira | Preuve |
|---|---|
| CA1 : A publie V2, nouveau paquet et preuve liée à V1 | `test_v2_uses_fresh_snapshot_new_packet_and_linked_proof_while_v1_stays_immutable` : vraie nouvelle lecture CTI simulée, chiffrement/enveloppes/stockage réels, commande `publish` version 2 / previous_version 1, nouvelle empreinte, déchiffrement du contenu corrigé. Les tests Solidity existants exécutent `publishNextVersion`. |
| CA2 : V1 reste consultable et immuable après modification locale | Même test : ancien snapshot et octets strictement conservés, déchiffrement indépendant de V1/V2, échange de V1 toujours possible, modification ultérieure de MISP sans changement des instantanés. |
| CA3 : B ne corrige pas A ; séquence incohérente refusée | Tests d'auteur, rôle, jeton d'une autre organisation, source différente, version non confirmée, concurrence, base périmée, droits modifiés et registre indisponible. Contrat existant : auteur et précédente version imposés. |
| CA4 : un échec V2 ne remplace pas V1 | Tests paramétrés : revert, stockage, droits modifiés, version concurrente, registre indisponible ; V1 reste `available` avec les mêmes octets. Test navigateur : V2 échouée séparée et reprise de la même tâche. |

Sources : [service](../../../services/sharing/app/corrections.py), [tests](../../../services/sharing/tests/test_corrections.py), [tests frontend](../../../web/tests/corrections.test.mjs), [parcours navigateur](../../../scripts/e2e_corrections_ui.mjs), [rapport navigateur](ui-smoke.json), [capture](correction-confirmed.png).

## Validation de la story depuis develop

| Contrôle | Résultat |
|---|---|
| Tests ciblés corrections, brouillons et publication | **90 passed** |
| Suite sharing complète, Python 3.12 Docker, données temporaires, sans réseau | **511 passed, 3 skipped** |
| Frontend Node | **100 passed** |
| Compilation de production | **Réussie**, 43 modules |
| Contrats, rôles, références, vecteurs et scan de secrets | **108/108** |
| Solidity et conformité des ABI | **75 passing**, 4 ABI conformes |
| Navigateur Edge / Playwright | **8/8**, aucune erreur JavaScript non interceptée |

Les trois tests ignorés dans l'image demandent des ressources du dépôt non copiées : vecteurs RSA, référence Python tools/contracts et compose.yaml. Les vecteurs sont contrôlés par le validateur de contrats. Les tests de service utilisent un registre et des reçus simulés avec chiffrement et stockage réels ; les tests Solidity exécutent les vrais contrats sur Hardhat local. Le navigateur exécute la vraie application React avec réponses API synthétiques. **Aucune recette complète sur Besu QBFT n'est revendiquée.**

## Reproduire

```powershell
docker compose build sharing-org-a
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data -e PUBLICATION_RECOVERY_INTERVAL=0 zerotrustchain-dev-sharing-org-a python -m pytest -q -ra -p no:cacheprovider
npm --prefix web test
npm --prefix web run build
npm --prefix contracts test
python tools/contracts/validate.py
docker compose config --quiet
```

Pour le navigateur, lancer Vite dans un terminal :

```powershell
node web/node_modules/vite/bin/vite.js web --host 127.0.0.1 --port 15173 --strictPort
```

Puis, dans un autre terminal, installer l'outil optionnel hors du dépôt (Edge installé) :

```powershell
$uiTools = Join-Path $env:TEMP 'ztc-us038-ui'
npm install --prefix $uiTools --no-audit --no-fund --save-exact playwright@1.66.0
$env:ZTC_PLAYWRIGHT_MODULE = Join-Path $uiTools 'node_modules/playwright/index.mjs'
$env:ZTC_BROWSER_CHANNEL = 'msedge'
node scripts/e2e_corrections_ui.mjs
```

`ZTC_UI_BASE_URL` permet de changer le port ; conserver un nom d'organisation, par exemple `org-a.localhost`. Le script réécrit son rapport et sa capture dans ce dossier.

La définition de terminé Jira demande encore une relecture humaine. Le ticket US-038 n'a pas été modifié automatiquement.

## Ordre de fusion et intégration

Les validations isolées ci-dessus ont été exécutées depuis `develop`. Les fichiers communs (matrice générée,
routes, scripts de test et documentation) présentaient des conflits avec la livraison US-040 déjà terminée.
La branche a donc été rebasée sur son commit **`400e2cc`**. **Fusionner d'abord PR #51, puis la PR US-038 dans develop.**
La simulation de fusion après US-040 est propre ; aucun changement de develop n'est fusionné automatiquement.

La version combinée repasse **551 tests sharing (3 skipped)**, les **106 tests frontend**, la compilation de **45 modules**,
les **8 scénarios navigateur** et les **108 contrôles de contrats**. Un scénario d'intégration supplémentaire,
ajouté après la suite complète et exécuté séparément (**1 passed**), passe par la vraie API US-040 de modification
des destinataires puis prépare V2 avec ces droits confirmés ; le nouveau destinataire déchiffre V2 et les octets V1
restent strictement identiques. [Synthèse structurée](validation.json).

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
