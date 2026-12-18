# US-046 — Corrélation et vue opérateur

Ticket : [SCRUM-53](https://zerotrustchain.atlassian.net/browse/SCRUM-53). Date : **16 décembre 2026**.
Base : `develop` à `a6319b6`, après fusion de la PR #56. Branche : `SCRUM-53-us-046-observability`.
Prérequis Jira Done : SCRUM-35 / US-026, SCRUM-38 / US-027, SCRUM-42 / US-031, SCRUM-43 / US-032.

## Critères et preuves

| Critère Jira | Preuves | Verdict |
|---|---|---|
| CA1 : opération entre organisations traçable entre services et transaction | [Tests partage](../../../services/sharing/tests/test_operations.py) : trace de création CTI conservée jusqu'à la soumission ledger, y compris worker réel en arrière-plan ; [réception](../../../services/sharing/tests/test_operations_reception.py) : téléchargements signés chez le producteur et import CTI sous la même trace, référence de transaction conservée ; [ledger](../../../services/blockchain/tests/test_operations.py) : soumission signée et reçu retrouvé après rechargement du diagnostic | Vérifié dans les transports et registres de test, sans nouvelle transaction sur un Besu réel |
| CA2 : arrêt MISP/Besu visible sans faux sain | [CTI](../../../services/cti/tests/test_operations.py) : diagnostic frais, panne après un diagnostic réussi, auth refusée/non configurée ; [blockchain](../../../services/blockchain/tests/test_operations.py) : nouveau contrôle RPC malgré manifeste en cache, retard inconnu après panne ; [UI](ui-smoke.json) : dépendance arrêtée visible et ancien état disponible remplacé après erreur | Vérifié avec pannes simulées ; les instances réelles n'ont pas été arrêtées |
| CA3 : vues internes refusées sans habilitation | Tests des trois services : lecteur/contributeur refusés, 401 anonyme ; CTI refuse un jeton signé valide d'une autre organisation ; [passerelle](../../../services/gateway/tests/test_operations_trace.py) refuse la trace forgée du navigateur ; UI lecteur : entrée masquée, zéro requête diagnostic | Vérifié |
| CA4 : absence de clé/mot de passe/paquet en clair dans les logs de test | [Bibliothèque](../../../libs/ztc_auth/tests/test_observability.py) : sentinelles dans query, Authorization, corps/champs libres non journalisées ; whitelist de champs ; références UUID/bytes32 ; secrets de signature absents des événements du test ledger ; compteurs opérateur sans instantané CTI | Vérifié pour les journaux applicatifs introduits et les scénarios de test |

## Résultats locaux

| Contrôle | Résultat |
|---|---|
| Suite Sharing Linux | **634 tests réussis / 3 ignorés**, puis test ciblé supplémentaire du lien de trace avant lancement du worker |
| Suite CTI Linux | **277 tests réussis** |
| Suite Blockchain Linux | **245 tests réussis** |
| Suite Gateway Linux, bibliothèque partagée comprise | **237 tests réussis / 1 ignoré** |
| Bibliothèque partagée sur Windows, après ajustements finaux | **106 tests réussis** |
| Frontend | **113 tests réussis**, build de production réussi |
| Contrats, exemples, matrice et scan des sources | **111/111 contrôles réussis**, [rapport](../../../reports/contracts-validation.md) |
| Navigateur Edge, React réel et API synthétique | **5 scénarios réussis**, [rapport](ui-smoke.json), aucune erreur de page |

Les clients HTTP CTI/ledger/registre et le client d'échange sont réels avec transports de test ; le chiffrement,
les enveloppes, l'authentification et la signature locale de transaction utilisent les implémentations du dépôt.
Les RPC, le producteur et MISP sont simulés. Ces vérifications ne sont pas une nouvelle recette distribuée
sur les quatre validateurs Besu ni un benchmark comparatif.

## Reproduire

Avec les dépendances du service concerné :

```powershell
python -m pytest services/sharing/tests/test_operations.py services/sharing/tests/test_operations_reception.py -q
```

Dans le dépôt, exécuter pytest depuis le dossier du service avec `libs/ztc_auth` dans `PYTHONPATH` ; ou utiliser
les commandes Docker des guides de service. Le pipeline existant inclut automatiquement les nouveaux tests.

Recette visuelle indépendante de tout compte ou infrastructure réelle :

```powershell
$uiTools = Join-Path $env:TEMP 'ztc-us046-ui'
npm install --prefix $uiTools --no-audit --no-fund --save-exact playwright@1.66.0
$env:ZTC_PLAYWRIGHT_MODULE = Join-Path $uiTools 'node_modules/playwright/index.mjs'
$env:ZTC_WEB_UI_URL = 'http://org-a.localhost:5187'
node scripts/e2e_operations_ui.mjs
```

Lancer Vite dans `web/` sur le port 5187 avant cette commande. Edge est utilisé en mode headless ;
`ZTC_BROWSER_CHANNEL` permet de choisir un autre navigateur compatible installé.

- [Capture ordinateur](operations-desktop.png)
- [Capture mobile](operations-mobile.png)
- [Guide opérateur, politique de logs, API et conservation](../../operations.md)

## Limites et livraison

Compteurs HTTP depuis le démarrage, traces bornées à 10 000 événements / 14 jours par service, au plus 30 événements
par recherche. Un trace ID n'est pas une autorisation ou une preuve d'intégrité. La journalisation n'expertise pas les
logs propres aux installations MISP/Besu ou à une infrastructure externe. Une erreur du stockage diagnostique est
signalée sans transformer une tâche métier échouée en réussite. Aucun contenu CTI n'est ajouté au registre.

Le premier commit `8417261` a été poussé après les suites de services, les tests web et la recette UI.
La relecture par un autre membre reste à enregistrer avant Done. Une seule user story est livrée.
La [PR #57](https://github.com/laamri/ZeroTrustChain/pull/57) est ouverte vers develop ; la branche est poussée,
le ticket Jira est **In Review** et le pipeline de la dernière révision est visible dans la PR.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
