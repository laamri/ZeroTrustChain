# US-042 / SCRUM-58 — importer une correction sans écraser l'analyse locale

Travail du **14 décembre 2026**, branche `SCRUM-58-us-042-import-version`, depuis `develop` à `a413f89`.
Ticket : [SCRUM-58](https://zerotrustchain.atlassian.net/browse/SCRUM-58), relevé To Do et non assigné.
US-031, US-032 et US-041 sont Done ; US-038 est fusionnée via PR #52 bien que son statut Jira soit encore To Do.
Les PR #51 et #52 sont déjà fusionnées ; aucun autre ticket n'est commencé ici.

## Comportement livré

Le catalogue identifie les corrections par leur numéro et leur lien vers la version précédente. Le bouton
**Récupérer et comparer v2** passe par la réception vérifiée existante puis présente les changements depuis la
dernière version importée : titre, date, menace, analyse annoncée, étiquettes, ATT&CK, restrictions et attributs
ajoutés/retirés/modifiés, y compris IDS et commentaires. La comparaison porte sur les **instantanés du producteur**,
pas sur les annotations du destinataire.

L'utilisateur doit cocher son accord avant l'import d'une mise à jour. Le serveur exige `accept_update: true`
et le `previous_import_id` de la version comparée. L'import automatique ne contourne pas cet accord.
Une première importation sans version locale antérieure conserve son fonctionnement existant.

Les preuves, les droits courants et le statut actif du destinataire sont relus avant comparaison et écriture.
Les copies chiffrées du nouveau et de l'ancien snapshot sont revérifiées (SHA-256, RSA-OAEP, AES-GCM).
Un retrait, une révocation, une suspension, une preuve différente ou une copie altérée bloque le nouveau traitement.
Le clair n'est pas persisté par sharing.

L'import US-032 crée **un nouvel événement MISP lié à V1**, avec ses propres UUID déterministes et la provenance
`ztc:previous-event`. V1 n'est ni réécrite ni fusionnée : ses annotations restent dans son événement et le lien est
montré à l'utilisateur. Une même version déjà importée retrouve le même événement logique ; les confirmations
concurrentes dans le service sont sérialisées et la déduplication déterministe CTI/MISP existante est conservée.

## Interfaces

- `GET /api/v1/sharing/receptions/{import_id}/comparison` : lecteurs, analystes et administrateurs de l'organisation ;
  comparaison revérifiée, référence de l'import antérieur et nécessité d'un accord, sans écriture MISP.
- `POST /api/v1/sharing/receptions/{import_id}/import` : corps facultatif pour un premier import ; pour une mise à jour,
  `{"accept_update": true, "previous_import_id": "<UUID de l'import comparé>"}`, avec `Idempotency-Key` UUID v4.
- Les anciennes routes de réception, vérification, prévisualisation et écriture CTI sont réutilisées. Aucun contrat
  Solidity, ABI, téléchargement ou algorithme cryptographique n'est réimplémenté.

## Critères et preuves

| Critère Jira | Preuve |
|---|---|
| CA1 : B découvre V2 accessible et prévisualise les changements | Catalogue existant et action de comparaison ; test de comparaison des snapshots avec ajout, retrait, changement d'IOC/IDS et de titre ; parcours navigateur réel React avec API simulée. |
| CA2 : V2 et son lien vers V1 retrouvables dans MISP | Tests sharing de `previous_import_id` et transmission du précédent UUID MISP ; test CTI de création d'un événement distinct avec étiquette de provenance `ztc:previous-event`. |
| CA3 : annotations locales conservées | Tests sharing et CTI : ajout d'observations, d'étiquettes et de titre locaux après V1 ; import et réimport V2 sans aucune modification de V1. Le serveur n'appelle aucune mise à jour de l'événement V1. |
| CA4 : V2 altérée, interdite ou déjà importée sans incohérence | Révocation, retrait, suspension, panne de chaîne, preuve changée, copie V1/V2 altérée, accord faux ou portant sur une autre base, import automatique, reprises et confirmations concurrentes. |

Tests : [sharing](../../../services/sharing/tests/test_version_updates.py), [CTI](../../../services/cti/tests/test_imports.py),
[frontend](../../../web/tests/reception.test.mjs). Navigateur : [script](../../../scripts/e2e_version_updates_ui.mjs),
[rapport](ui-smoke.json), [capture](update-imported.png).

## Validation

| Contrôle | Résultat final |
|---|---|
| Suite sharing complète | **571 passed, 3 skipped** |
| Suite CTI complète | **259 passed** |
| Frontend Node | **108 passed** |
| Build frontend | **Réussi**, 45 modules |
| Contrats, références, matrice des rôles, vecteurs et scan de secrets | **108/108** |
| Configuration Compose | **Valide** |
| Parcours navigateur | **4/4**, aucune erreur JavaScript non interceptée |

Les trois tests ignorés dans l'image nécessitent des ressources du dépôt non copiées (vecteurs RSA, référence
Python tools/contracts et compose.yaml). Les tests ciblés avant l'ajout du contrôle de suspension avaient aussi
réussi (**55 sharing**, **14 CTI**). Le contrôle de compatibilité US-035 est conservé : une copie locale déjà reçue
reste prévisualisable après suspension ; seules la nouvelle comparaison et l'écriture exigent des droits actuels.
[Synthèse structurée](validation.json).

Les tests de service utilisent des paquets, enveloppes et signatures réels avec registre/MISP simulés.
Le navigateur exécute l'application React avec API synthétique (**4 scénarios réussis**, aucune erreur JavaScript).
Aucune recette complète sur le réseau Besu ni sur un MISP réel n'est revendiquée. Relecture humaine non enregistrée ;
le statut Jira n'est pas modifié automatiquement.

## Reproduire

```powershell
docker compose build sharing-org-a cti-org-a
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data -e PUBLICATION_RECOVERY_INTERVAL=0 zerotrustchain-dev-sharing-org-a python -m pytest -q -ra -p no:cacheprovider
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data zerotrustchain-dev-cti-org-a python -m pytest -q -ra -p no:cacheprovider
npm --prefix web test
npm --prefix web run build
python tools/contracts/validate.py
docker compose config --quiet
```

Pour le navigateur, lancer `node web/node_modules/vite/bin/vite.js web --host 127.0.0.1 --port 15173 --strictPort`.
Installer Playwright 1.66.0 hors du dépôt comme indiqué dans les preuves US-038, définir `ZTC_PLAYWRIGHT_MODULE`
et éventuellement `ZTC_BROWSER_CHANNEL=msedge`, puis exécuter `node scripts/e2e_version_updates_ui.mjs`.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
