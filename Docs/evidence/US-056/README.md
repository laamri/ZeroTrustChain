# US-056 / SCRUM-68 — guide utilisateurs et administrateurs

Branche `SCRUM-68-us-056-user-guide`, créée depuis `develop` après fusion de la PR #63, base `408295f1e64382045fadcda43dddf15278eb964a`. Ticket : [SCRUM-68](https://zerotrustchain.atlassian.net/browse/SCRUM-68), [PR #64 vers develop](https://github.com/laamri/ZeroTrustChain/pull/64). Livraison documentaire pour revue ; **relecture indépendante et parcours humain sur instances réelles encore à réaliser**.

## Livrables

- [Guide illustré](../../user-guide/README.md) : adhésion, comptes, rôles, préparation/publication, réception/import, versions, retrait, avis et erreurs.
- [Atelier A → B](../../user-guide/workshop.md), [jeu synthétique](../../user-guide/dataset.json) et [compte rendu à remplir](../../user-guide/review.md).
- [Répétition navigateur](../../../scripts/e2e_user_guide_ui.mjs) : interface React compilée, API entièrement simulées, Edge local et Chromium en CI. Aucun appel aux services du laboratoire.
- Job CI **Illustrated user guide rehearsal (US-056)** : compilation, répétition et conservation du rapport/captures en artefact.

Les dépendances US-016, US-041, US-042 et US-045 sont présentes dans la base fusionnée. Au démarrage de cette US, Jira indiquait encore US-045 en revue : sa présence technique dans `develop` ne remplace pas sa validation humaine.

## Critères et limites de preuve

| Critère | Preuve livrée | Statut |
|---|---|---|
| Un collègue suit A → B avec comptes et données prévus | Atelier avec préparation opérateur, étapes et résultats attendus ; fiche de compte rendu | **À réaliser par le relecteur** ; la répétition automatique ne satisfait pas à elle seule ce critère |
| Distinguer les quatre rôles | Tableau du guide relié à la matrice des droits ; écrans coordinateur/admin/analyste/lecteur dans la répétition | Documenté ; lecteur sans action de récupération/import contrôlé dans l'interface |
| Captures et exemples sans secret ni données d'entreprise | Données synthétiques constantes ; captures ciblées sans connexion, invitation, jeton ou clé privée ; contrôle visuel et scan du dépôt | À confirmer aussi pour toute pièce jointe ajoutée par le relecteur |
| Preuve valide ≠ menace réelle ou effacement de copie | Tableau intégrité/attribution/véracité, retrait et conservation des copies dans le guide et l'atelier | Documenté ; explication par le collègue à consigner dans sa fiche |

## Vérifications reproductibles

```powershell
npm --prefix web run build
$env:ZTC_PLAYWRIGHT_MODULE = 'C:/chemin/vers/node_modules/playwright/index.mjs'
$env:ZTC_BROWSER_CHANNEL = 'msedge'
node scripts/e2e_user_guide_ui.mjs
python tools/contracts/validate.py
git diff --check
```

Le rapport `reports/us056-ui.json` indique la révision exécutée. La recette couvre : file coordinateur, liste des comptes et rôles, sélection vide refusée sans requête, sélection d'un attribut pour B, publication disponible, entrée confirmée de chronologie, prévisualisation de B, erreur MISP sans faux succès puis import explicite, lecteur sans récupération/import et paquet altéré sans contenu/import. Elle refuse aussi les erreurs JavaScript et toute requête API non modélisée.

Ces contrôles vérifient le parcours d'écran décrit, **pas l'authentification, une admission, les échanges HTTPS, le registre ou un import MISP réels**. Les recettes techniques de ces fonctions sont liées depuis le guide. La capture des avis contradictoires est réutilisée depuis US-045 avec sa provenance indiquée ; les sept autres captures sont générées par US-056. Aucun code fonctionnel de l'application ni contrat n'est modifié.

## Résultats locaux du 18 décembre 2026

Révision exécutée : `8f4df39e481ac4bd26ffd40bbfdfab5ab73a580d` (guide, captures, recette et job CI). Les modifications suivantes ajoutent les preuves et les références de revue.

| Vérification | Résultat | Pièce conservée |
|---|---|---|
| Compilation React | Réussie, 53 modules | Également rejouée par le job CI du guide |
| Répétition Edge headless / Playwright 1.66.0 | **12 contrôles réussis**, aucun appel API non prévu ni erreur JavaScript | [Rapport brut](ui-report.json), également conservé sous `reports/us056-ui.json` |
| Contrats, schémas, interfaces et scan de secrets du dépôt | **117/117 réussis** | [Rapport complet](contracts-validation.md) |
| Liens et images des quatre documents de livraison | **32 références locales résolues** sur cette révision | [Liste des références et empreintes SHA-256](artifacts.json) |
| Inspection visuelle des captures | Sept captures synthétiques inspectées ; aucun formulaire contenant un secret capturé | Empreintes des sept PNG dans le manifeste |
| Diff Git | Aucun défaut d'espacement | `git diff --check` |

La CI conserve ses propres captures Chromium et son rapport dans l'artefact `zerotrustchain-user-guide` de chaque exécution. Les empreintes du manifeste correspondent aux captures Edge versionnées ici ; les rendus d'autres navigateurs peuvent différer.

La [fiche de relecture humaine](../../user-guide/review.md) reste explicitement **à faire** ; l'US ne doit pas être déclarée Done sur la seule base de ces contrôles automatisés.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
