# ZeroTrustChain — bilan de réalisation et dossier de livraison candidat

Date : 18 décembre 2026. **Version candidate de qualification, pas une déclaration de recette finale complète.** Les validations multi-hôtes, mesures MISP et approbations de l'équipe restent ouvertes. Les branches de travail proposées ne deviennent pas réalisées dans `develop` par leur seule présence dans une PR.

Actualisation : [audit exhaustif du backlog](tracking/project-audit-2026-12-18.md). La PR #66 est désormais fusionnée dans develop et présente dans cette branche actualisée ; la PR #67 reste ouverte. Le tag RC1 ci-dessous conserve son contenu historique antérieur à cette actualisation.

## Problème et architecture réalisée

Le projet vise le partage de renseignements CTI entre organisations avec sélection du contenu, confidentialité et historique commun. Chaque organisation garde son MISP. CTI prépare le contenu partageable ; Sharing fige un instantané, chiffre le paquet et protège sa clé pour les destinataires ; le service blockchain signe et suit les transactions sur les registres Besu. La passerelle rattache les actions à une session et un rôle locaux. Le coordinateur instruit les admissions et publie l'annuaire authentifié des identités publiques.

```mermaid
flowchart LR
  U[Analyste A] --> GA[Passerelle A]
  GA --> CA[CTI A / MISP A]
  GA --> SA[Sharing A]
  CA --> SA
  SA --> CH[Service blockchain / registres Besu]
  SA -- Paquet chiffré et enveloppe, HTTPS signé --> SB[Sharing B]
  CH --> SB
  SB --> CB[CTI B / MISP B]
  DIR[Annuaire authentifié du coordinateur] --> SA
  DIR --> SB
```

Les schémas, routes et décisions normatives restent dans [les contrats d'interface](contracts/v1/README.md), [ADR-001](adr/ADR-001-contrats-socle.md) et [ADR-002](adr/ADR-002-gouvernance-multisignatures.md). Le filtrage conserve les restrictions de diffusion ; les contenus CTI et clés privées ne sont pas stockés dans les contrats.

## Ce qui est vérifié et dans quel environnement

| Résultat | Nature de la preuve | Limite |
|---|---|---|
| Premier parcours A publie / B vérifie et importe / C refusée | Applications CTI/Sharing et cryptographie réelles, scénario composé US-033 | MISP, annuaire et registre simulés ; aucune indépendance d'administration |
| Corrections, reprises de publication/réception, refus de paquet altéré et évaluations | Suites métier existantes, SQLite et crypto réels | Ces suites ont des fixtures distinctes ; ne pas présenter leur succession comme une seule transaction métier réelle |
| Une panne de validateur QBFT sur quatre | Quatre vrais conteneurs Besu 26.10.2, genesis/pairs/blocs communs, arrêt de D puis rattrapage | Un seul moteur Docker ; aucun essai de collusion ou de double panne |
| Rotation de chiffrement, conservation des anciens kids/enveloppes | Implémentation et tests de [PR #67](https://github.com/laamri/ZeroTrustChain/pull/67) | Proposition distincte de cette version candidate ; relecture et intégration encore nécessaires |
| Profils multi-hôtes, guide de reprise et matrice F/N/T | [PR #66](https://github.com/laamri/ZeroTrustChain/pull/66) | Pas de partage prouvé entre deux machines ; matrice préparatoire sans CdC source |
| Comparaison MISP seul / registre | Pilote HTTPS instrumenté, protocole fixé et tests unitaires | Mesures 10/100/1 000 non exécutées ; aucun gain de performance annoncé |

Le poste de cette qualification n'a pas deux MISP applicatifs actifs pour un benchmark. Les conteneurs MISP préexistants observés (base, cache, modules et mail de A) n'ont pas été arrêtés ou modifiés. Le réseau Besu de panne est créé séparément, puis ses seuls conteneurs/réseaux/volumes sont supprimés. Les clés jetables restent dans le répertoire privé ignoré par Git.

## Disponibilité et résultats de la panne

Le [rapport QBFT local](../reports/us053-qbft-local.json) conserve la topologie, les validateurs et les observations horodatées. Le premier contrôle retrouve quatre validateurs et trois pairs par nœud ; après arrêt de D, A passe du bloc 34 au bloc 35. Après redémarrage, les quatre nœuds convergent et le contrôle retrouve le même bloc récent 44. Ce résultat montre le comportement du quorum de trois dans cette configuration, pas une garantie générale de continuité de toute la plateforme.

La preuve on-chain ne rend pas le fichier hors chaîne disponible. Si le producteur s'arrête avant récupération, le consommateur doit voir une indisponibilité, même si la preuve reste consultable. Les essais de pannes du producteur et de l'indexeur sur les machines distinctes restent à réaliser avec [la recette de résilience](resilience.md).

## Coût et comparaison

Le [protocole US-054](benchmark.md) définit volumes, répétitions, ordre alterné, étapes mesurées, erreurs, tailles et échantillons Docker CPU/RAM. Le baseline MISP direct n'offre pas les mêmes preuves, enveloppes et contrôles de diffusion que le parcours avec registre : ces différences sont explicites. Les tests unitaires vérifient le calcul de médiane/p95 et le refus d'un faux succès HTTP MISP ; ce ne sont pas des mesures de performance.

**Aucun tableau numérique de latence comparative n'est fourni avant l'exécution réelle.** Les volumes non réalisés sont 10, 100 et 1 000 : les accès HTTPS, API MISP A/B et sessions de recette requis ne sont pas fournis. Compléter le rapport avec les fichiers bruts produits sur le matériel décrit et les limites de mesure des ressources, sans remplacer les absences par des zéros.

## Confiance et anomalies résiduelles

Une empreinte concordante démontre la concordance du contenu avec sa référence, pas l'existence d'une menace. Une attribution lie une publication à une identité enregistrée, sans garantir que le renseignement est vrai ni qu'un compte n'a jamais été compromis. Les avis des partenaires restent attribués et contradictoires ; ni majorité ni hash ne produisent un verdict de vérité. Retrait et suspension visent les nouvelles transmissions, sans effacer les copies déjà déchiffrées.

SCRUM-75 (initialisation de gouvernance) est corrigé dans PR #67 : cette correction protège les nouveaux déploiements et ne met pas à jour un contrat immuable existant. SCRUM-77 (fermeture SQLite) reçoit le correctif NonceStore dans #67 et un complément CreationStore CTI dans cette branche, avec tests de fermeture. Le harnais composé libère aussi les cycles hérités avant le nettoyage Windows pendant l'intégration de #67. SCRUM-74 (course de stockage Windows) n'est plus reproduit avec le verrou courant dans les dix courses renforcées ; cette observation ne suffit pas à affirmer son impossibilité sur tout poste.

Les statuts des corrections restent en revue jusqu'à validation humaine. Les preuves historiques ne changent pas rétroactivement avec un correctif ; conserver leur révision et leurs limites. Ce rapport ne délivre aucune conformité réglementaire ni garantie de production.

## Rejouer et relire

Référence candidate : `qualification-20261218-rc1` (outils de qualification de cette branche, **sans intégration implicite des PR #66/#67**). Depuis un clone propre, récupérer ce tag puis le sélectionner avec `git switch --detach qualification-20261218-rc1`. Cette référence ne remplace pas la future version finale intégrée.

Installer les dépendances Python des services CTI/Sharing, `libs/ztc_auth` et `libs/ztc_chain` avec leurs fichiers de requirements. Depuis la racine de la version candidate :

```text
python scripts/project_demo.py --output-dir reports/demo-nouvelle-execution
python scripts/qualify_qbft_failure.py --report reports/qbft-nouvelle-execution.json
python -m unittest tests.test_benchmark_lab -v
```

Le répertoire du rejeu doit être neuf. `demo.json` conserve révision, durées, résultats des commandes et limites ; `first-share.json` conserve les assertions publiques. Un échec demeure un échec, sans publication de corps de requêtes ou secrets dans le résumé. Les scripts CI publient également leurs propres rapports. Pour la démonstration par l'interface, suivre le [guide utilisateur](user-guide/README.md) et ses captures synthétiques ; le [catalogue de captures proposé](https://github.com/laamri/ZeroTrustChain/pull/65) reste une PR distincte.

## Validation de l'équipe avant livraison finale

| Membre proposé | Partie à présenter / vérifier | Accord enregistré |
|---|---|---|
| M1 | Parcours utilisateur et interprétation de la preuve | En attente |
| M2 | Protocole, données et limites de mesure | En attente |
| M3 | Exigences et couverture de recette | En attente |
| M4 | Déploiement, identité et récupération | En attente |
| M5 | Refus, pannes et anomalies résiduelles | En attente |

Ces codes désignent des places proposées, pas des comptes ou engagements validés. Un autre membre doit rejouer les scénarios depuis la référence candidate et consigner machine, révision, résultats et erreurs. Après intégration des PR dépendantes et validations manquantes, choisir une version finale, refaire les contrôles affectés et taguer cette version intégrée. Le tag candidat de qualification ne doit pas être annoncé comme clôture de toutes les US.
