# US-052 — Recette adverse des contrats

Story : [SCRUM-62](https://zerotrustchain.atlassian.net/browse/SCRUM-62).
Date : **16 décembre 2026**. Base : `develop` à `f6328ac` ; branche `SCRUM-62-us-052-contract-invariants`.
Prérequis Jira vérifiés Done : SCRUM-14 / US-007, SCRUM-21 / US-011, SCRUM-45 / US-035 et SCRUM-49 / US-043.

## Livrable

[Suite adverse](../../../contracts/test/RegistryInvariants.test.js) : 15 scénarios, dont quatre séquences
reproductibles de 48 étapes, et un reproducteur de défaut d'initialisation signalé séparément.
Les quatre contrats déployés dans Hardhat sont réels : `OrganizationRegistry`, `PublicationRegistry`,
`AssessmentRegistry` et `ConsortiumGovernance` avec seuil 3/4. Aucun mock de registre ni contrôle d'API ne remplace
leurs autorisations. A/B/C/D sont des comptes admis distincts des quatre membres de gouvernance ; un compte extérieur
et le déployeur sont aussi essayés. Les clés de ces comptes sont celles de la simulation éphémère.

La seule adaptation Solidity est une méthode du forwarder de test, pour vérifier qu'un contrat intermédiaire
ne peut emprunter l'identité `tx.origin` de l'auteur. Aucun contrat de production ni ABI n'est modifié.

## Critères et observations

| Critère Jira | Preuve | Verdict et limite |
|---|---|---|
| CA1 : un compte non habilité ne modifie ni gouvernance ni publication tierce | Matrice A/B/C/D, extérieur, déployeur ; seuil, double approbation, admission directe, correction/destinataires/retrait tiers, auteur ajouté au calldata, forwarder | Vérifié après liaison légitime de la gouvernance. **Exception d'initialisation confirmée**, enregistrée dans SCRUM-75 ; aucune certification globale du CA1 tant que ce défaut reste ouvert. |
| CA2 : aucune séquence ne réécrit l'empreinte d'une version confirmée | Modèle indépendant : auteur, compte, empreinte, version, précédent et date de toutes les versions relus après chacune des 48 étapes ; retrait final ; refus de réutilisation d'identifiant/empreinte | Vérifié pour les quatre graines et les cas ciblés. Les destinataires et le statut restent volontairement modifiables selon le contrat. |
| CA3 : une version/un avis invalide ne laisse pas d'état partiel | Chaque refus utilise un `gasLimit` explicite : bloc miné, reçu `status=0`, aucun log, snapshot identique ; compteurs, listes d'avis, slots, versions, propositions et votes contrôlés | Vérifié sur les identifiants/comptes de la fixture. Un V1 puis un V2 valides avec les mêmes identifiant/empreinte après refus prouvent aussi l'absence de réservation cachée. |
| CA4 : exécution locale/CI et limites explicites | Script npm dédié, inclusion dans la suite Solidity existante, job CI Slither et artefact JSON, commandes ci-dessous | Exécutable localement et en CI ; limites décrites ci-dessous. |

Cas couverts : élévation de rôle, gouvernance usurpée, auteur falsifié, identifiants et comptes réutilisés,
correction de publication tierce, version précédente périmée/hors séquence, empreinte nulle/dupliquée,
destinataires vides/dupliqués/inconnus/suspendus/trop nombreux, évaluation sans droit, droit retiré, compte suspendu,
publication retirée, verdict absent/hors enum, confiance >100, justification nulle et double avis.

## Résultats et commandes

Node **24.15.0**, Solidity **0.8.39**, Hardhat **3.24.0**, cible **London**, optimiseur **200**.
Le [journal de la suite complète](../../../reports/us052-contract-tests.txt) conserve le résultat et les scénarios ;
les quatre ABI de production sont comparées aux contrats compilés sans réexport préalable.
Résultat local final : **90 tests réussis**, dont **15 scénarios US-052**. Le reproducteur du défaut fait partie
de ces 15 scénarios et ne constitue pas une preuve de correction.

```powershell
npm --prefix contracts ci --no-audit --no-fund
npm --prefix contracts run test:invariants
npm --prefix contracts test
```

Les graines sont `0x52`, `0xabcd`, `0xc0ffee`, `0xdeadbeef` ; chaque test imprime sa graine et son nombre d'étapes.
Le premier commit de la suite (`f854d2a`) a passé les quatre jobs du
[pipeline distant 164](https://github.com/laamri/ZeroTrustChain/actions/runs/49784432556).
Le contrôle de la révision finale est à lire dans la pull request et son pipeline.

## Analyse statique et examen des alertes

[Rapport machine](../../../reports/us052-static-analysis.json), généré par
[analyze.py](../../../contracts/scripts/analyze.py) avec Slither **0.11.6** et crytic-compile **0.4.2**.
Les six sources de production sont recompilées depuis le disque avec le `solc` verrouillé par npm ; les anciens
artefacts Hardhat et les helpers de test sont exclus. Le rapport contient les empreintes SHA-256 des sources
normalisées LF, les réglages, les diagnostics du compilateur et les huit alertes avec leurs emplacements.
Le compilateur n'a émis ni erreur ni avertissement. Slither n'a signalé aucune alerte High ; il reste huit alertes
heuristiques à interpréter, **pas un verdict d'absence de faille**.

| Détecteur / nombre / niveau outil | Examen |
|---|---|
| `incorrect-equality` / 1 / Medium | `proposal.action == Action.None` vérifie la sentinelle d'une enum, pas une égalité sur un solde manipulable. Refus des propositions inconnues déjà testé. Pas d'exploitation démontrée. |
| `unused-return` / 2 / Medium | Déstructuration volontaire : l'avis utilise l'auteur et le statut ; la validation du destinataire utilise le statut. Les autres valeurs ne déterminent pas ces contrôles. Les tests d'attribution/droits/suspension couvrent ces chemins. |
| `calls-loop` / 3 / Low | Même appel `getOrganization` dans les trois chemins de validation des destinataires. Boucle bornée à 32, appel view au registre immuable. Le coût maximal en laboratoire n'est pas mesuré par cette story. |
| `reentrancy-events` / 1 / Low | Événement émis après l'appel du registre. Le vrai `OrganizationRegistry` n'effectue aucun rappel ; les approbations et `executed` sont écrits avant cet appel. Cette conclusion suppose la bonne liaison initiale, précisément fragilisée par SCRUM-75. |
| `naming-convention` / 1 / Informational | Getter de constante `MAX_RECIPIENTS` exposé en capitales par l'interface. Aucun impact de sécurité démontré. |

Installation isolée et reproduction Windows :

```powershell
python -m venv contracts/.venv
contracts/.venv/Scripts/python.exe -m pip install -r contracts/requirements-analysis.txt
contracts/.venv/Scripts/python.exe contracts/scripts/analyze.py --output reports/us052-static-analysis.json
```

Sous Linux : `contracts/.venv/bin/python`. La commande renvoie 0 si l'analyse a pu s'exécuter et conserve toutes les
alertes ; elle échoue si l'outil ou la compilation échoue. La CI publie le rapport comme artefact séparé.

## Anomalie confirmée à corriger séparément

[SCRUM-75](https://zerotrustchain.atlassian.net/browse/SCRUM-75), lié à SCRUM-62 et SCRUM-73 : avant le premier
`bindRegistry`, un extérieur déploie un registre désignant la même gouvernance et le lie en premier.
La liaison légitime échoue ensuite avec `RegistryAlreadyBound`. Le scénario `finding` démontre ce comportement
vulnérable et passe tant qu'il reste reproductible ; **ce test vert ne signifie pas que le défaut est corrigé**.

```powershell
node contracts/scripts/run.mjs test --grep finding
```

Impact démontré : substitution de cible/déni de service au déploiement. Pas de remplacement d'une liaison existante,
pas de contournement des 3 signatures, pas de réécriture de preuve démontrés. Le correctif de gouvernance reste dans
le ticket lié conformément au périmètre d'US-052.

## Limites et état de livraison

Simulation EVM London locale, pas une nouvelle recette sur Besu QBFT. Séquences bornées et déterministes,
pas de fuzzing exhaustif, de preuve formelle, de mesure de gaz ni de test atteignant les 65 535 versions.
Les snapshots couvrent les données observables des identifiants de la fixture, pas tous les slots arbitraires de l'EVM.
Les avis et anciennes preuves sont immuables ; les destinataires et le statut ne le sont pas.
Les limites de croissance au fil de nombreux changements d'audience ne sont pas certifiées par quatre comptes.
Les versions transitives Python restent résolues par pip ; les versions des deux outils d'analyse et de solc sont fixées.

Livrables techniques d'US-052 fournis. **Relecture par un autre membre non enregistrée**, et CA1 limité par
SCRUM-75 : conserver la story en revue, sans la présenter comme une certification de sécurité ni la marquer Done.
Livraison : [PR #55](https://github.com/laamri/ZeroTrustChain/pull/55), branche poussée et ticket Jira **In Review**.
