# US-043 (SCRUM-49) — Déployer un registre d'évaluations attribuées aux organisations

## Livré
- **Contrat** `contracts/src/AssessmentRegistry.sol`, lié au `PublicationRegistry` déployé (et, par lui, à l'`OrganizationRegistry`) :
  - `submitAssessment(publicationId, version, verdict, confidence, justificationHash)` ; l'évaluateur est **déduit de `msg.sender`** (`requireActivePublisher`), jamais d'un paramètre ;
  - autorisé seulement pour le **producteur** ou un **destinataire courant** de cette version d'une publication **active** ;
  - verdict borné (`corroborated`, `plausible`, `doubtful`, `false_positive`, mêmes valeurs que `assessment.schema.json`), confiance 0–100, empreinte de justification non nulle ;
  - **une évaluation par organisation et par version** (règle retenue : un avis révisé passe par une nouvelle version de la publication) ; les avis des autres membres sont conservés ;
  - aucun texte d'analyse on-chain : seule l'empreinte SHA-256 de la justification ;
  - événement `AssessmentSubmitted` (consommable par l'indexeur), lectures `getAssessment`, `assessmentsOf`, `verdictCounts`.
- **Déploiement** : ajouté en fin de `core.json` et `core-multisig.json`. Nouvelle option `deploy_core.py --extend` : ajoute à un manifeste complet les contrats manquants **sans redéployer ni remplacer** les registres existants et leurs preuves (refus si chaîne, gouvernance, environnement ou code déployé diffèrent, ou si l'ordre n'est pas respecté).
- **Service blockchain** : la commande `assess` (service:sharing uniquement) signe `submitAssessment` avec le compte de publication quand le manifeste contient `AssessmentRegistry` (sinon refus avant envoi, comme avant) ; verdict et confiance validés avant envoi. `getHistory` renvoie désormais les avis attribués (`assessments`), un par organisation, sans agrégat présenté comme une vérité.

## Tests
| Suite | Résultat |
|---|---|
| Hardhat | 75 passing (12 nouveaux pour `AssessmentRegistry` : liaison, CA1 auteur déduit et producteur, CA2 version/publication inconnue, compte non admis ou suspendu, non-destinataire, droits courants après `updateRecipients`, publication retirée, bornes ; CA3 unicité et conservation des autres avis, versions séparées ; CA4 aucune chaîne de texte dans l'ABI) ; ABI à jour |
| blockchain | 184 passed (évaluation signée par le compte de publication, bornes, appelant réservé au partage, avis dans l'historique, réponse incohérente → échec fermé) |
| contrats | validate.py 108/108, `tests/contracts` OK |

### `--extend` sur nœud Hardhat local
Manifeste existant à 2 contrats (OrganizationRegistry `0xDc64…F6C9`, PublicationRegistry `0x5FC8…5707`) :
- sans `--extend` : refus (code 3, « code compilé différent », « core.json a changé ») ;
- avec `--extend` : `PublicationRegistry déjà déployé : conservé`, `AssessmentRegistry : 0x0165…Eb8F (bloc 10)`, lectures OK (`publicationRegistry()`, `organizationRegistry()`) ;
- relance : « manifeste compatible réutilisé, aucune transaction » ; adresses des registres existants inchangées.

## Limites
- Pas d'écran de saisie ni de stockage de la justification (US-044) ; affichage dédié : US-045.
- Non essayé sur le réseau Besu QBFT.
