# US-063 (SCRUM-73) — Gouverner les admissions par un vote multi-signatures du consortium

Story ajoutée au backlog : supprimer le point de contrôle unique qu'est la clé du coordinateur. Décision : [ADR-002](../../adr/ADR-002-gouvernance-multisignatures.md).

## Livré
- **Contrat** `contracts/src/ConsortiumGovernance.sol` : membres et seuil M-sur-N immuables (N ≤ 16), propositions register/suspend/reactivate, approbation unique par membre, exécution automatique à la M-ième approbation, expiration en blocs, `support()` (propose ou approuve), liaison unique `bindRegistry`. Événements `ProposalCreated`, `ProposalApproved`, `ProposalExecuted`. ABI exportée (`contracts/abi/ConsortiumGovernance.json`).
- **Déploiement** : `contracts/deploy/core-multisig.json` et options `--governance-members` / `--governance-threshold` de `tools/chain/deploy_core.py` (gouvernance déployée d'abord, puis registre, puis `bindRegistry` idempotent à la reprise). Le schéma du manifeste accepte la liste des membres dans `constructor_args`.
- **Service blockchain** : si le registre est gouverné par le `ConsortiumGovernance` du manifeste, le compte de gouvernance de l'instance vote par `support()` ; non-membre ou gouvernance inconnue → `ROLE_FORBIDDEN` sans envoi ; appartenance illisible → `CHAIN_UNREACHABLE`. Le mode à adresse unique est inchangé.

## Tests
| Suite | Résultat |
|---|---|
| Hardhat (`npm test` dans `contracts/`) | 63 passing, dont 13 pour `ConsortiumGovernance` : configuration et refus de déploiement, liaison unique, exécution à la M-ième approbation, `support()`, suspension/réactivation, non-membre, double approbation, cibles invalides, expiration, proposition exécutée, action rejetée par le registre (proposition restée ouverte), aucun membre seul ne peut admettre ; ABI à jour |
| blockchain | 154 passed (5 nouveaux dans `test_ledger.py`) |
| contrats | validate.py 108/108, `tests/contracts` OK |

### Essais de bout en bout (nœud Hardhat JSON-RPC local, chain_id 31337)
Déploiement avec 4 membres, seuil 3 :
```
ConsortiumGovernance : 0x5FbDB2315678afecb367f032d93F642f64180aa3 (bloc 1)
OrganizationRegistry : 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512 (bloc 2)
ConsortiumGovernance.bindRegistry : bloc 3
PublicationRegistry : 0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9 (bloc 4)
lecture OK : OrganizationRegistry.governance() = 0x5FbDB2315678afecb367f032d93F642f64180aa3
```
Relance : « manifeste compatible réutilisé, aucune transaction ». `core.json` (mode historique) se déploie toujours ; paramètres manquants, seuil hors bornes ou options sans effet → code 2.

Vote par trois services de gouvernance membres, via le vrai `Ledger` du service blockchain (`register_org`) :
```
membre 1: tx confirmed bloc 7 | publisher actif = False
membre 2: tx confirmed bloc 8 | publisher actif = False
membre 3: tx confirmed bloc 9 | publisher actif = True
```
Comptes et clés : comptes de test publics de Hardhat uniquement.

## Limites
- Pas encore essayé sur le réseau Besu QBFT à 4 validateurs (même JSON-RPC, attendu identique).
- L'interface d'administration montre l'état de la transaction de vote, pas le décompte des approbations.
