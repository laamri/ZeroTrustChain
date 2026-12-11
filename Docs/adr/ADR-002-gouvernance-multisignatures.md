# ADR-002 — Gouvernance multi-signatures du registre des organisations

- Statut : accepté (SCRUM-73 / US-063)
- Date : 11 décembre 2026
- Remplace partiellement : ADR-001, pour la gouvernance de `OrganizationRegistry` (adresse unique du coordinateur).

## Contexte
`OrganizationRegistry.governance` est une adresse **immuable** fixée au déploiement. Avec une clé unique (celle du
coordinateur), la compromission ou la perte de cette clé suffit à admettre une organisation frauduleuse, à
suspendre un membre légitime ou à bloquer toute admission. Cela contredit le principe Zero Trust du projet :
aucun acteur unique ne doit être cru sur parole.

## Décision
1. Un contrat **`ConsortiumGovernance`** devient la gouvernance du registre. Il fixe au déploiement N membres
   (1 ≤ N ≤ 16, adresses uniques et non nulles), un seuil M (1 ≤ M ≤ N) et une durée de vie des propositions en blocs.
2. Les trois actions du registre (admettre, suspendre, réactiver) passent par une proposition. Chaque membre
   l'approuve au plus une fois ; **la M-ième approbation exécute l'action dans la même transaction**.
3. `support(action, orgId, account)` ouvre la proposition si aucune n'est ouverte pour cette action exacte, sinon
   l'approuve. C'est la seule fonction qu'appelle le service blockchain d'un membre : le service d'administration
   n'a rien à changer pour voter.
4. Liaison : la gouvernance est déployée d'abord, le registre la reçoit comme `governance`, puis
   `bindRegistry` (appel unique, sans privilège) la lie au registre ; seul un registre qui la désigne déjà est accepté.
5. Membres et seuil sont **immuables**. Les changer = déployer une nouvelle gouvernance et un nouveau socle,
   décision hors chaîne du consortium. Ce choix évite une fonction de modification des membres, elle-même à gouverner.
6. Le mode historique (`contracts/deploy/core.json`, une adresse) reste disponible pour le laboratoire ; le mode
   consortium se déploie avec `contracts/deploy/core-multisig.json`.

## Modèle de menace
| Menace | Effet avec une clé unique | Effet avec M-sur-N |
|---|---|---|
| Vol de la clé du coordinateur | Admission/suspension arbitraire | Une seule voix : aucun effet sans M − 1 complices |
| Perte d'une clé | Registre figé | Fonctionne tant que M membres restent disponibles |
| Membre malveillant | — | Peut proposer et voter, jamais exécuter seul |
| Rejeu d'une ancienne décision | — | Une proposition exécutée ou expirée ne s'approuve plus ; une nouvelle repart de zéro |
| Action invalide (doublon, org inconnue) | Transaction annulée | Toute l'approbation est annulée : la proposition reste ouverte, non exécutée |

## Choix du seuil
Pour 4 organisations fondatrices (A, B, C et le coordinateur D), **M = 3** : une majorité qualifiée qui résiste à
une clé compromise et tolère une indisponibilité. M = N bloquerait le consortium à la première perte de clé ;
M ≤ N/2 permettrait à une minorité de décider. Durée de vie : 43 200 blocs (24 h à 2 s par bloc QBFT).

## Conséquences
- Une transaction confirmée côté service signifie « vote enregistré », pas « organisation admise » : le statut
  effectif se lit toujours dans le registre (`getOrgStatus`, déjà utilisé pour les décisions d'accès).
- Gaz : un vote coûte une transaction par membre ; le prix du gaz est nul sur le réseau QBFT du consortium.
- Aucune donnée CTI, aucun nom ni clé n'est enregistré : seulement l'action, l'identifiant opaque et le compte.

## Limites
- L'écran d'administration affiche encore l'état de la transaction de vote, pas le nombre d'approbations.
- Rotation des membres non prévue on-chain (voir décision 5).
