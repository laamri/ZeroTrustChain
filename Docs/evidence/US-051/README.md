# US-051 — recette de sécurité des API

17 décembre 2026. [SCRUM-61](https://zerotrustchain.atlassian.net/browse/SCRUM-61), branche
`SCRUM-61-us-051-api-security`, [PR #60](https://github.com/laamri/ZeroTrustChain/pull/60).
Base : `develop` `466fcd9` après fusion de la reprise des réceptions #59.

## Preuve exécutée

[Rapport brut assaini](../../../reports/us051-api-security.json), révision testée
`39c7d97071946adaba41fd01963a27e7b3236a3f`, **38 contrôles réussis**, nettoyage de cette
exécution confirmé. Empreintes des sources réellement lues incluses dans le rapport.
La même recette passe dans le nouveau job CI ; trois tests de l'oracle passent également.
Les **111 contrôles de contrats et de secrets** passent.

| Critère | Observations |
|---|---|
| Accès interdits sur les API réelles | Passerelles et Sharing en processus HTTPS distincts. Session anonyme/invalide : 401 ; lecteur refusé en écriture et sur utilisateurs/audit : 403 ; admin-org autorisé sur ses utilisateurs. Falsification d'org_id/rôle et session croisée vers C : 401. |
| Rejeu et mutation répétables | B reçoit le paquet autorisé ; même requête refusée REPLAY_DETECTED, y compris après arrêt et redémarrage réels du producteur. Cible, corps et organisation modifiés : SIGNATURE_INVALID. C est refusée sur paquet et enveloppe. |
| Droits courants et limite de révocation | Une révocation dans le registre simulé bloque la requête signée suivante ; B ouvre encore sa copie antérieure. Suspension, retrait et registre indisponible sont refusés avec les codes attendus. |
| Version et absence de secrets | Révision Git complète, empreintes SHA-256, attendus et observés par scénario. Le rapport ne contient aucun corps HTTP, cookie, clé, signature ou chemin privé. Un canari de contenu et les secrets générés sont recherchés dans les refus, l'audit et les journaux avant publication. |

Le contrôle TLS refuse une CA non approuvée et un certificat expiré, sans option de
contournement ni repli HTTP. Les URL directes du stockage ne servent aucun fichier.
Le job US-048 complète cette preuve par Nginx, Chromium et les sondes des ports privés,
sur le même commit. Il reste distinct de l'acceptation API, dont le rapport décrit le loopback.

## Reproduction et limites

[Guide et commandes](../../security-acceptance.md). Les API, sessions, anti-rejeu, chiffrement,
stockage et signatures sont réels ; le registre et l'annuaire sont explicitement simulés.
Aucun Besu/MISP réel, secret d'opérateur ou magasin de confiance du poste n'a été utilisé.
Cette preuve ne valide pas les contrats déployés, une indépendance multihôte ni un audit de
production exhaustif. Elle ne clôt pas les anomalies de contrats déjà ouvertes, notamment
[SCRUM-75](https://zerotrustchain.atlassian.net/browse/SCRUM-75).

Les clés, comptes et paquets de chaque essai vivent dans un répertoire privé temporaire.
Les processus sont arrêtés et les fichiers du passage réussi sont nettoyés. Un reliquat
d'un essai de développement initial sous Windows est resté hors dépôt : sa suppression
a été refusée par le contrôle automatique d'exécution ; il n'est pas inclus dans les preuves.

La PR et Jira portent le lien de la CI du dernier commit. **In Review**, dans l'attente
de relecture humaine et de qualification sur la topologie cible ; aucune fusion automatique.
