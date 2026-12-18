# US-045 — consulter les avis et leurs justifications accessibles

18 décembre 2026. [SCRUM-60](https://zerotrustchain.atlassian.net/browse/SCRUM-60), branche
`SCRUM-60-us-045-assessment-view`, [PR #63 vers develop](https://github.com/laamri/ZeroTrustChain/pull/63).
Base : `ef79571`, après fusion de la PR #62 / US-044.

## Rapports et critères

[Registre et API réels](../../../reports/us045-assessment-view.json) : **19 contrôles réussis**,
dont les 12 contrôles de socle US-044 et 7 contrôles de consultation US-045.
[Navigateur](../../../reports/us045-ui.json) : **11 contrôles réussis**.
Révision exécutée : `1e071afd58c40e23d16bc230f8243b4e1bb11934`.
Le rapport du registre contient les empreintes des sources et des contrats réellement déployés.
Le nettoyage du passage réussi est confirmé : `cleanup_completed: true`.

| Critère | Observations |
|---|---|
| CA1 — deux avis contradictoires, auteurs et version | Vrais contrats sur Hardhat : un avis `doubtful` d'A et un avis `corroborated` de C sont lus pour v1 par le service blockchain HTTP de B puis l'API Sharing. Le navigateur conserve les deux cartes et leurs organisations, signale des avis différents et permet de changer la version. |
| CA2 — aucune vérité déduite du hash/nombre | L'écran distingue avis des partenaires, confiance propre à l'avis, confiance annoncée par le producteur et intégrité du paquet initial. Aucun score, classement ou verdict de majorité n'est calculé. Les tests navigateur contrôlent les sections distinctes et l'absence de label « Menace certaine ». |
| CA3 — accès et intégrité avant clair | Ouverture de la justification d'A par le producteur B via échange signé, vérification du hash du registre, enveloppe, AEAD, profil et contexte, puis droits relus. Une corruption en transport est refusée avant la demande d'enveloppe. Les tests API refusent une audience non autorisée, un contexte de verdict différent et un retrait pendant la récupération. Le navigateur refuse un hash discordant même avec HTTP 200, efface le détail antérieur et ignore une réponse tardive d'une autre version. |
| CA4 — pending/index séparés | Une vraie transaction C reste non minée et absente de la lecture des avis ; après minage elle apparaît. Le service blockchain B conserve volontairement un index non à jour : les avis sont néanmoins lus directement dans le registre. Le navigateur affiche explicitement l'index en retard de 7 blocs (fixture) et le suivi local pending hors des cartes confirmées. |

Les noms d'annuaire sont facultatifs ; l'identifiant d'organisation du registre reste présent.
Les réponses ambiguës, doublons, versions incohérentes et listes dépassant 33 avis échouent
de façon fermée. Un annuaire indisponible ne supprime pas l'attribution et ne permet pas de
contourner la résolution sécurisée du service de justification.

| Suite locale | Résultat |
|---|---|
| Sharing / Docker Python 3.12 | **727 réussis**, 3 ignorés ; 14 tests dédiés à la consultation et au détail protégé |
| Blockchain / Docker Python 3.12 | **256 réussis** ; lecture par version, bornes, doublons et réponse incohérente |
| Frontend / Node | **120 réussis**, compilation de production OK |
| Contrats, API, exemples et secrets | **117/117** |
| Recette du registre | **19 contrôles réussis** |
| React compilé et navigateur local | **11 contrôles réussis**, aucun JavaScript injecté exécuté |

[Guide et commandes](../../partner-assessments.md). La recette US-045 est rejouée dans le
job CI d'évaluations existant, après le socle US-044. [Contrôles du dernier commit](https://github.com/laamri/ZeroTrustChain/pull/63/checks).

![Avis différents, attribution, version et justification vérifiée — données synthétiques](partner-opinions.png)

## Portée et revue

La recette utilise les vrais contrats sur son Hardhat jetable, deux vrais services blockchain
HTTP avec clés d'appelants séparées, les API Sharing ASGI et les primitives cryptographiques
existantes. Dans cette fixture A est évaluateur/destinataire, B producteur, C autre évaluateur.
Le second avis C est soumis directement au contrat avec le hash d'un paquet synthétique ;
son service de justification n'est pas démarré. La justification d'A est réellement ouverte.

L'annuaire et les transports vers les Sharing de fixture sont simulés ; signatures,
anti-rejeu et chiffrement sont réels. Le navigateur utilise des réponses synthétiques.
La recette ne démarre ni MISP, ni Besu QBFT et n'utilise aucun secret d'opérateur. Elle ne
démontre donc pas le consensus QBFT ni la disponibilité de chaque service de la topologie cible.
Le retard numérique d'index du navigateur est une fixture ; la recette réelle vérifie un
index explicitement non à jour, sans réparer ni modifier sa base.

Les processus et fichiers temporaires du passage sont nettoyés. **In Review** pour relecture
indépendante et qualification sur la topologie cible ; aucune fusion automatique.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
