# US-044 — évaluations attribuées et justifications protégées

18 décembre 2026. [SCRUM-59](https://zerotrustchain.atlassian.net/browse/SCRUM-59), branche
`SCRUM-59-us-044-assessments`, [PR #62 vers develop](https://github.com/laamri/ZeroTrustChain/pull/62).
Base : `46efc58`, après fusion de la PR #61 / US-047.

## Preuves exécutées

[Recette du registre](../../../reports/us044-assessments.json) : **12 contrôles réussis**.
[Parcours navigateur](../../../reports/us044-ui.json) : **9 contrôles réussis**.
Révision testée : `f397c3ac0d4cce143e4cce0ac7e5008811484e67` ; empreintes des sources,
adresses et empreintes des contrats jetables consignées dans le rapport du registre.

La recette démarre son propre Hardhat `chain_id=20261`, déploie les vrais registres
OrganizationRegistry, PublicationRegistry et AssessmentRegistry, puis lance le vrai service
blockchain en subprocess HTTP local avec appelant Sharing authentifié. Les comptes et
clés sont synthétiques et générés pour l'essai. Le nom A désigne ici le destinataire/évaluateur,
B le producteur : ce renversement des noms du scénario métier est explicite dans la fixture.
Les deux rôles restent distincts et l'attribution est contrôlée sur le contrat.

| Critère | Résultat démontré |
|---|---|
| CA1 — avis justifié attribué à l'organisation destinataire | Réception vérifiée contre le registre réel, soumission via l'API Sharing et le service blockchain HTTP ; reçu confirmé, compte et organisation évaluatrice relus dans AssessmentRegistry. Le navigateur suit l'attente puis la confirmation. |
| CA2 — validation et droits | Tests API : justification vide/espaces/trop longue, verdict inconnu, confiance invalide, version invalide/inaccessible, rôle lecteur/coordinateur, réception absente ou altérée refusés avant soumission. |
| CA3 — empreinte et confidentialité | SHA-256 du paquet CTI1 chiffré égal au hash du vrai registre ; enveloppe destinée au seul producteur, déchiffrement avec sa clé RSA synthétique, C refusée sur paquet et enveloppe. Droits modifiés réellement dans PublicationRegistry : le transfert suivant est refusé. La lecture locale recoupe l'historique du registre avant ouverture. |
| CA4 — aucun faux confirmé | Tests de stockage refusé, rejet/revert contrôlé du client de registre, reçu incomplet et corruption locale pendant le suivi. L'interface affiche l'attente ou l'échec. Une réponse perdue se reprend avec la même clé et le même corps ; un rechargement retrouve la tâche. Le registre réel ne reçoit qu'une transaction, un nouvel avis logique de la même organisation/version est refusé. |

Autres vérifications : profils de contenu séparés (une justification ne passe pas pour un
événement MISP), texte injecté affiché sans exécution JavaScript, refus d'un détail altéré,
réservation concurrente par deux instances, relecture après reconstruction de l'objet service,
absence de justification dans les tâches, SQL, corps de transaction et journaux de test.

| Suite | Résultat local |
|---|---|
| Sharing sous Docker/Python 3.12 | **703 réussis**, 3 ignorés ; dont 26 cas d'évaluation |
| Bibliothèque auth | **114 réussis**, y compris accès mixtes et jetons falsifiés/croisés |
| Frontend Node | **116 réussis** ; compilation de production OK |
| Contrats, exemples, API et scan de secrets | **117/117** |
| Hardhat + blockchain HTTP + Sharing | **12 contrôles réussis** |
| React compilé / navigateur | **9 contrôles réussis** |

[CI du dernier commit](https://github.com/laamri/ZeroTrustChain/pull/62/checks) : nouveau job
`Protected assessment workflow (US-044)` ; les suites Sharing, auth et frontend restent
également incluses dans la validation générale. [Guide et commandes](../../assessments.md).

![Avis confirmé et ouverture de la justification — données entièrement synthétiques](assessment-confirmed.png)

## Défaut d'intégration découvert

[SCRUM-76](https://zerotrustchain.atlassian.net/browse/SCRUM-76), lié à l'US, corrigé dans
le commit distinct `bfb3abb` : le middleware choisissait uniquement l'authentification de
passerelle sur les routes mixtes, malgré les droits `service:sharing` déclarés ; `service:*`
était aussi traité littéralement. La recette réelle échouait en 401 sur getProof/getOrgStatus.
La correction conserve l'authentification complète des appelants installés et la matrice.
Les tests montrent les refus d'un service hors rôle, d'une route uniquement humaine et de
jetons à clé, organisation, audience, durée ou rôle falsifiés. L'autorisation explicite de
Sharing sur getHistory sert au recoupement de la justification d'US-044.

## Portée, nettoyage et revue

Le registre Solidity, les reçus, le service blockchain HTTP, l'API Sharing, les paquets et
les enveloppes sont réels. L'annuaire et le transport de réception initial sont des fixtures
avec vraies signatures/clés synthétiques ; ni MISP, ni producteur HTTP ni annuaire coordinateur
réel ne sont démarrés. Hardhat ne démontre pas le consensus QBFT. Le parcours navigateur
utilise des réponses API synthétiques ; les cas de revert/erreur sont des injections contrôlées
dans les tests API. L'affichage des avis des autres partenaires reste réservé à US-045.

Le passage réussi confirme `cleanup_completed: true` : processus terminés et répertoire
temporaire supprimé. Deux essais de développement précédents sous Windows ont laissé les
dossiers privés `ztc-recovery-5yiu8jpi` et `ztc-recovery-rakq8jri` dans le dossier temporaire
du compte, après un verrou SQLite. Leur suppression a été **refusée par le contrôle automatique
d'exécution : blocked by policy** ; elle n'a pas été retentée par une autre méthode. Ces
reliquats synthétiques restent hors dépôt et ne font pas partie des preuves publiées.
La recette libère désormais les cycles SQLite avant nettoyage Windows.

US-044 et la correction SCRUM-76 sont livrées pour **In Review**, en attente de relecture
indépendante et de qualification sur la topologie cible. Aucune fusion automatique.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
