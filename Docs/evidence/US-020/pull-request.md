# SCRUM-27 / US-020 — finaliser l'annuaire authentifié et son intégration Besu

Un administrateur d'organisation peut déclarer sa clé RSA publique depuis sa session locale et vérifier le résultat par une relecture authentifiée. L'annuaire existant réutilise l'admission US-015 confirmée et un enrôlement Gateway vérifié pour associer la clé au compte actif dans OrganizationRegistry.

Cible : develop, révision intégrée **96f86ea5b98895c9092911c234b7a8ed9400140c**. Version initiale acceptée préservée dans **580c5c2** ; assemblage fonctionnel dans **171c5d4**. Ticket : [SCRUM-27](https://zerotrustchain.atlassian.net/browse/SCRUM-27).

## Changements

- Composition locale de MembershipService.approved_admission et de l'enrôlement Gateway persistant ; contrôles cryptographiques, de compte et de registre conservés.
- Enrôlement administratif par CLI avec provenance attestée, empreinte indépendante, audit atomique et refus de remplacement.
- Double audience depuis la même session org_admin ; signature inter-organisations Ed25519 distincte de la signature des jetons Gateway.
- Client sharing et écran React : clé publique, kid, empreinte DER/SPKI, confirmation et relecture ; métadonnées PEM historiques adaptées sans modifier clés, manifestes ni kid.
- Refus des dates impossibles et des champs JSON dupliqués.
- Recette Besu réelle séparée des doubles de tests, avec état opérateur persistant hors Git.
- Intégration des parcours collaborateurs, événements, création, ATT&CK et brouillons du develop courant.

## Résolution des fusions

Deux fusions locales, sans rebase : e879e25 intègre 5355ac0, puis 171c5d4 intègre 96f86ea. Quatre conflits lors de la première fusion, neuf lors de la seconde, dix fichiers distincts au total.

Les suites et styles frontend sont réunis. Compose conserve contextes crypto, montages MISP séparés et clés publiques d'appelant sharing/CTI. Le stockage admin conserve enrôlement immuable et lecture de clé courante. Le composant destinataire US-021 est préservé inchangé dans recipient_directory.py, avec API réexportée ; il réutilise le transport signé et les clés provisionnées US-020 quand cette configuration existe. L'ancienne configuration de lecture explicite reste compatible, sans repli depuis une configuration US-020 partielle.

Le référentiel ATT&CK manquant est corrigé par ea3fc90, intégré officiellement dans develop par la PR #28 ; aucun cherry-pick séparé n'est ajouté. Matrices régénérées depuis les contrats fusionnés : **52 opérations**.

## Validation

| Suite | Réussites |
|---|---:|
| Admin, dont US-014/015 et entrée d'annuaire US-021 | 96 |
| Gateway et auth, dont US-016 | 170 |
| CTI, dont US-018/019/021/034 | 245 |
| Sharing, dont US-020/021/022/024 | 240 |
| Blockchain et chain | 97 |
| Frontend, huit suites | 47 |
| Solidity et ABI | 53 |
| Contrats annuaire | 25 |
| Secrets | 7 |
| Scanner / corpus / infrastructure | 2 / 17 / 12 |
| Parcours simulé de CI | 1 |
| Validation contractuelle | 108/108 |

React est compilé localement et dans son image Node 22. Les six images de service/frontend et l'outil d'intégration sont reconstruits. Les deux cas sharing nécessitant le dépôt sont exécutés séparément, couvrant les skips de l'image. Les tests unitaires utilisent des données éphémères ; aucun volume applicatif réel n'y est monté.

## Critères d'acceptation et preuve réelle

| Critère | Preuve |
|---|---|
| 1. Organisation active, clé valide associée au compte | Admissions A/B et reçus d'origine relus ; enrôlement Gateway, sessions org_admin et publication idempotente vérifiés sur le même registre. |
| 2. Ni usurpation ni remplacement | A vers B refusé, faux jeton et délégation absente refusés, lecteur refusé, remplacement et conflit idempotent refusés. |
| 3. Lecture publique cohérente | A lit B avec même kid/empreinte ; sessions, nonces et opérations persistent après redémarrage des services. Le client de destinataire US-021 relit réellement la clé publiée US-020. |
| 4. Inactif, clé invalide ou organisation inconnue refusés | Suspensions/réactivations réelles, lecture/déclaration d'inactifs refusées, organisation/kid inconnus refusés. Les cas de clé avant première publication restent dans la preuve initiale immuable. |

La reprise finale réussit **40/40 contrôles**, puis **37/37 refus et vérifications complémentaires**, sans mocks de chaîne. Les rapports du 9 décembre (52/52 et 36/36) sont conservés. Le nombre diffère parce que les mêmes identités déjà admises sont reprises : aucun nouveau dossier ni nouvelle organisation n'est créé pour rejouer une première publication.

Les quatre nœuds, genesis, clés, certificats, comptes, kid, manifeste et historique sont conservés. Les démonstrations ajoutent les suspensions/réactivations prévues et remettent A/B actives. Le scan final et le contrôle des données sont enregistrés avec les preuves.

## Documentation et décisions restantes

- [Bilan de synchronisation et conflits](integration-2026-12-10.md).
- [Résultats structurés](integration-verification-2026-12-10.json).
- [Reprise réelle](besu-latest-journey-2026-12-10.json) et [refus complémentaires](besu-latest-refusals-2026-12-10.json).
- [Procédure de démarrage/démonstration/reprise](../../contracts/public-key-directory/integration.md).
- [D14, justification et coordinations](delivery.md).

D14 est techniquement validée par le demandeur ; la validation officielle d'équipe reste à obtenir. Maryam/Hiba doivent confirmer provenance Gateway et opérateurs habilités ; Aya conserve la migration explicite des métadonnées RSA ; Maryam traite séparément le certificat de développement sans Authority Key Identifier sous Python 3.14. La recette utilise Python 3.12 avec TLS et CA vérifiés. Le raccord US-021/US-020 et la séparation des modules restent à relire avec le propriétaire d'US-021.

La recette prouve le parcours par HTTP réel et sessions. Elle ne certifie pas une administration multi-machines ni une recette visuelle du navigateur connectée à Besu.

- [x] Dernier develop observé intégré et conflits résolus.
- [x] Matrices, contrats, suites et images validés.
- [x] Recette réelle reprise avec les données existantes.
- [ ] Validation officielle d'équipe de D14 et relecture des raccords.
- [ ] Autorisation de publication et de fusion dans develop.

Ce fichier prépare la description de PR ; aucune PR distante, aucun push ni force push n'est effectué.
