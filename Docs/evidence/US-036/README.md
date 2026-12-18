# US-036 / SCRUM-48 — rotation des clés

[Guide opérateur](../../key-rotation.md). Branche `SCRUM-75-security-and-key-lifecycle`, depuis `develop` `44f81ac` ; réalisation de la rotation avec les corrections de fondation suivies séparément SCRUM-75/77/74. Les changements ne modifient aucun secret ou service du laboratoire actif.

| Critère | Vérification |
|---|---|
| Nouvelle publication adressée à la clé renouvelée | Test `test_rotation_versioned_directory_selects_new_key_without_rewriting_old_envelope` : vrai stockage SQLite versionné, sélection du kid courant, enveloppes RSA-OAEP réelles |
| Ancienne enveloppe conservée et lisible | Même test : ancienne référence inchangée, ancien et nouveau paquets ouvrables avec le trousseau conservé ; le nouveau trousseau seul ne peut pas ouvrir l'ancienne enveloppe |
| Autre organisation / lecteur refusés | Tests HTTP `test_key_rotation.py` avec signatures d'échange et jetons de délégation ; refus avant modification |
| Rotation invalide sans corruption | Mauvais kid précédent, même clé renommée, kid réutilisé et PEM invalide refusés ; première déclaration, migration et réponses idempotentes anciennes conservées |

Les lectures du registre d'organisations et l'admission des tests HTTP sont des doubles ; les identités, signatures, contrôles de rôle, SQLite et cryptographie sont réels. Le test d'enveloppes associe la vraie persistance de l'annuaire et le mécanisme existant de chiffrement, sans prétendre un partage sur le Besu/MISP déployé. Relecture humaine en attente.

[Capture synthétique](rotation-confirmation.png) produite par [le parcours navigateur](../../../scripts/e2e_key_rotation_ui.mjs) : confirmation obligatoire, référence de clé précédente envoyée, affichage publié et lecteur sans action ; aucune erreur JavaScript. Aucun secret dans la capture.
