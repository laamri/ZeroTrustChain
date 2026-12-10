# US-023 (SCRUM-32) — Protéger la clé du paquet pour les destinataires autorisés

## Livré
- `services/sharing/app/envelopes.py` :
  - `wrap_for_draft` : une enveloppe RSA-OAEP-256 (RSA 3072, SHA-256/MGF1-SHA-256) par destinataire du brouillon **et une pour le producteur** ; label OAEP `CTI-SHARE/v1|key|<publication_id>|<version>|<org_id>` (ADR-001 D6, `packet-format.md` §4).
  - Refus avant tout enveloppement (rien n'est rendu) : clé qui n'est pas une `VerifiedKey` de l'annuaire, empreinte DER/SPKI différente, clé non RSA 3072, clé d'une autre organisation, destinataire absent du brouillon, destinataire du brouillon sans clé vérifiée, liste vide/dupliquée, producteur destinataire.
  - `Envelope` : `org_id`, `kid` (version de clé publique), `alg`, `wrapped_key` (384 octets), liée à `publication_id`/`version` ; `manifest_entry()` suit `package.schema.json`.
  - `KeyRing` : clés privées de l'organisation par `kid` (`<kid>.pem`), anciennes versions conservées ; `unwrap` rend la clé ou `DECRYPT_FAILED` avec un message unique, sans clé partielle.
  - `store_sealed` / `load_envelope` : stockage du paquet et des enveloppes avec leur `kid` ; lecture de **sa seule** enveloppe.
- `services/sharing/app/directory.py` : `VerifiedKey.public_key` (clé dont l'empreinte a été recoupée), hors comparaison et hors `repr`.
- `services/sharing/app/storage.py` : paramètre optionnel `envelope_kids` de `put` (persisté dans `meta.json`, inclus dans la comparaison de reprise) et `get_envelope_ref`. Les appels existants (US-024) sont inchangés.

## Critères d'acceptation → tests (`services/sharing/tests/test_envelopes.py`, 32 tests)
| Critère | Tests |
|---|---|
| 1. B retrouve la clé, C non | `test_b_retrouve_la_cle_et_ouvre_le_paquet`, `test_c_ne_peut_rien_avec_ses_propres_secrets` (y compris C se faisant passer pour B) |
| 2. Mauvaise organisation / version de clé / enveloppe altérée refusées sans clé partielle | `test_mauvaise_organisation_refusee`, `test_mauvaise_version_de_cle_refusee`, `test_enveloppe_alteree_refusee_sans_cle_partielle` (3 positions), `test_enveloppe_recopiee_vers_une_autre_publication_ou_version_refusee`, `test_messages_ne_contiennent_pas_la_cle` |
| 3. Le producteur retrouve la clé sans clé AES en clair persistée | `test_producteur_recupere_la_cle_depuis_le_stockage` (vérifie aussi l'absence des octets de la clé sur disque) |
| 4. Clé non authentifiée ou destinataire absent du brouillon → pas d'enveloppe | `test_cle_non_issue_de_l_annuaire_refusee`, `test_cle_dont_l_empreinte_ne_correspond_pas_refusee`, `test_cle_sans_materiel_public_refusee`, `test_cle_rsa_2048_refusee`, `test_cle_d_une_autre_organisation_refusee`, `test_destinataire_absent_du_brouillon_refuse`, `test_destinataire_du_brouillon_sans_cle_refuse_tout` |
| Anciennes versions de clés | `test_ancienne_enveloppe_reste_lisible_apres_renouvellement`, `test_trousseau_charge_depuis_un_dossier` |
| Conformité au contrat | `test_label_conforme_au_contrat`, `test_vecteurs_du_contrat_b_ouvre_c_refuse` (vecteurs `packet-v1.json` ; ignoré dans l'image, faute de dépôt) |

Les clés RSA des tests sont générées en mémoire : aucune clé privée n'est ajoutée au service.

## Résultats
- sharing : voir le rapport de nuit (`Docs/evidence/overnight-2026-12-10.md`).

## Limites
- Les clés privées de chiffrement ne sont pas encore montées dans les conteneurs (`KeyRing.from_directory` attend un dossier de `<kid>.pem` fourni par les secrets locaux, US-005) ; aucun appel HTTP n'utilise encore ce module : il sera branché par la publication (US-026).
- Pas de recoupement du statut on-chain ici (US-025/026) ; la rotation de l'annuaire relève de US-036.
