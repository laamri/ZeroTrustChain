# US-031 (SCRUM-42) — Récupérer, vérifier et prévisualiser un paquet reçu

## Livré
- `services/sharing/app/receptions.py` :
  - `POST /api/v1/sharing/receptions` (`startReception`, contributor/org_admin, `Idempotency-Key`) : preuve confirmée relue dans le registre (destinataire courant, version active, producteur = auteur) → point d'échange du producteur lu dans l'annuaire → paquet et enveloppe obtenus par **requêtes signées** (US-028) auprès de l'API d'échange (US-029) → `fetched` → **SHA-256 recalculé sur les octets reçus avant déchiffrement** = empreinte du registre → enveloppe adressée à notre organisation, clé déballée avec le trousseau local (`ENCRYPTION_PRIVATE_KEY_DIR`) → déchiffrement AES-GCM lié au contexte, clair canonique et conforme → `verified`.
  - `GET /api/v1/sharing/receptions/{import_id}` (`getReception`) et `GET .../preview` (nouvelle route `getReceptionPreview`) : **provenance**, **intégrité**, **restrictions**, **confiance annoncée** et **contenu** présentés séparément, avec la mention « intégrité vérifiée ≠ menace confirmée ». La copie locale est revérifiée à chaque prévisualisation.
  - Refus figé en `rejected` avec un code du contrat (`HASH_MISMATCH`, `DECRYPT_FAILED`, `FORMAT_INVALID`, `ACCESS_DENIED`, `ORG_NOT_ACTIVE`, `PACKAGE_UNAVAILABLE`), sans contenu ; copie supprimée. Producteur injoignable / registre illisible : 503, tâche reprise avec la même clé.
  - Seuls le paquet chiffré et l'enveloppe sont conservés (`DATA_DIR/receptions/<import_id>/`), jamais le clair.
- Annuaire : `request_signer()` (clé de signature des requêtes, legacy et provisionnée).
- Web : bouton « Récupérer et vérifier » dans la fiche du catalogue (contributor/org_admin), état, motif de refus, prévisualisation en sections distinctes ; `web/src/reception.js`.
- Contrats : description et 503 de `startReception`, route `getReceptionPreview`, `api-owners.md`, matrice (58 opérations).

## Tests — `services/sharing/tests/test_receptions.py` (28) ; l'API d'échange simulée **vérifie réellement** la signature des requêtes
| Critère | Tests |
|---|---|
| CA1 paquet correct → prévisualisation = snapshot de A | `test_paquet_correct_previsualise_le_snapshot_du_producteur`, `test_reprise_idempotente_et_conflit`, `test_clair_jamais_conserve_sur_disque` |
| CA2 octet altéré, autre paquet, mauvaise version | `test_octet_altere_refuse_avant_dechiffrement`, `test_autre_paquet_refuse`, `test_mauvaise_version_refusee` |
| CA3 enveloppe incompatible, contexte faux, format invalide | `test_enveloppe_d_une_autre_organisation`, `test_enveloppe_incompatible_avec_nos_cles`, `test_contexte_faux_refuse`, `test_format_invalide_refuse`, `test_enveloppe_illisible` |
| CA4 intégrité ≠ menace ; erreurs du producteur | note d'intégrité (CA1), `test_refus_du_producteur` (3), `test_producteur_injoignable_puis_reprise`, `test_producteur_erreur_interne_reportee`, `test_version_retiree`, `test_non_destinataire_ou_inconnue`, `test_registre_ou_annuaire_indisponible`, `test_copie_locale_alteree_bloque_la_previsualisation` |
| Rôles / validation | `test_lecteur_ne_lance_pas_mais_consulte`, `test_requete_invalide` (5), `test_cle_d_idempotence_obligatoire_et_reference_inconnue`, `test_import_automatique_s_arrete_a_verified` |
| Web | `web/tests/reception.test.mjs` (3) |

Résultats locaux (venv, hors Docker) : sharing 434 réussis, 1 ignoré ; tests du dépôt 46 ; web 64, build OK ; contrats 108/108.

## Limites
- **Unitaire uniquement** : registre, annuaire et producteur simulés (transport httpx). Pas d'échange réel entre deux conteneurs.
- `ENCRYPTION_PRIVATE_KEY_DIR` (clés RSA privées `<kid>.pem`) et `EXCHANGE_CA_FILE` sont à provisionner par l'opérateur ; non montés dans `compose.yaml` (aucune clé privée dans le dépôt). Le point d'échange doit être en `https://` (TLS : US-048).
- La réception est synchrone dans la requête (202 renvoyé avec l'état final ou une erreur reprise par la même clé).
- `auto_import` est accepté mais l'import MISP relève d'US-032.
