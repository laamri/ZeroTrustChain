# US-032 (SCRUM-43) — Importer dans MISP un renseignement reçu et vérifié

S'appuie sur US-031 (branche `SCRUM-42-us-031-reception`, PR empilée).

## Livré
- **CTI** `POST /internal/cti/misp-imports` (`writeMispImport`, `service:sharing` seul) — `services/cti/app/imports.py` :
  - événement local à **UUID déterminé** par (organisation locale, producteur, publication, version) : une seconde demande ou une reprise après panne retrouve l'événement (`already_imported: true`), jamais de doublon ;
  - snapshot autorisé conservé (info, date, niveau, analyse, étiquettes, attributs ; UUID d'attributs locaux, jamais ceux du producteur) ;
  - provenance en étiquettes `ztc:source-org`, `ztc:publication`, `ztc:version`, `ztc:ciphertext-sha256`, `ztc:source-tlp`, `ztc:source-misp-distribution`, `ztc:previous-event` ;
  - **diffusion locale par défaut** : événement `distribution 0`, attributs hérités (`5`), non publié.
- **Partage** `POST /api/v1/sharing/receptions/{import_id}/import` (`confirmImport`, contributor/org_admin, `Idempotency-Key`) :
  - seule une réception `verified` est importée (sinon 409, aucun appel CTI) ; le clair est reproduit depuis la copie vérifiée (revérifiée) et n'est jamais stocké ;
  - correspondance publication/version → événement MISP dans la tâche (`misp_event_uuid`, `previous_import_id`) ; une nouvelle version est liée à l'import précédent ;
  - panne CTI/MISP : 503, la tâche reste `verified`, nouvel essai sans doublon ;
  - `auto_import: true` (US-031) importe directement ; en cas d'échec la tâche reste `verified`.
- Web : bouton « Importer dans mon MISP » après prévisualisation, événement affiché ; `web/src/reception.js`.
- Contrats : descriptions, 503 de `confirmImport`, champ facultatif `ciphertext_sha256` de `writeMispImport`.

## Tests
| Critère | Tests |
|---|---|
| CA1 événement fidèle + références | CTI `test_import_fidele_et_provenance`, `test_nouvelle_version_evenement_distinct_lie` ; partage `test_import_fidele_avec_references`, `test_nouvelle_version_liee_a_la_precedente` |
| CA2 deux demandes → même événement | CTI `test_deux_demandes_un_seul_evenement` ; partage `test_deux_demandes_meme_evenement` |
| CA3 non vérifiée / rôle sans droit → aucune écriture | partage `test_non_verifiee_aucune_ecriture`, `test_role_sans_droit_aucune_ecriture` (2), `test_copie_alteree_aucune_ecriture`, `test_cle_d_idempotence_obligatoire` ; CTI `test_reserve_au_service_de_partage`, `test_requete_invalide_aucune_ecriture` (8) |
| CA4 panne → état récupérable, ni faux succès ni doublon | CTI `test_panne_d_ecriture_puis_reprise_sans_doublon` ; partage `test_panne_d_ecriture_recuperable_sans_doublon`, `test_cti_absent_reste_verifie`, `test_import_automatique_en_panne_reste_verifie` |
| Web | `web/tests/reception.test.mjs` (import) |

Résultats locaux (venv, hors Docker) : CTI 258 ; sharing 446 réussis, 1 ignoré ; web 65, build OK ; contrats 108/108.

## Limites
- **Unitaire uniquement** : MISP simulé (PyMISP remplacé par un faux qui refuse un UUID déjà présent) ; côté partage, CTI simulé. Pas d'import dans un vrai MISP (indisponible dans cet environnement).
- Les étiquettes `ztc:*` sont créées à la volée par MISP ; leur taxonomie n'est pas déclarée.
- Panne entre l'écriture MISP et la mise à jour de la tâche : la tâche reste `verified`, le nouvel essai renvoie `already_imported: true` et la complète (pas de doublon).
