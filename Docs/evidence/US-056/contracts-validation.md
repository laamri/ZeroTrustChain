# Rapport de validation des contrats CTI-SHARE v1

Généré par `python tools/contracts/validate.py` le 2026-12-18 11:50 UTC.

**Résultat : 117/117 contrôles réussis** — ✅ conforme


## 1. Schémas

| Contrôle | Résultat | Détail |
|---|---|---|
| assessment-plaintext.schema.json | ✅ |  |
| assessment-task.schema.json | ✅ |  |
| assessment.schema.json | ✅ |  |
| common.schema.json | ✅ |  |
| deployment-manifest.schema.json | ✅ |  |
| draft.schema.json | ✅ |  |
| error.schema.json | ✅ |  |
| filtered-event.schema.json | ✅ |  |
| import.schema.json | ✅ |  |
| operations.schema.json | ✅ |  |
| organization.schema.json | ✅ |  |
| package.schema.json | ✅ |  |
| plaintext.schema.json | ✅ |  |
| publication.schema.json | ✅ |  |
| request-signature.schema.json | ✅ |  |

## 2. Exemples valides

| Contrôle | Résultat | Détail |
|---|---|---|
| assessment-plaintext.json | ✅ | assessment-plaintext |
| assessment-task.json | ✅ | assessment-task |
| assessment.json | ✅ | assessment |
| deployment-manifest.json | ✅ | deployment-manifest |
| draft-available.json | ✅ | draft |
| draft-failed.json | ✅ | draft |
| draft-new.json | ✅ | draft |
| error.json | ✅ | error |
| filtered-event.json | ✅ | filtered-event |
| import-rejected.json | ✅ | import |
| import.json | ✅ | import |
| operations.json | ✅ | operations |
| organization-pending.json | ✅ | organization |
| organization.json | ✅ | organization |
| package.json | ✅ | package |
| plaintext.json | ✅ | plaintext |
| publication-v2-withdrawn.json | ✅ | publication |
| publication.json | ✅ | publication |
| request-signature.json | ✅ | request-signature |

## 2. Exemples invalides

| Contrôle | Résultat | Détail |
|---|---|---|
| assessment-confidence-out-of-range.json | ✅ | assessment refusé (1 erreur(s)) — La confiance est un entier entre 0 et 100. |
| assessment-justification-inline.json | ✅ | assessment refusé (1 erreur(s)) — La justification reste hors chaîne : seul son hash est accepté. |
| assessment-plaintext-empty.json | ✅ | assessment-plaintext refusé (1 erreur(s)) —  |
| assessment-task-false-confirmation.json | ✅ | assessment-task refusé (1 erreur(s)) —  |
| deployment-manifest-private-key.json | ✅ | deployment-manifest refusé (1 erreur(s)) — Un manifeste de déploiement est public : il ne doit contenir aucune clé privée (champ inconnu refusé). |
| draft-confirmed-without-block.json | ✅ | draft refusé (2 erreur(s)) — Un état confirmé/disponible exige une transaction confirmée (bloc + date). |
| draft-failed-without-reason.json | ✅ | draft refusé (1 erreur(s)) — Un échec doit conserver une raison exploitable. |
| draft-no-recipient.json | ✅ | draft refusé (1 erreur(s)) — Au moins un destinataire est requis. |
| error-leaks-secret.json | ✅ | error refusé (1 erreur(s)) — Champ libre non prévu (ex. stack trace) interdit. |
| error-unknown-code.json | ✅ | error refusé (1 erreur(s)) — Code d'erreur hors énumération. |
| filtered-event-bad-attack-id.json | ✅ | filtered-event refusé (1 erreur(s)) — Identifiant ATT&CK mal formé. |
| filtered-event-internal-field.json | ✅ | filtered-event refusé (1 erreur(s)) — Champ interne MISP (Org, sharing_group_id…) non retiré. |
| filtered-event-org-only.json | ✅ | filtered-event refusé (1 erreur(s)) — Distribution MISP 0 (organisation seule) ne peut pas être élargie. |
| filtered-event-tlp-red.json | ✅ | filtered-event refusé (1 erreur(s)) — TLP:RED ne peut pas être partagé par la plateforme. |
| import-imported-hash-mismatch.json | ✅ | import refusé (1 erreur(s)) — Impossible d'être importé si la vérification d'empreinte a échoué. |
| import-rejected-without-code.json | ✅ | import refusé (1 erreur(s)) — Un rejet doit porter un code. |
| operations-secret-inline.json | ✅ | operations refusé (1 erreur(s)) — Les diagnostics n'acceptent aucun champ de clé, jeton ou contenu CTI. api_key est une propriété interdite. |
| organization-active-without-account.json | ✅ | organization refusé (1 erreur(s)) — Une organisation active doit avoir un compte de publication lié. |
| organization-personal-data.json | ✅ | organization refusé (1 erreur(s)) — Donnée personnelle (contact) interdite dans l'annuaire : additionalProperties=false. |
| organization-weak-key.json | ✅ | organization refusé (1 erreur(s)) — Clé RSA 2048 refusée : modulus_bits doit valoir 3072. |
| package-cbc.json | ✅ | package refusé (1 erreur(s)) — Seul A256GCM est autorisé. |
| package-key-in-clear.json | ✅ | package refusé (1 erreur(s)) — Clé AES en clair interdite dans le manifeste. |
| package-no-producer-envelope.json | ✅ | package refusé (1 erreur(s)) — Il faut au moins l'enveloppe producteur + une enveloppe destinataire. |
| plaintext-missing-context.json | ✅ | plaintext refusé (1 erreur(s)) — Contexte producteur absent : il doit être lié au contenu. |
| publication-ioc-onchain.json | ✅ | publication refusé (1 erreur(s)) — Aucun IOC ni libellé on-chain. |
| publication-v1-with-previous.json | ✅ | publication refusé (1 erreur(s)) — Une version 1 n'a pas de version précédente. |
| publication-withdrawn-without-tx.json | ✅ | publication refusé (1 erreur(s)) — Un retrait doit référencer sa transaction. |
| request-signature-local-time.json | ✅ | request-signature refusé (1 erreur(s)) — Date en UTC obligatoire, sans fuseau local. |
| request-signature-no-nonce.json | ✅ | request-signature refusé (1 erreur(s)) — Nonce obligatoire (anti-rejeu). |

## 2. Exemples valides

| Contrôle | Résultat | Détail |
|---|---|---|
| couverture : chaque objet a un exemple valide | ✅ | tous couverts |

## 2. Exemples invalides

| Contrôle | Résultat | Détail |
|---|---|---|
| couverture : chaque objet a un exemple invalide | ✅ | tous couverts |

## 3. OpenAPI

| Contrôle | Résultat | Détail |
|---|---|---|
| admin.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| admin.openapi.yaml références | ✅ | 93 $ref résolues |
| blockchain.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| blockchain.openapi.yaml références | ✅ | 90 $ref résolues |
| cti.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| cti.openapi.yaml références | ✅ | 66 $ref résolues |
| exchange.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| exchange.openapi.yaml références | ✅ | 31 $ref résolues |
| gateway.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| gateway.openapi.yaml références | ✅ | 51 $ref résolues |
| sharing.openapi.yaml conforme OpenAPI 3.1 | ✅ |  |
| sharing.openapi.yaml références | ✅ | 292 $ref résolues |

## 4. Propriété des API

| Contrôle | Résultat | Détail |
|---|---|---|
| une route = un service ; un préfixe = un service | ✅ | 84 routes, 11 préfixes, propriétaire unique |
| api-owners.md = contrats (routes, rôles, préfixes) | ✅ | 84 routes et 11 préfixes documentés |
| api-owners.md : route manquante détectée | ✅ | refusé : ligne GET /internal/sharing/health retirée |
| api-owners.md : mauvais propriétaire détecté | ✅ | refusé : GET /internal/chain/health attribuée à sharing |
| api-owners.md : préfixe manquant détecté | ✅ | refusé : préfixe /internal/chain retiré |
| routes de santé : contrat commun ServiceHealth | ✅ | 4 routes, corps ServiceHealth, sans jeton |
| routes de santé : corps invalides refusés | ✅ | 20 corps invalides refusés |

## 5. Crypto — paquet

| Contrôle | Résultat | Détail |
|---|---|---|
| JCS du clair | ✅ | SHA-256 du clair identique |
| AAD canonique | ✅ | AAD identique |
| chiffrement reproductible (clé/nonce fixes) | ✅ | fichier CTI1 identique |
| empreinte du fichier exact | ✅ | ciphertext_sha256 identique |
| format : magic CTI1 + nonce 12 + tag 16 | ✅ | structure identique |

## 5. Crypto — enveloppes

| Contrôle | Résultat | Détail |
|---|---|---|
| déballage RSA-OAEP-256 pour A | ✅ | clé AES identique |
| déballage RSA-OAEP-256 pour B | ✅ | clé AES identique |

## 5. Crypto — paquet

| Contrôle | Résultat | Détail |
|---|---|---|
| déchiffrement + contexte lié | ✅ | clair identique |
| clair conforme à plaintext.schema.json | ✅ |  |

## 5. Crypto — négatifs

| Contrôle | Résultat | Détail |
|---|---|---|
| NEG-PKT-01 octet modifié → empreinte différente | ✅ | HASH_MISMATCH |
| NEG-PKT-01 octet modifié → tag GCM invalide | ✅ | rejeté (InvalidTag) |
| NEG-PKT-02 mauvaise version dans l'AAD | ✅ | rejeté (InvalidTag) |
| NEG-PKT-03 enveloppe de B avec le label de C | ✅ | rejeté (ValueError) |
| NEG-PKT-03b enveloppe de B ouverte avec la clé de C | ✅ | rejeté (ValueError) |
| NEG-PKT-04 aucune enveloppe pour C | ✅ | aucune |

## 5. Crypto — signature

| Contrôle | Résultat | Détail |
|---|---|---|
| chaîne canonique | ✅ | chaîne signée identique |
| Ed25519 déterministe | ✅ | signature identique |
| vérification avec la clé publique de B | ✅ | valide |

## 5. Crypto — négatifs

| Contrôle | Résultat | Détail |
|---|---|---|
| NEG-SIG-01 cible modifiée (version 2) | ✅ | rejeté (InvalidSignature) |
| NEG-SIG-02 destinataire modifié (C) | ✅ | rejeté (InvalidSignature) |
| NEG-SIG-03 chain_id d'un autre réseau | ✅ | rejeté (InvalidSignature) |
| NEG-SIG-04 signature par la clé de C en se présentant comme B | ✅ | rejeté (InvalidSignature) |
| NEG-SIG-05 requête rejouée avec le même nonce | ✅ | rejeté (PermissionError) |
| NEG-SIG-06 date décalée de +10 min | ✅ | rejeté (PermissionError) |

## 5. Crypto — signature

| Contrôle | Résultat | Détail |
|---|---|---|
| fraîcheur : date du vecteur acceptée à t0 | ✅ | acceptée |

## 6. Cohérence

| Contrôle | Résultat | Détail |
|---|---|---|
| package.json ↔ vecteur | ✅ | empreinte et taille identique |
| publication.json ↔ vecteur | ✅ | empreinte on-chain identique |
| import.json ↔ vecteur | ✅ | empreinte recalculée identique |
| request-signature.json ↔ vecteur | ✅ | signature identique |
| organization.json ↔ clé de test A | ✅ | empreinte de clé identique |

## 7. Secrets

| Contrôle | Résultat | Détail |
|---|---|---|
| aucune clé privée réelle ni clé API | ✅ | seules les fixtures TEST-ONLY-* contiennent une clé privée |

## 8. Matrice des rôles

| Contrôle | Résultat | Détail |
|---|---|---|
| role-matrix.v1.json = x-roles OpenAPI | ✅ | 84 opérations, version 1.0.0 |
| rôles connus et refus par défaut | ✅ | rôles = common.Role, refus par défaut |
