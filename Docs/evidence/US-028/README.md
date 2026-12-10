# US-028 (SCRUM-36) — Authentifier une requête d'échange et empêcher son rejeu

## Écart avec le ticket (à valider en revue)
Le ticket demande une signature **EIP-191**. Le contrat figé `Docs/contracts/v1/crypto/request-signing.md` (ADR-001) impose **Ed25519** sur les en-têtes `CTI-Share-*`, avec des clés publiées dans l'annuaire (US-020) et distinctes des comptes Ethereum. L'implémentation suit l'ADR, qui fait foi ; les vecteurs du contrat sont reproduits à l'octet près.

## Livré — `libs/ztc_auth/ztc_auth/exchange.py` (réutilisable par tous les services)
- Client : `sign_headers(...)` (six en-têtes, nonce CSPRNG 16 octets, refus des cibles avec schéma/hôte ou multilignes).
- Serveur : `ExchangeAuthenticator.verify(...)`, ordre imposé par le contrat : forme → fraîcheur ±120 s (`CLOCK_SKEW`) → SHA-256 du corps → clé (org, kid) en vigueur dans l'annuaire → signature sur la chaîne **reconstruite** avec le `chain_id` et l'org_id du serveur (`SIGNATURE_INVALID`) → nonce (`REPLAY_DETECTED`, contrôlé **après** la signature) → statut **courant** dans le registre (`ORG_NOT_ACTIVE`).
- `NonceStore` : SQLite (WAL, `synchronous=FULL`, clé primaire org+nonce), rétention 600 s, survit au redémarrage ; la rétention doit couvrir deux fenêtres d'horloge.
- Annuaire ou registre injoignable → `CHAIN_UNREACHABLE` (refus).
- `install_exchange_auth(app)` protège `/exchange/v1/*` ; `current_exchange_caller(request)` donne l'organisation authentifiée. Les erreurs sont génériques et identiques qu'un paquet existe ou non.

## Tests — `libs/ztc_auth/tests/test_ztc_auth_exchange.py` (34 tests)
| Critère | Tests |
|---|---|
| CA1 requête fraîche attribuée à B, reçue par A | `test_requete_fraiche_attribuee_a_b`, `test_corps_post_signe`, `test_middleware_attribue_la_requete` |
| CA2 rejeu refusé, y compris après redémarrage | `test_rejeu_refuse`, `test_rejeu_refuse_apres_redemarrage`, `test_signature_invalide_ne_consomme_pas_le_nonce` |
| CA3 corps, cible, méthode, destinataire, chaîne | `test_corps_modifie`, `test_cible_modifiee`, `test_methode_modifiee`, `test_destinataire_different`, `test_autre_chaine`, `test_middleware_query_signee` |
| CA4 date périmée, membre suspendu, signature invalide, registre indisponible | `test_date_perimee`, `test_membre_suspendu`, `test_signature_par_une_autre_cle`, `test_registre_indisponible`, `test_annuaire_indisponible` |
| Vecteurs croisés | `test_vecteur_du_contrat_reproduit_et_verifie` (en-têtes du vecteur identiques + NEG-SIG-01..03) |

Résultats : `ztc_auth` local 97 réussis ; dans l'image du service blockchain 96 réussis, 1 ignoré (vecteurs du dépôt absents de l'image).

## Limites
- Les adaptateurs réels `SigningKeys` (annuaire US-020 du service admin) et `OrgStatus` (route `getOrgStatus` d'US-025, branche locale non fusionnée) restent à brancher dans le service de partage, avec les routes `/exchange/v1` (US-029/US-030).
- Pas de transport TLS dans ce ticket (hors périmètre).
