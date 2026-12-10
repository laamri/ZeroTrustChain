# US-029 (SCRUM-40) — Servir uniquement le paquet d'une publication autorisée

## Livré
- `services/sharing/app/exchange.py` + routes de `exchange.openapi.yaml` (`x-roles: org:recipient`) :
  - `GET /exchange/v1/publications/{publication_id}/versions/{version}/package` : octets exacts du fichier CTI1, transmis en flux (morceaux de 64 Kio), en-têtes `Digest-SHA256` (empreinte du registre), `CTI-Share-Publication`, `CTI-Share-Version`, `CTI-Share-Proof-Tx`, `Cache-Control: no-store`.
  - `GET .../key-envelope` : **uniquement** l'enveloppe du demandeur (`package.schema.json#/properties/envelopes/items`).
- Authentification : `ztc_auth.exchange` (US-028) branché sur `/exchange/v1` — signature Ed25519, fraîcheur, nonce persistant (`DATA_DIR/exchange-nonces.sqlite3`), organisation demandeuse **active** dans le registre. Clés de signature lues dans l'annuaire du coordinateur (`DirectorySigningKeys`, cache 60 s). Statut et preuves lus via le service blockchain de l'organisation (`ChainReader`, jeton `service:sharing`, `CHAIN_URL`).
- Avant toute transmission (`ExchangeService.authorize`), relu **à chaque requête** dans le registre : preuve de la version, auteur = cette organisation (sinon `NOT_FOUND`), demandeur parmi les destinataires **courants** (sinon `ACCESS_DENIED`, sans métadonnée), version non retirée (sinon `PACKAGE_UNAVAILABLE` 410). Puis paquet stocké, confirmé, empreinte du stockage **et** recalculée sur les octets = registre (sinon `PACKAGE_UNAVAILABLE`).
- Registre ou annuaire illisible, preuve incohérente : `CHAIN_UNREACHABLE`, jamais de transmission par défaut.
- Journal `ztc.sharing.exchange` : route, demandeur, publication, version (tronqués) et résultat ; jamais de contenu, de clé ni d'empreinte.
- `ztc_auth` : codes `PACKAGE_UNAVAILABLE` (410) et `PRODUCER_UNAVAILABLE` (503) du contrat ; `install_service_authz(..., delegated_prefixes=("/exchange/v1",))` laisse ce préfixe exact au middleware d'échange (les routes utilisateur restent protégées par le jeton de la passerelle).

## Tests — `services/sharing/tests/test_exchange.py` (26) et `libs/ztc_auth/tests/test_ztc_auth_exchange.py` (+1)
| Critère | Tests |
|---|---|
| CA1 B reçoit paquet exact + son enveloppe, hash, version, preuve | `test_b_recoit_le_paquet_exact_et_sa_seule_enveloppe` (B déchiffre le contenu publié par A), `test_paquet_transmis_en_flux_par_morceaux` |
| CA2 C ne reçoit ni fichier, ni enveloppe, ni métadonnée | `test_c_non_destinataire_ne_recoit_rien` (ni empreinte, ni destinataires, ni transaction dans la réponse ; journal sans contenu), `test_publication_inconnue_ou_d_une_autre_organisation` |
| CA3 retrait, suspension, droits illisibles | `test_version_retiree_bloque_la_transmission`, `test_destinataire_retire_depuis_la_publication`, `test_organisation_suspendue`, `test_registre_illisible_bloque`, `test_preuve_illisible_apres_authentification`, `test_annuaire_injoignable` |
| CA4 fichier manquant, URL directe | `test_fichier_manquant_signale_indisponible`, `test_paquet_non_confirme_ou_empreinte_differente`, `test_url_directe_sans_controle` (5 URL), `test_requete_non_signee_ou_rejouee`, `test_jeton_utilisateur_ne_donne_pas_acces`, `test_cle_de_signature_inconnue_ou_revoquee` |
| Adaptateurs | `test_cle_de_signature_mise_en_cache`, `test_lecteur_du_registre`, `test_lecteur_du_registre_refuse_par_defaut` (3) |

Résultats locaux (venv, hors Docker) : sharing 369 réussis, 1 ignoré ; ztc_auth 98 ; admin 105 ; gateway 110 ; blockchain 142 ; contrats 108/108.

## Limites
- **Testé uniquement en unitaire** : paquet, enveloppes et stockage réels ; registre (Besu), annuaire du coordinateur et service blockchain **simulés**. Aucun échange de bout en bout entre deux organisations.
- **TLS (US-048) non livré** : le contrat exige TLS ; ces routes reposent sur la signature des requêtes et doivent être exposées derrière le TLS d'US-048. Aucun port d'échange n'est publié dans `compose.yaml` par ce ticket.
- Côté consommateur (téléchargement, vérification, déchiffrement par B), catalogue local et suppression des copies reçues : hors périmètre (US-030 et suivantes).
- Une clé de signature révoquée dans l'annuaire reste acceptée au plus 60 s (cache).
