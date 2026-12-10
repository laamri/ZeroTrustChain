# US-030 (SCRUM-41) — Consulter un catalogue de publications accessibles à son entreprise

## Livré
- **Service blockchain** — `GET /internal/chain/index/publications?recipient=` (`listIndexedPublications`, `service:sharing` seulement) : références candidates lues dans l'index US-027 (versions où l'organisation figure dans la liste publiée ou dans une mise à jour de destinataires), plus récentes d'abord, avec l'état de l'index (`degraded`, `checkpoint`). Index absent ou illisible : `CHAIN_UNREACHABLE`.
- **Service de partage** — `services/sharing/app/catalog.py` :
  - `GET /api/v1/sharing/catalog` (`listCatalog`, reader/contributor/org_admin) : filtres `producer`, `status`, pagination `limit` (1–50) / `cursor`. L'organisation est celle du **jeton** (jamais un paramètre). Chaque candidat est **relu dans le registre** (`getProof`) et n'est rendu que si l'organisation est destinataire **courante** et n'en est pas l'auteur. Au plus 200 lectures de preuves par page.
  - `GET /api/v1/sharing/catalog/{publication_id}/versions/{version}` (`getCatalogEntry`, nouveau) : fiche relue dans le registre ; 404 identique à une référence inconnue si l'organisation n'est pas destinataire ; nom du producteur depuis l'annuaire (`producer.available = false` s'il est injoignable).
  - Aucune donnée servie depuis un cache (`Cache-Control: no-store`) ; une version dont les droits sont illisibles est **masquée** et la réponse porte `degraded: true` ; registre totalement illisible : 503.
- **Web** — panneau « Catalogue des publications reçues » : liste (référence, producteur, version, date de confirmation, statut), filtres producteur/statut, pages précédente/suivante, avertissement d'état dégradé, fiche (empreinte, preuve, producteur). Module `web/src/catalog.js`.
- **Contrats** — `blockchain.openapi.yaml` (nouvelle route interne), `sharing.openapi.yaml` (paramètres, `next_cursor`, `degraded`, route de fiche), `api-owners.md`, matrice des rôles régénérée (57 opérations).

## Registre visible aux nœuds et catalogue applicatif (CA2)
Le catalogue est un **filtrage applicatif** : C ne voit pas la publication dans son catalogue ni sa fiche. Mais les métadonnées on-chain (références, auteur, empreinte, liste des destinataires) restent lisibles par tout opérateur de nœud du réseau permissionné. Ce ticket ne promet pas leur confidentialité (hors périmètre) ; aucun contenu CTI n'est on-chain et le contenu n'est servi que par l'API d'échange autorisée (US-029).

## Tests
| Critère | Tests |
|---|---|
| CA1 B trouve une publication active et ouvre sa fiche | `test_destinataire_trouve_une_publication_active_et_ouvre_sa_fiche` (3 rôles) |
| CA2 C ne voit pas ; distinction documentée | `test_non_destinataire_ne_voit_ni_liste_ni_fiche`, `test_documentation_distingue_registre_et_catalogue` |
| CA3 filtres et pagination sans élargissement | `test_filtres_et_pagination_restent_dans_mes_droits`, `test_organisation_non_modifiable_par_parametre`, `test_parametres_invalides` (7), `test_lectures_de_preuves_bornees` |
| CA4 perte de référence de droits, pas de cache | `test_destinataire_retire_disparait_sans_cache`, `test_droits_illisibles_masquent_la_version`, `test_registre_ou_index_indisponible`, `test_index_en_retard_signale`, `test_version_absente_du_registre_ignoree` |
| Producteur / erreurs | `test_producteur_indisponible_dans_l_annuaire`, `test_reference_invalide` (4), `test_sans_jeton_refuse`, `test_lecteur_index_du_registre` |
| Index (blockchain) | `test_candidats_pour_un_destinataire`, `test_api_index_reserve_au_service_de_partage` |
| Web | `web/tests/catalog.test.mjs` (4) |

Résultats locaux (venv, hors Docker) : sharing 401 réussis (27 nouveaux), 1 ignoré ; blockchain 149 (2 nouveaux) ; ztc_auth 98 ; web 61 (4 nouveaux), build OK ; contrats 108/108.

## Limites
- **Testé uniquement en unitaire** : index et registre simulés côté partage, événements simulés côté index. Aucun parcours avec Besu ni deux organisations réelles.
- Le filtre `status` est appliqué après relecture des preuves : une page peut contenir moins de `limit` éléments ; le curseur reste valable.
- La liste des producteurs du filtre se construit à partir des éléments déjà affichés (le navigateur ne connaît pas d'autre producteur).
- `import_state` vaut toujours `null` : la réception et l'import sont hors périmètre (US-031+).
