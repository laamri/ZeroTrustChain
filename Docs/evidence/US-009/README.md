# Preuves US-009 — rôles et isolation entre organisations

Date : **4 et 5 décembre 2026**. Ticket : SCRUM-16. Branche : `SCRUM-16-us-009-roles`, créée depuis `SCRUM-15-us-008-login` (`bc9dc8e`). Environnement : Windows 11, Docker Compose, `docker compose up -d --build`.

Aucun mot de passe, jeton ou valeur de cookie ne figure dans ces preuves (rapports contrôlés contre les mots de passe de démonstration : 0 occurrence). Les comptes ont été créés par `python -m app.accounts seed-demo`.

## Ce qui a été livré

- **Matrice des rôles versionnée** : [role-matrix.v1.json](../../contracts/v1/role-matrix.v1.json) (v1.0.0, `default: deny`) et [role-matrix.md](../../contracts/v1/role-matrix.md), générées depuis les `x-roles` des contrats OpenAPI par `tools/contracts/gen_role_matrix.py` ; `validate.py` refuse toute dérive.
- **Middleware unique** [libs/ztc_auth](../../../libs/ztc_auth/README.md), copié dans les images au build (contexte Compose `ztc_auth`), sans duplication de code dans les services.
- **Passerelle** : valide la session, applique les rôles des routes `/api/v1/auth/*`, puis relaie `/api/v1/{cti,sharing,chain}/*` vers les services **de sa propre organisation** avec un jeton de service Ed25519 de 60 s. Cookie, `Authorization` et en-têtes non prévus du client sont retirés.
- **Services cti, sharing, blockchain** : vérifient eux-mêmes le jeton de service (signature, audience, émetteur, organisation) et le rôle selon la matrice.
- **Interface** : les actions affichées sont calculées depuis la même matrice ; les actions interdites ne sont pas affichées, le serveur refuse quand même.

## Critères d'acceptation

| Critère | Tests automatisés | Preuve sur la pile Compose | Verdict |
|---|---|---|---|
| 1. Un lecteur ne peut pas publier | `test_lecteur_consulte_mais_ne_publie_pas` (lib), `test_lecteur_consulte_mais_le_service_refuse_la_publication` (passerelle → sharing), `test_matrice_appliquee` (cti, sharing, blockchain), `le lecteur consulte mais ne voit pas la publication` (web) | e2e « lecteur : publication refusée par le service sharing » 403, « lecteur : création d'événement refusée par le service cti » 403 ; navigateur : `POST …/publish` → 403 `ROLE_FORBIDDEN` ; [capture lecteur](ecran-actions-lecteur-org-a.jpg) | Vérifié |
| 2. Un org_admin ne gère ni les utilisateurs ni le connecteur d'une autre organisation, même en changeant les identifiants | `test_admin_org_ne_gere_pas_un_utilisateur_d_une_autre_organisation`, `test_admin_org_ne_cree_pas_d_utilisateur_dans_une_autre_organisation`, `test_admin_org_ne_configure_pas_le_connecteur_d_une_autre_organisation`, `test_jeton_d_une_autre_organisation_refuse` (lib et 3 services), `test_admin_org_d_une_organisation_refuse_par_la_passerelle_d_une_autre`, `test_identite_du_service_ne_vient_jamais_du_client` | e2e « admin-org de org-a : utilisateurs de org-b refusés » 401, « services de org-b refusés » 401, « org_id/rôle injectés dans la requête ignorés » 403 | Vérifié |
| 3. Refus par défaut : sans session, rôle inconnu, route hors contrat | `test_route_protegee_sans_jeton_refusee`, `test_role_inconnu_refuse_par_defaut`, `test_route_non_declaree_dans_le_contrat_refusee`, `test_jeton_de_service_falsifie_refuse`, `test_cle_publique_absente_refus`, `test_sans_session_refuse_avant_tout_relais`, `test_apres_deconnexion_plus_aucun_relais`, `test_refus_par_defaut_obligatoire`, `rôle inconnu ou absent : aucune action` (web) | e2e « sans session : route protégée refusée » 401, « route hors contrat refusée » 404 | Vérifié |
| 4. Un seul middleware et une seule matrice, réutilisés par les services | `test_fichier_unique_charge_par_variable_d_environnement`, `chaque action affichée existe dans la matrice`, `visibilité = matrice pour chaque rôle et chaque action` (web) ; `validate.py` section 8 (matrice à jour) | Journaux : les 403 viennent de `sharing-org-a` et `cti-org-a`, pas de la passerelle | Vérifié |
| Actions interdites masquées dans l'interface | `authz.test.mjs` (6 tests) | [capture lecteur](ecran-actions-lecteur-org-a.jpg) : 3 consultations ; [capture admin](ecran-actions-admin-org-a.jpg) : 12 actions dont « Ajouter un collaborateur » et « Changer un rôle ou désactiver un compte » | Vérifié |

Actions affichées dans le navigateur (attribut `data-operation`) :

| Compte | Actions |
|---|---|
| `lecteur-a` (reader) | listEvents, listCatalog, getHistory |
| `admin-a` (org_admin) | listEvents, createEvent, listCatalog, createDraft, publishDraft, withdrawPublication, startReception, confirmImport, submitAssessment, getHistory, createUser, updateUserRole |

## Résultats

| Commande | Résultat |
|---|---|
| `python tools/contracts/validate.py` | 99/99 contrôles |
| tests de la passerelle et de `ztc_auth` dans l'image `gateway-org-a` | 109 réussis (62 passerelle + 47 bibliothèque) |
| tests cti / sharing / blockchain | 44 / 70 / 40 réussis |
| `npm test` (web) | 6 réussis |
| `python scripts/e2e_auth.py … --port 5173` | 10/10 (non-régression US-008) |
| `python scripts/e2e_roles.py --reader lecteur-a --contributor analyste-a --admin admin-a --port 5173` | 11/11 ([rapport](e2e-roles-front-2026-12-04.json)) |
| idem `--port 8080` (Nginx direct) | 11/11 ([rapport](e2e-roles-nginx-2026-12-04.json)) |

## Décisions

- **« Analyste » = `contributor`** : le ticket parle d'analyste, le contrat ne connaît que `coordinator`, `org_admin`, `contributor`, `reader`. Le compte de démonstration `analyste-a` a le rôle `contributor`. **À confirmer par le PO.**
- L'organisation et le rôle viennent uniquement de la session (passerelle) puis du jeton de service signé (services). Les champs `org_id`, `role`, l'en-tête `X-Org-Id` ou un `Authorization` envoyés par le client sont ignorés ou retirés.
- Le contrôle est fait **dans chaque service**, pas seulement à la passerelle : un service n'accepte qu'un jeton signé par la passerelle de sa propre organisation, pour son audience.
- Ordre des refus : route absente du contrat → 404 ; pas de jeton → 401 ; rôle inconnu ou non autorisé → 403.
- Les sondes de santé `/internal/*/health` restent publiques sur le réseau interne (docker healthcheck), bien que la matrice les marque `service:*`.
- Routes réservées aux seuls rôles de service (`service:*`) : refusées aux utilisateurs.

## Limites et points non couverts

- Les routes métier (catalogue, publication, événements…) ne sont pas encore livrées : une action **autorisée** répond 404 après le contrôle d'accès, une action **interdite** 403. Le contrôle est donc prouvé, pas le métier.
- `/api/v1/auth/users` (gestion des collaborateurs) est hors périmètre : la matrice la réserve à `org_admin` et le contrôle s'applique, mais la route répond 404.
- Les routes « connecteur » des tests sont des routes de démonstration : le contrat v1 ne définit pas encore de route de configuration du connecteur.
- Un jeton de service déjà émis reste valable au plus 60 s après une déconnexion (il n'est utilisé que pour la requête relayée en cours).
- Droits par publication (destinataires), invitation et adhésion : hors périmètre.
- Relecture par un autre membre : à faire.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
