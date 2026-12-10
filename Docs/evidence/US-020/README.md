# US-020 — Annuaire authentifié des clés publiques de chiffrement (SCRUM-27) : fin du périmètre

Date : 2026-12-10 · branche `SCRUM-27-us-020-annuaire-ecran`.

La déclaration et la lecture immuable d'une clé (`POST`/`GET …/encryption-keys`) ainsi que `getDirectoryEntry` (US-021) étaient déjà sur `develop` (PR #18, #29). Cette branche livre ce qui manquait au ticket : **la lecture de l'annuaire par les membres (`listDirectory`)** et **l'écran admin de déclaration**, avec le chemin authentifié qui le relie au coordinateur.

## Ce qui est livré

| Élément | Où |
|---|---|
| `GET /api/v1/directory/organizations` (`listDirectory`, déjà au contrat v1) | `services/admin/app/directory/service.py` `listing()`, `store.py` `org_ids()`, route dans `main.py` |
| Annuaire vérifié pour les membres de l'organisation | `GET /api/v1/sharing/directory` (`listSharingDirectory`) — `services/sharing/app/directory.py` `listing()` |
| État de la clé locale et de sa publication | `GET /api/v1/sharing/encryption-key` (`getOwnEncryptionKey`, org_admin) |
| Publication par l'administrateur | `POST /api/v1/sharing/encryption-key` (`declareOwnEncryptionKey`, org_admin) |
| Jeton de délégation `aud=ztc:admin` | `services/gateway/app/main.py` : en-tête `X-ZTC-Admin-Delegation`, posé **uniquement** pour `declareOwnEncryptionKey`, jamais repris du client |
| Écran « Clé de chiffrement de l'organisation » + « Annuaire des destinataires » | `web/src/encryptionKey.js`, `EncryptionKeyPanel` / `DirectoryPanel` dans `web/src/main.jsx` |
| Contrat | `sharing.openapi.yaml` (3 opérations), `api-owners.md`, matrice des rôles régénérée (52 opérations) ; `validate.py` 108/108 |
| Documentation | `services/sharing/README.md` (routes, variables `ENCRYPTION_KID`, `ENCRYPTION_PUBLIC_KEY_FILE`), `Docs/contracts/public-key-directory/README.md` (statut) |

## Chemin de la publication

Navigateur (session org_admin) → passerelle (matrice : org_admin ; jeton `aud=ztc:sharing` + jeton `aud=ztc:admin` pour le même utilisateur) → sharing (matrice : org_admin ; construit la déclaration **à partir de la clé publique provisionnée**, jamais d'une clé envoyée par le navigateur ; signe en Ed25519 selon ADR-001 D8) → annuaire du coordinateur (contrôles existants : signature, nonce, statut on-chain, compte admis, jeton de passerelle approuvé à l'admission, rôle org_admin, égalité avec la clé candidate approuvée).

## Critères d'acceptation

| Critère | Preuve |
|---|---|
| 1. Une organisation active déclare une clé valide, association vérifiable | `test_parcours_admin` (sharing), `test_publication_signee_et_deleguee` (corps, signature et délégation vérifiés), tests admin existants (`test_valid_declaration_and_authenticated_cross_org_read`) |
| 2. Un autre compte ne peut remplacer la clé ni déclarer au nom de B | la déclaration vise toujours `ORG_ID` du service ; tests admin existants (ACCESS_DENIED, CONFLICT) ; `test_cle_reservee_a_l_admin`, `test_publication_de_cle_refusee_aux_non_admins` ; l'écran n'offre la publication qu'une fois |
| 3. Lecture cohérente clé/empreinte/version sans donnée privée | `test_entrees_conformes_et_ordonnees` (schéma `organization.schema.json`), `test_liste_filtree_sans_pem`, `test_cle_locale_non_conforme` (clé privée refusée comme fichier source) |
| 4. Membre inactif, clé invalide ou organisation inconnue refusés | `test_appelant_suspendu_refuse`, `test_organisation_suspendue_ou_compte_divergent_exclus`, `test_organisation_plus_admise_exclue`, `test_liste_filtree_sans_pem` (entrée suspendue/mal formée écartée), tests admin existants |

Refus et pannes : `test_registre_injoignable_echec_ferme` et `test_panne_de_registre_sur_une_entree_non_masquee` (jamais de liste partielle présentée comme complète), `test_non_signee_ou_rejouee`, `test_refus_relayes`, `test_annuaire_indisponible`.

## Tests (2026-12-10, hors Docker : Docker Desktop n'était pas démarré)

| Suite | Résultat |
|---|---|
| admin (`python scripts/admin_service.py test`) | 101 réussis (9 nouveaux : `test_directory_list.py`) |
| sharing (`pytest`) | 281 réussis, 1 ignoré (24 nouveaux : `test_directory_keys.py`) |
| passerelle (`pytest`) | 106 réussis (2 nouveaux) |
| web (`npm test`, `npm run build`) | 49 réussis (5 nouveaux) ; build OK |
| contrats (`validate.py`, `tests/contracts`, `tests/directory_contract`) | 108/108 ; 2 ; 25 |

Les nouveaux tests sharing ne lisent aucun fichier hors du dossier du service (même convention que `test_drafts.py`), pour tourner dans l'image comme en CI.

## Limites (honnêtes)

- **Pas de recette de bout en bout** : ni Besu, ni admission réelle, ni annuaire du coordinateur joignable depuis la pile de développement. Tout le chemin est testé par morceaux avec des doubles (registre, admission, transport HTTP simulé). Sans `DIRECTORY_URL` et `ENCRYPTION_*`, l'écran affiche « Annuaire des clés … non configuré » (503).
- La clé publique de passerelle utilisée par le coordinateur pour vérifier la délégation doit être celle approuvée à l'admission (`gateway_service_token_public_key`) : son approbation reste à raccorder avec le propriétaire de l'admission (déjà signalé dans le contrat).
- Aucun code d'erreur dédié « annuaire indisponible » n'existe dans `error.schema.json` v1 : 503 `CHAIN_UNREACHABLE` est utilisé, avec un `detail` explicite.
- Hors périmètre : rotation (US-036), sélection des destinataires du brouillon depuis l'annuaire (le formulaire US-021 garde la saisie par `org_id`).

## À vérifier en local

1. Renseigner dans `config/org-a.env` : `DIRECTORY_URL`, `DIRECTORY_COORDINATOR_ORG_ID`, `REQUEST_SIGNING_KID`, `REQUEST_SIGNING_KEY_FILE`, `CHAIN_ID`, `ENCRYPTION_KID`, `ENCRYPTION_PUBLIC_KEY_FILE` (clé publique exportée par `tools.secrets.cli export-public`).
2. `docker compose build sharing-org-a gateway-org-a web` puis se connecter en org_admin sur `org-a.localhost` : vérifier l'empreinte affichée, publier, puis voir l'entrée « (vous) » dans l'annuaire.
3. Se connecter en lecteur : l'annuaire est visible, l'écran de clé ne l'est pas.
