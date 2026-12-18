# Preuves US-008 — connexion et déconnexion d'une session locale

Date : **4 décembre 2026**. Ticket : SCRUM-15. Branche : `SCRUM-15-us-008-login`, créée depuis `develop` (`29df4b8`). Environnement : Windows 11, Docker 29.5.3, Compose 5.1.4, `docker compose up -d --build`.

Aucun mot de passe, jeton ou valeur de cookie ne figure dans ces preuves. Les comptes de démonstration ont été créés par `python -m app.accounts seed-demo` ; leurs mots de passe aléatoires ont été conservés hors du dépôt pour la durée de la vérification.

## Critères d'acceptation

| Critère Jira | Preuve automatisée (`services/gateway/tests`) | Preuve sur la pile Compose | Verdict |
|---|---|---|---|
| 1. Un utilisateur actif accède à son espace et voit son organisation courante | `test_connexion_reussie_ouvre_une_session_et_montre_l_organisation`, `test_jeton_borne_porte_utilisateur_organisation_role` | [e2e front](e2e-front-2026-12-04.json) « connexion réussie », « espace : session et organisation courante » ; [capture](ecran-espace-lecteur-org-a.jpg) | Vérifié |
| 2. Mot de passe erroné, utilisateur désactivé ou jeton expiré : refus sans divulguer de secret | `test_mot_de_passe_errone_refuse`, `test_utilisateur_inconnu_et_mauvais_mot_de_passe_indiscernables`, `test_utilisateur_desactive_refuse_meme_avec_le_bon_mot_de_passe`, `test_jeton_expire_refuse`, `test_session_expiree_cote_serveur_refusee_meme_si_le_jeton_semble_valide`, `test_jeton_falsifie_refuse[role, signature, alg-none, autre-cle, autre-org, audience]`, `test_session_d_une_organisation_refusee_par_une_autre` | e2e « mot de passe erroné refusé », « compte désactivé refusé », « session de org-a refusée par org-b » | Vérifié |
| 3. La déconnexion invalide la session côté serveur et bloque sa réutilisation | `test_deconnexion_revoque_la_session_et_bloque_sa_reutilisation`, `test_nouvelle_connexion_ferme_la_session_precedente_du_navigateur`, `test_desactivation_ferme_les_sessions_ouvertes` | e2e « déconnexion », « jeton réutilisé après déconnexion refusé » ; navigateur : retour à l'écran de connexion, session 401 | Vérifié |
| 4. Mots de passe absents des logs, réponses et stockage en clair ; essais limités | `test_aucun_mot_de_passe_dans_les_logs_reponses_ni_stockage`, `test_validation_ne_renvoie_jamais_la_valeur_saisie`, `test_store_refuse_un_hachage_non_argon2id`, `test_trop_d_essais_bloque_meme_le_bon_mot_de_passe`, `test_blocage_leve_apres_la_fenetre`, `test_limite_par_client_contre_le_balayage_d_identifiants` | Recherche des 8 mots de passe de démonstration dans `docker compose logs` : 0 occurrence | Vérifié |

Exigences complémentaires de la demande : cookie `__Host-cti_session` HttpOnly/Secure/SameSite=Strict (`test_cookie_host_httponly_secure_samesite_strict`, `test_le_cookie_n_est_jamais_envoye_hors_https`, e2e « cookie … ») ; initialisation contrôlée des comptes (`test_seed_demo_genere_des_mots_de_passe_aleatoires_sans_ecraser`, `test_coordinateur_seulement_sur_l_instance_de_gouvernance`, `test_fixture_demo_ne_contient_aucun_mot_de_passe`).

## Résultats

| Commande | Résultat |
|---|---|
| `docker compose run --rm --no-deps --entrypoint python gateway-org-a -m pytest -q -p no:cacheprovider` | 51 tests réussis |
| `python scripts/e2e_auth.py --org org-a --username analyste-a --disabled-username desactive-a --port 5173` | 10/10 ([rapport](e2e-front-2026-12-04.json)) |
| idem `--port 8080` (Nginx direct) | 10/10 ([rapport](e2e-nginx-2026-12-04.json)) |
| `python tools/contracts/validate.py` | 97/97 contrôles |

## Cookie en local (navigateur Chromium du poste)

Sur `http://org-a.localhost:5173`, après connexion de `lecteur-a` :

| Observation | Valeur |
|---|---|
| `window.isSecureContext` | `true` (`*.localhost` est un contexte sécurisé) |
| Cookie `Secure` accepté et renvoyé | oui : `GET /api/v1/auth/session` → 200 |
| `document.cookie` | vide : le cookie HttpOnly est invisible au JavaScript |
| `localStorage` / `sessionStorage` | vides : aucun jeton ni secret côté navigateur |
| Après « Se déconnecter » | écran de connexion, `GET /api/v1/auth/session` → 401 |

## Décisions et limites

- Une organisation = un nom d'hôte (`org-a.localhost`…), conforme au serveur du contrat `https://app.org-x.lab.local`. Les cookies `__Host-` étant liés à l'hôte, les sessions de A et B ne se mélangent pas.
- Le développement local reste en HTTP sur `*.localhost`, que les navigateurs traitent comme sécurisé. Tout déploiement hors poste exige HTTPS.
- Le limiteur par client voit l'adresse du conteneur `web` quand on passe par Vite : il compte alors tous les navigateurs locaux ensemble. Le limiteur par identifiant reste exact.
- Le verrouillage temporaire par identifiant permet à un tiers de bloquer un compte 15 minutes en se trompant volontairement ; c'est le compromis classique retenu ici.
- Contrat : ajout additif du code `RATE_LIMITED` (429), annoncé par la réponse 429 de `login` mais absent de l'énumération ; ajout facultatif de `username` et `org_name` à la réponse de session pour l'affichage ; documentation de `/internal/gateway/health`.
- Hors périmètre : routes `/api/v1/auth/users`, invitation, adhésion. Relecture par un autre membre : à faire.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
