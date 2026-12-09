# Preuves US-019 : créer un événement local avec des IOC valides syntaxiquement

Ticket Jira SCRUM-29. Recette du 2026-12-09 sur la pile Docker locale (organisation A) reliée au MISP A réel (2.5.53).
Seules des données synthétiques ont été saisies ; aucun secret ne figure ci-dessous.

## Critères d'acceptation

| Critère | Preuve |
| --- | --- |
| 1. Un événement valide est créé dans le MISP de l'utilisateur et relu via le service CTI | Écran « Créer un événement local » avec un compte `contributor` : réponse 201, UUID `b2f07901-50d2-5e9e-8cd1-033c61d37ad7`. La fiche relue par `GET /api/v1/cti/events/{uuid}` montre les 3 attributs (domain, ip-dst, source), « Organisation seulement », non publié. `test_creation_locale_puis_relecture`. |
| 2. Un IOC invalide ou un champ obligatoire absent est signalé avant création partielle | Navigateur : l'IP `198.51.100.999` est signalée sur sa ligne, rien n'est envoyé. API réelle : titre vide + domaine `x` donnent 422 avec `/info` et `/attributes/0/value`. 14 formats invalides et 8 champs invalides testés : aucun appel MISP (`test_ioc_invalide_signale_avant_creation`, `test_champs_invalides_rien_n_est_cree`). |
| 3. Un lecteur ou une autre entreprise ne peut pas créer | `reader` et `coordinator` : 403 sans appel MISP ; jeton de B : refusé (`test_roles_refuses_sans_appel_misp`, `test_autre_organisation_refusee`). Le formulaire n'apparaît que pour `createEvent` dans la matrice des rôles. |
| 4. Création locale, pas de doublon à la resoumission | Diffusion `0` et `published: false` vérifiés dans le corps envoyé à MISP. MISP réel : même clé deux fois donne 201 puis 200 `replayed: true` avec le même UUID `76f7a175-ef57-5710-b571-0dee25982602` ; même clé et autre corps donne 409 `IDEMPOTENCY_CONFLICT`. Reprise après une erreur MISP : un seul événement (`test_reprise_apres_echec_misp`). |

## Commandes

```powershell
cd services/cti
$env:PYTHONPATH = "../../libs/ztc_auth;."
python -m pytest -q          # 186 tests, dont 55 pour US-019
cd ../../web
npm test                     # 33 tests, dont 7 pour US-019
python tools/contracts/validate.py   # 108/108
```

## Limites

- La validation est syntaxique ; elle n'atteste pas la malveillance d'un IOC (hors périmètre).
- Le verrou contre deux reprises simultanées est propre au processus du service CTI (un seul processus par organisation dans la pile actuelle).
- Pas d'ATT&CK ni de publication vers le consortium (US-034, EPIC-03).
