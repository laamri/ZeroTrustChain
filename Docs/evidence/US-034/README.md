# Preuves US-034 : documenter les observations et le contexte ATT&CK d'un événement

Ticket Jira SCRUM-39. Recette du 2026-12-09 sur la pile Docker locale (organisation A) reliée au MISP A réel (2.5.53), sur l'événement synthétique `b2f07901-50d2-5e9e-8cd1-033c61d37ad7` créé pour US-019. Aucune donnée réelle ni secret ci-dessous.

## Critères d'acceptation

| Critère | Preuve |
| --- | --- |
| 1. Une observation et sa justification sont retrouvées dans le MISP local et la fiche | Formulaire « Enrichir l'événement » puis relecture de la fiche : 4 observations, confiance modérée avec sa justification, 2 techniques, 1 référence, tous stockés comme attributs MISP `ztc:*` non détectables. `test_enrichissement_relu_dans_la_fiche`. |
| 2. Une technique appartient au jeu ATT&CK référencé, justification obligatoire | MISP réel : `T9999` donne 422 « technique absente du jeu mitre-attack-enterprise v15.1 r1 ». Navigateur : technique choisie sans justification, alors « Justification obligatoire » et rien n'est envoyé. La fiche affiche `mitre-attack-enterprise@15.1r1` pour chaque technique. |
| 3. Une confiance absente ou insuffisante n'est pas présentée comme une certitude | Sans confiance : « Confiance non évaluée : à considérer comme non confirmé. » ; faible : « hypothèse à confirmer » ; sinon : « jugement de l'analyste, pas une certitude ». `test_confiance_absente_non_presentee_comme_certaine`, tests web. |
| 4. Un utilisateur non habilité ne modifie ni données de B ni restrictions | `reader` et `coordinator` : 403 ; jeton de B : refusé ; événement créé par une autre organisation : 403 `ACCESS_DENIED` et `editable: false` ; champs `distribution` et `tlp` refusés en 422. La diffusion de l'événement reste `0` après enrichissement (vérifié sur MISP réel). |

Idempotence sur le MISP réel : même clé, premier appel 201 (3 ajouts), puis 200 `replayed: true` sans ajout ; même clé avec un autre corps : 409 `IDEMPOTENCY_CONFLICT` ; même contenu avec une nouvelle clé : 200, 0 ajout.

## Commandes

```powershell
cd services/cti
$env:PYTHONPATH = "../../libs/ztc_auth;."
python -m pytest -q          # 221 tests, dont 25 pour US-034
cd ../../web
npm test                     # 38 tests, dont 5 pour US-034
python tools/contracts/validate.py   # 108/108
```

## Limites et anomalies hors périmètre

- Le jeu ATT&CK est un sous-ensemble figé de 48 techniques d'Enterprise v15.1 ; l'étendre crée une nouvelle révision du fichier.
- La règle « éditable » repose sur `Orgc` = `Org` dans MISP : un événement local dont le créateur affiché diffère n'est pas enrichissable.
- Anomalie relevée (autre périmètre, à suivre dans un ticket lié) : le point d'entrée Nginx (`infra/gateway/nginx.conf`) remplace toute réponse 502 ou 503 de la passerelle par un 500 `INTERNAL` générique, ce qui masque `MISP_UNREACHABLE` et `MISP_INVALID_RESPONSE` au navigateur (US-010 et US-018 aussi).
- Un événement synthétique de recette contient une observation « sonde US-034 » ajoutée lors du diagnostic de performance.
