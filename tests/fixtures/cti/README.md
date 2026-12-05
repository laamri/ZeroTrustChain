# Corpus CTI synthétique de référence A, B, C (SCRUM-17 / US-004)

Données de démonstration **entièrement fictives** pour tester les parcours de la plateforme avec
des résultats attendus reproductibles.

- Domaines en `.example` (réservés, RFC 2606)
- IP des plages de documentation : `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737), `2001:db8::/32` (RFC 3849)
- Empreintes calculées sur des **chaînes de texte inoffensives** (aucun fichier, aucun malware)
- Chaque événement porte le tag `zerotrustchain:synthetic="true"` et un `info` préfixé par `[SYNTHÉTIQUE ZTC]`

## Organisations

| Code | Nom | Rôle |
|---|---|---|
| A | ZTC-SYNTH-ORG-A | productrice de tous les événements |
| B | ZTC-SYNTH-ORG-B | destinataire autorisée (sauf TLP:RED) |
| C | ZTC-SYNTH-ORG-C | refusée : ne doit recevoir aucun événement |

## Contenu

`valid/` contient 12 événements MISP chargeables (UUID fixes) :

| Id | Scénario | Résultat attendu | TLP | Autorisés / refusés |
|---|---|---|---|---|
| evt-001 | phishing : domaine, URL, IP avec first/last_seen | accepte | green | B / C |
| evt-002 | serveur C2 : IP + domaine | accepte | amber | B / C |
| evt-003 | pièce jointe V1 (IP erronée) | remplace → evt-012 | amber | B / C |
| evt-004 | attribut `domain\|ip` | accepte | green | B / C |
| evt-005 | MD5, SHA-1, SHA-256 | accepte | amber | B / C |
| evt-006 | IPv6 source | accepte | green | B / C |
| evt-007 | courriel expéditeur + objet | accepte | green | B / C |
| evt-008 | contexte seul (campagne, texte) | accepte | green | B / C |
| evt-009 | diffusion restreinte au producteur | accepte | **red** | — / B, C |
| evt-010 | indicateur volontairement faux | faux_positif | green | B / C |
| evt-011 | resoumission de evt-001 sous un autre UUID | doublon de evt-001 | green | B / C |
| evt-012 | correction V2 de evt-003 | correction | amber | B / C |

`invalid/` contient 8 exemples **jamais chargés**, chacun avec l'erreur attendue : `info`
absent, IP mal formée, SHA-256 tronqué, date impossible, tag synthétique absent, IP hors
documentation, domaine hors `.example`, événement sans attribut.

`manifest.json` est la référence : résultat attendu, restrictions (producteur, autorisés,
refusés), liens doublon / remplacement et erreur attendue de chaque fixture.

Dans MISP, les événements sont créés avec `distribution: 0` (votre organisation uniquement) et
non publiés : les restrictions A/B/C sont appliquées par la plateforme, pas par MISP.

## Commande seed-misp

```powershell
python scripts/seed_misp.py validate
```

Contrôle hors-ligne : chaque événement valide passe la validation, chaque invalide échoue avec
l'erreur prévue, les UUID sont uniques et chaque fichier figure au manifeste.

```powershell
$env:MISP_API_KEY = "<clé API de l'utilisateur MISP de test>"
python scripts/seed_misp.py seed --url https://localhost:8443 --insecure --dry-run
python scripts/seed_misp.py seed --url https://localhost:8443 --insecure
```

- La clé est lue dans `MISP_API_KEY`, jamais en argument ni à l'écran. `--insecure` sert
  uniquement pour le certificat auto-signé d'un MISP local.
- Avant d'ajouter un événement, le script le cherche par UUID (`/events/restSearch`) : s'il est
  déjà là, il est laissé **inchangé**. Un second chargement n'ajoute donc rien.
- Le script ne modifie ni ne supprime jamais d'événement. Si un UUID du corpus est occupé par un
  événement non synthétique, il le signale comme conflit (code de sortie 3) et n'y touche pas.
- Si le corpus est incohérent (`validate` en échec), rien n'est chargé.

Codes de sortie : 0 succès, 1 erreur (MISP, réseau ou corpus), 2 clé absente, 3 conflit d'UUID.

### MISP de test local (infra/misp/misp-a)

Deux points à connaître sur une installation neuve :

1. **Certificat TLS obligatoire.** Avec `BASE_URL=https://…`, `misp-nginx` redémarre en boucle
   tant que `ssl/cert.pem` et `ssl/key.pem` n'existent pas. Certificat auto-signé de test
   (le dossier `ssl/` est ignoré par git) :

   ```powershell
   cd infra/misp/misp-a
   docker run --rm -v "${PWD}\ssl:/out" alpine/openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout /out/key.pem -out /out/cert.pem
   docker run --rm --entrypoint sh -v "${PWD}\ssl:/out" alpine/openssl -c "chgrp 101 /out/*.pem && chmod 640 /out/key.pem && chmod 644 /out/cert.pem"
   ```

   La seconde commande rend la clé lisible par l'utilisateur nginx (uid 101).

2. **Premier démarrage long (~30 min sous Docker Desktop Windows).** `misp-core` charge galaxies,
   taxonomies, warninglists et modèles d'objets dans des dossiers montés depuis Windows, ce qui
   est lent. PHP-FPM ne démarre qu'à la fin : le conteneur apparaît `unhealthy` et
   `docker compose up -d` abandonne le démarrage de nginx. Ce n'est pas une panne : attendre
   que `docker inspect -f '{{.State.Health.Status}}' misp-a-misp-core-1` affiche `healthy`,
   puis relancer `docker compose up -d`.

### Vérification réalisée le 2 décembre 2026

Sur MISP 2.5.53 local (`https://localhost:8443`) : premier `seed` → 12 ajoutés ; second `seed`
→ 0 ajouté, 12 déjà présents. MISP contient alors exactement 12 événements, tous avec le tag
synthétique et le TLP attendu, et 27 attributs (identique aux fixtures). Aucun exemple de
`invalid/` n'a été chargé.

## Tests

```powershell
python -m unittest discover -s tests -t .
```

`tests/cti/test_corpus_et_seed.py` vérifie le corpus et le chargement contre un faux serveur
MISP : 12 ajouts puis 0 au second passage, invalides jamais chargés, événements existants
préservés, clé erronée refusée, simulation sans écriture.
