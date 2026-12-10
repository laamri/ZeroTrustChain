# US-033 (SCRUM-44) — Premier parcours complet A → B avec refus pour C

## Livré
- `tests/e2e/first_share/run_first_share.py` (+ `README.md`) : scénario automatisé reproductible.
- `first-share-report.json` : rapport de l'exécution (commit, assertions, identifiants publics, aucun secret).

## Ce qui est réel / simulé
| Réel (code des services, en processus) | Simulé |
|---|---|
| applications CTI A et B (liste, filtrage, import MISP) ; sharing A, B, C (brouillon, chiffrement, enveloppes, stockage, publication, API d'échange, réception, vérification, import) | registre Besu (enregistre la commande `publish` de A : auteur, compte, empreinte, destinataires) |
| jetons de passerelle Ed25519, jetons d'appelant `service:sharing`, requêtes d'échange signées (nonce, chain_id) | annuaire du coordinateur (clés RSA de chiffrement et Ed25519 de signature générées à l'exécution) |
| AES-GCM, enveloppes RSA-OAEP, SHA-256 | MISP A et B (PyMISP remplacé par un faux en mémoire) |

## Résultat (22/22)
| Critère | Assertions |
|---|---|
| CA1 environnement connu, aucune base modifiée à la main | données temporaires créées par le script ; tout passe par les API |
| CA2 B importe la bonne version ; preuve = paquet et compte de A | auteur/compte de A, empreinte = paquet stocké = empreinte recalculée par B, MISP B étiqueté publication/version/source/empreinte, diffusion locale, second import sans doublon |
| CA3 C ne reçoit ni paquet ni enveloppe ; MISP inchangé | réception C : 404 ; API d'échange de A : 403 pour `package` et `key-envelope` (requêtes signées par C) ; aucun fichier de réception chez C ; aucun MISP supplémentaire |
| CA4 rapport : versions, assertions, identifiants, sans donnée privée | `first-share-report.json` (commit, Python, publication, version, empreinte, transaction simulée, événement MISP B) ; contrôle anti-fuite |

## Limites — critère « composants réels » partiellement couvert
- **Pas d'exécution sur l'environnement Docker réel** : Besu QBFT, MISP et la passerelle ne sont pas disponibles ici, et US-048 (TLS, règles réseau), dépendance déclarée de ce ticket, n'est pas livrée.
- La transaction est simulée (pas de bloc Besu réel) ; le compte de A est une valeur fixe du scénario.
- Le scénario n'est pas lancé par la CI (dépendances CTI + sharing dans un même interpréteur).
