# US-048 — HTTPS vérifié et frontières réseau

Validation du 16 décembre 2026. [SCRUM-37](https://zerotrustchain.atlassian.net/browse/SCRUM-37),
branche `SCRUM-37-us-048-tls-network`, [PR #58](https://github.com/laamri/ZeroTrustChain/pull/58).
Implémentation `c6d255e`, basée sur `develop` `c4e4c0d` (US-046 intégrée).

## Critères et preuves

| Critère | Résultat observé |
|---|---|
| Navigateur et client d'échange en HTTPS avec confiance explicite | Chromium rend l'écran de connexion en **TLS 1.3**, après import de la CA publique dans son magasin NSS éphémère. Le vrai `ExchangeClient` signe et récupère le paquet synthétique A → B à travers Nginx, avec `EXCHANGE_CA_FILE`. |
| Certificat non approuvé/expiré : refus sans HTTP | Sans CA NSS, Chromium retourne `ERR_CERT_AUTHORITY_INVALID`. De vrais handshakes refusent un certificat expiré et un nom erroné. Le client signé refuse CA inconnue et certificat expiré avant toute requête HTTP au backend ; une redirection HTTP n'est pas suivie. Les origines HTTP ou malformées sont refusées avant signature. |
| Bases et stockage inaccessibles depuis frontend | **20 connexions TCP directes par IP refusées**, sur les interfaces privées des passerelles, Sharing, CTI, blockchain, MISP, DB, cache et RPC. Chaque fixture possède une sonde confirmant que son port écoute. Le stockage réel reste un volume Sharing non monté dans le frontal. |
| Pas de contournement TLS ni de secret versionné | CA privée chiffrée hors Git, jamais montée dans les applications ; confiance publique séparée, clés privées locales protégées. Santé admin en recette avec `ssl.create_default_context`. Le validateur de contrats et le scan de secrets passent **111/111 contrôles**. |

## Vérifications exécutées

- `python -m unittest discover -s tests/tls -v` : **7 tests réussis**. Inclut chiffrement et
  droits de CA, vrais handshakes, renouvellement conservant CA/clés, refus de mot de passe
  erroné, clé manquante et CA proche de l'expiration ; rendu fusionné des applications,
  des deux MISP et de Besu, y compris services optionnels.
- `python tests/tls/run_live.py` : **12 tests du vrai ExchangeClient réussis**, frontal
  Nginx réel, échange signé A → B, sondes réseau et Chromium avec/sans confiance réussis.
  Projet, réseaux, CA et backends synthétiques éphémères ; nettoyage vérifié en fin d'exécution.
- Suite Sharing, image reconstruite après intégration US-046, réseau `none`, données sous
  `/tmp` : **635 réussis, 3 ignorés**, un avertissement de dépréciation Starlette existant.
- `python -m unittest discover -s tests/infra -q` : **12 tests réussis**.
- `python tools/contracts/validate.py` : **111/111**, rapport versionné dans
  [contracts-validation.md](../../../reports/contracts-validation.md).

Extraits de la recette, sans clé, jeton ni donnée métier :

```text
12 passed
HTTPS UI/API, refus HTTP/CA/Host et 20 accès directs refusés : OK
Échange A → B signé via le frontal HTTPS et sa CA explicite : OK
Navigateur HTTPS : interface rendue, chaîne vérifiée (TLS 1.3) : OK
Navigateur sans CA : certificat refusé : OK
US-048 : recette TLS/réseau réussie.
```

La [CI](https://github.com/laamri/ZeroTrustChain/actions/workflows/ci.yml) ajoute le job
`HTTPS and network isolation (US-048)` aux cinq vérifications existantes ; le résultat du
dernier commit est lié dans la PR et Jira.

## Périmètre et revue restante

Le navigateur et le frontal TLS sont réels. Les backends de transport sont des fixtures ;
les tests de configurations contrôlent les véritables overlays MISP et Besu. Cette preuve
ne décrit pas un déploiement multihôte, un test de charge ou un audit de sécurité complet.
Les instances MISP/Besu existantes, leurs volumes et le magasin de confiance du poste n'ont
pas été modifiés. Aucun certificat privé de test n'est conservé dans ce dossier.

[Guide opérateur et renouvellement](../../../infra/recipe/README.md).
Jira reste **In Review** : relecture par un autre membre et validation de la configuration
sur l'environnement de recette cible avant **Done**. La PR n'est pas fusionnée automatiquement.
