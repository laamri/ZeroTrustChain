# Recette de sécurité des API — US-051 / SCRUM-61

Cette recette lance les **applications réelles Gateway et Sharing dans des processus
HTTPS distincts**. Elle utilise leurs routes, sessions SQLite, matrice de rôles,
signatures Ed25519, anti-rejeu persistant et stockage chiffré. Aucun bouton masqué ni
transport ASGI simulé ne décide du résultat : toutes les requêtes passent par TCP et TLS.

Le registre et les entrées d'annuaire sont des fixtures explicitement simulées. La recette
ne prétend pas qualifier un déploiement sur Besu/MISP réels, le consensus, une topologie
multihôte ou la sécurité de production. Elle réutilise les préparateurs de paquets et clés
des tests US-029 ; elle ne réimplémente aucun middleware ni module cryptographique.

## Scénarios attendus

| Frontière | Contrôle positif | Refus attendu |
|---|---|---|
| Session/rôles | Lecteur et admin-org se connectent ; admin consulte les utilisateurs | Anonyme 401 ; lecteur écrit ou lit utilisateurs/audit : 403 |
| Identité d'organisation | Session valable dans sa propre passerelle | org_id/rôle modifiés sans signature valide : 401 ; session présentée à C : 401 |
| Invalidation | Déconnexion 204 | Ancienne session réutilisée : 401 |
| Échange | B reçoit son paquet et sa seule enveloppe ; déchiffrement réel réussi | Appel non signé : 401 ; C non destinataire : 403, paquet et enveloppe |
| Signature/nonce | Nouvelle requête signée acceptée | Rejeu : 401 REPLAY_DETECTED, même après redémarrage ; cible, corps ou organisation modifiés : 401 SIGNATURE_INVALID |
| Droits courants | B figure initialement parmi les destinataires | Révocation : 403 ; entreprise suspendue : 403 ; publication retirée : 410 ; registre indisponible : 503 |
| Copie antérieure | La copie obtenue par B reste déchiffrable après révocation | Aucune nouvelle récupération acceptée ; aucune promesse d'effacement à distance |
| Stockage | Le paquet n'est servi que par l'échange signé | URL de fichier et chemin interne : 401 ou 404, aucun octet du paquet |
| TLS | CA locale explicitement chargée, certificats valides | CA non approuvée et certificat expiré : échec TLS sans requête HTTP de repli |
| Réponses/journaux | Audit admin accessible, uniquement métadonnées attendues | Aucun mot de passe, session, clé privée, ni canari du contenu dans les refus, l'audit ou les journaux |

Le contrôle réseau complète ces scénarios avec la [recette TLS US-048](../infra/recipe/README.md) :
frontal Nginx réel, confiance navigateur et connexions directes aux ports internes refusées.
Son job CI est conservé, sur le même commit que le job d'acceptation API. Un résultat API
positif ne remplace pas cette vérification réseau.

## Exécution reproductible

Depuis la racine du dépôt, construire l'image isolée :

```powershell
docker build --build-context gateway=services/gateway --build-context sharing=services/sharing --build-context ztc_auth=libs/ztc_auth --build-context crypto=tools/contracts --build-context contracts=Docs/contracts/v1 --build-context scripts=scripts -t ztc-api-security tests/security
docker run --rm --read-only --network none --tmpfs /tmp ztc-api-security python -m unittest discover -s tests/security -v
$revision = git rev-parse HEAD
$reports = (Resolve-Path reports).Path
docker run --rm --read-only --network none --tmpfs /tmp -e "ZTC_SECURITY_REVISION=$revision" --mount "type=bind,source=$reports,target=/evidence" ztc-api-security
```

Sous Linux, donner au processus le même UID/GID que le propriétaire de `reports` avec
`--user "$(id -u):$(id -g)"`. Le conteneur n'a pas d'accès réseau externe ; les API se
joignent uniquement par loopback. Les comptes, sessions, CA, clés et paquets sont générés
dans son `/tmp`, jamais depuis les secrets de l'opérateur. Le magasin de certificats du
poste n'est pas modifié. Aucun certificat n'est accepté par exception.

Sans Docker, dans un environnement Python isolé équipé des requirements-dev Gateway,
Sharing et ztc_auth :

```powershell
python -m unittest discover -s tests/security -v
python tests/security/run.py --report reports/us051-api-security.json
```

Exécuter depuis un checkout propre pour associer le résultat au bon commit. Le rapport
contient aussi les empreintes SHA-256 des sources clés et du harnais réellement lus.
Un second passage crée de nouvelles identités et répète les mêmes assertions. Seuls le
rapport assaini et le code sont publiables ; ne pas archiver les répertoires privés temporaires.

## Rapport, échec et limites

`reports/us051-api-security.json` indique la version testée, la topologie, les statuts attendus
et observés, le résultat de chaque contrôle et celui du nettoyage. Un résultat inattendu
fait échouer la commande. Le rapport ne copie jamais les corps HTTP, cookies, signatures,
chemins privés ou clés. Cinq tests de l'oracle vérifient qu'un succès interdit, un mauvais
code d'erreur ou un canari divulgué échouent effectivement, et distinguent un rejet de
certificat d'une simple panne de connexion.

La CI publie cet artefact pendant 14 jours. Si les images ne peuvent pas être téléchargées,
le job échoue avant la recette ; cela ne prouve ni un refus de sécurité ni un succès applicatif.
Si un défaut produit apparaît, conserver les scénarios en échec et ouvrir une anomalie
liée à SCRUM-61 ; ne pas corriger les middlewares dans cette story.

Pour qualifier un laboratoire cible, exécuter aussi les parcours opérateur existants sur
les vrais contrats et MISP, puis refaire les contrôles de réseau dans cette topologie.
La présente recette est une preuve contrôlée des frontières API, pas un audit exhaustif.
