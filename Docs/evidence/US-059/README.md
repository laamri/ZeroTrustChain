# US-059 — Audit utilisateur local

Ticket : [SCRUM-56](https://zerotrustchain.atlassian.net/browse/SCRUM-56). Branche :
`SCRUM-56-us-059-user-audit`, depuis `6801d827709d0c76dfd77952a8cf358065bf7431` (develop).
Validation du **14 décembre 2026**. [Résultats structurés](validation.json), [tests navigateur](ui-smoke.json),
[capture synthétique](audit-admin.png).

## Périmètre livré

La passerelle journalise les mutations authentifiées du navigateur définies dans la matrice : préparation,
publication, retrait, réception/import, administration des collaborateurs et autres POST/PUT/PATCH/DELETE
humains du contrat. Chaque entrée contient l'identité vérifiée et l'organisation locale, l'action (operationId),
le résultat HTTP, une corrélation générée et les références typées disponibles. Les requêtes anonymes,
appels internes et échanges signés d'organisations ne sont pas attribués artificiellement à un utilisateur.

L'intention est durable avant transmission. Si cette écriture échoue, l'action n'est pas transmise.
Une interruption ou un échec d'écriture du résultat laisse une intention `started`, explicitement affichée
comme résultat inconnu ; l'action n'est pas rejouée automatiquement. Les entrées ne sont pas des preuves
blockchain et ne confèrent pas d'immutabilité au volume local.

L'écran `/#/audit` et `GET /api/v1/auth/audit` sont réservés aux administrateurs d'organisation, avec
filtres action/résultat/utilisateur et pagination stable décroissante. Aucun paramètre org_id n'est accepté.
Une réponse HTTP 202 est affichée « Acceptée, en cours » ; le service_state est l'état observé au retour,
pas une confirmation ultérieure de transaction. Le suivi métier et la chronologie restent la source de cet état final.

## Critères d'acceptation

| Critère Jira | Preuve exécutée | Verdict technique |
|---|---|---|
| Publication et retrait par deux utilisateurs, avec résultat | `test_two_users_publication_and_withdrawal_are_attributable_and_persistent` : vraies sessions, jetons Ed25519 et middleware du service ; utilisateurs distincts, publication/tx, résultat confirmé synthétique, relecture après réouverture SQLite | Vérifié avec service métier simulé |
| L'administrateur A ne consulte pas B | `test_tenant_isolation_and_query_spoofing`, refus des rôles non admin, cookie A rejeté sur B, journal B vide, org_id supplémentaire refusé ; navigateur lecteur sans lien ni appel API | Vérifié |
| Opération refusée : trace assainie | Refus de publication lecteur par le service et refus de création utilisateur par la passerelle ; identité/corrélation usurpées ignorées, absence du marqueur secret dans SQLite et logs de test | Vérifié |
| Distinction utilisateur/organisation et conservation | Guide passerelle et écran ; durée/max entrées bornés, purge testée, résultat inconnu visible, état HTTP distinct de l'état chaîne | Vérifié techniquement ; relecture humaine non enregistrée |

## Commandes et résultats

```powershell
docker compose build gateway-org-a
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data zerotrustchain-dev-gateway-org-a python -m pytest -q -p no:cacheprovider
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data zerotrustchain-dev-gateway-org-a python -m pytest tests/test_audit.py -q -p no:cacheprovider
npm --prefix web test
npm --prefix web run build
python tools/contracts/validate.py
docker compose config --quiet
```

- Suite passerelle + bibliothèque auth : **226 réussites, 1 saut**, avant ajout du dernier cas de réponse volumineuse.
  Le saut existant concerne les vecteurs RSA absents de l'image ; le validateur les exerce depuis le dépôt.
- Suite finale audit : **16 réussites**, y compris réponse volumineuse et JSON trop imbriqué,
  persistance, isolation, pagination, refus, conservation et erreurs du stockage d'audit.
- Frontend : **110 réussites**, compilation production OK (47 modules).
- Contrats, références, propriétaires, matrice (68 opérations), vecteurs crypto et scan de secrets : **108/108**.
- Compose : configuration valide.
- Navigateur Edge/Playwright : **5/5**, aucune exception JS ; filtrage, pagination, refus et effacement des
  données précédentes, URL interdite au lecteur, largeur mobile 390 px. Capture inspectée.

Rejouer le navigateur avec un Vite démarré sur le port 15173 depuis `web` et Playwright installé :

```powershell
$env:ZTC_PLAYWRIGHT_MODULE = '<chemin vers playwright/index.mjs>'
$env:ZTC_BROWSER_CHANNEL = 'msedge'
node scripts/e2e_user_audit_ui.mjs
```

## Limites et exploitation

Les tests emploient de vrais contrôles de session/rôle et SQLite, avec réponses métier et transactions synthétiques.
Aucun Besu/MISP réel n'est modifié ou revendiqué dans cette preuve. Les suites métier existantes seront aussi
exercées par le pipeline GitHub du changement. Aucun contrat Solidity ni primitive crypto n'est modifié.

Le [guide passerelle](../../../services/gateway/README.md#journal-utilisateur-local-us-059) précise les accès locaux,
la conservation (90 jours / 100000 entrées par défaut), le fichier 0600 POSIX, les sauvegardes et le cas d'arrêt
prolongé. L'allowlist exclut corps, contenu CTI, justifications, jetons et clés. Les réponses au-delà de 64 Kio
ne sont pas analysées pour leurs références ; le résultat HTTP et la référence typée du chemin restent journalisés.
Les journaux d'accès du proxy/serveur relèvent de leur configuration opérateur, distincte de ce journal applicatif.

La définition Jira exige une relecture par un autre membre : aucune relecture humaine n'est revendiquée ici.
Le demandeur a autorisé la fusion et la publication sur develop après validation ; aucun statut Jira n'est modifié.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
