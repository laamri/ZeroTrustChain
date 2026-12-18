# US-040 / SCRUM-52 — gérer les destinataires d'une publication

Implémentation du **13 décembre 2026**, branche `SCRUM-52-us-040-destinataires`, créée depuis `develop` à `ffbb6ba` après récupération de 31 commits. Ticket : [SCRUM-52](https://zerotrustchain.atlassian.net/browse/SCRUM-52). **Relecture par un autre membre encore à faire ; aucun statut Jira modifié.**

## Comportement livré

Dans la chronologie d'une publication du producteur, choisir une version puis ses destinataires. Un analyste ou administrateur peut confirmer la liste ; un lecteur consulte les droits courants. Le panneau distingue les droits relus dans le registre et l'opération en attente, confirmée ou échouée. Une interruption réseau conserve la même clé d'idempotence et le même corps pour la reprise. Une réponse tardive d'une autre version ne remplace pas la sélection courante.

`GET` et `PUT /api/v1/sharing/publications/{publication_id}/versions/{version}/recipients` : identité issue du jeton, auteur et statut issus de la preuve du registre. La commande interne `update_recipients`, réservée à `service:sharing`, appelle **`PublicationRegistry.updateRecipients` existant**, signée par le compte de publication local. Aucun contrat Solidity, compte ou secret existant n'est remplacé.

Pour un ajout, le service récupère la clé AES depuis l'enveloppe du producteur avec son trousseau historique, vérifie qu'elle authentifie le paquet existant puis réutilise `envelopes.wrap_for_draft` avec les clés RSA vérifiées dans l'annuaire. Les enveloppes supplémentaires sont persistées dans `DATA_DIR/recipient-access.sqlite3` **avant toute soumission**. Ni le paquet, ni ses métadonnées originales, ni les anciennes preuves ne sont réécrits ; aucune clé AES en clair n'est persistée. Un retrait seul n'a besoin d'aucune clé privée.

Une seule opération peut être en cours par publication/version, y compris entre processus (index unique SQLite). Une reprise conserve les enveloppes déjà préparées et l'identifiant de transaction. Un envoi incertain portant un hash signé reste en attente : il peut encore recevoir un reçu. L'état confirmé exige un identifiant d'opération concordant, un hash de transaction, un numéro de bloc et un horodatage de confirmation valides.

L'API d'échange signée US-029 vérifie les droits **courants** pour chaque récupération du paquet et de l'enveloppe. Les enveloppes supplémentaires ne sont servies qu'après confirmation ; celles des destinataires retirés restent inaccessibles. Le changement et sa trace sont consommés par l'indexeur et la chronologie existants. Les copies déjà reçues ne peuvent pas être effacées à distance ; l'écran l'explique.

## Critères et preuves

| Critère Jira | Vérification |
|---|---|
| CA1 : C obtient une enveloppe compatible uniquement après confirmation | `test_grant_c_requires_confirmed_right_and_delivers_compatible_envelope` : avant confirmation, requêtes signées de C refusées pour paquet/enveloppe ; après reçu, RSA-OAEP et AES-GCM déchiffrent le contenu original, mêmes octets et empreinte ; enveloppe d'une autre version refusée. |
| CA2 : B ne reçoit plus paquet ni enveloppe après retrait | `test_revoke_b_preserves_ciphertext_and_refuses_both_endpoints` : B reçoit encore avant confirmation puis obtient 403 sur les deux routes ; C conserve son accès. |
| CA3 : préparation/stockage/transaction échoués sans droit incohérent | Tests de clé absente, mauvaise clé AES pourtant déballable, empreinte différente, annuaire indisponible ou destinataire non vérifié, panne de stockage avant envoi, refus explicite, revert, reçu incomplet ou d'une autre opération, envoi incertain. Aucun état de succès dans l'écran avant reçu confirmé. |
| CA4 : autre producteur interdit, limite des copies expliquée | `test_other_producer_or_role_or_organization_cannot_change_policy`, tests blockchain de l'appelant et du signataire, tests Solidity d'auteur ; scénario navigateur lecteur/autre organisation et message sur les copies reçues. |

Tests de service : [sharing](../../../services/sharing/tests/test_recipient_access.py), [blockchain](../../../services/blockchain/tests/test_recipient_commands.py). Le contrôle existant des routes de stockage est adapté pour reconnaître la nouvelle route de gestion, qui ne sert aucun fichier ni aucune clé.

## Validation

| Contrôle exécuté | Résultat |
|---|---|
| Suite sharing complète, image Python 3.12 isolée sans réseau | **528 passed, 3 skipped** |
| Suite blockchain complète et bibliothèque ztc_chain | **230 passed** |
| Tests frontend Node | **101 passed** |
| Compilation frontend de production | **Réussie**, 44 modules |
| Tests Solidity et conformité des ABI existantes | **75 passing**, 4 ABI conformes |
| Contrats, références, rôles, vecteurs et scan de secrets | **108/108** |
| Configuration Docker Compose | **Valide** |
| Parcours navigateur Edge / Playwright | **8/8**, aucune erreur JavaScript non interceptée ; [rapport](ui-smoke.json), [capture](recipients-confirmed.png) |

Les trois tests ignorés dans l'image concernent les vecteurs RSA absents de cette image, la référence Python `tools/contracts` absente et le fichier racine `compose.yaml` absent. Les vecteurs sont contrôlés par `validate.py` et la configuration par `docker compose config --quiet`. Le scan de sources possède aussi deux tests unitaires, tous deux réussis. [Synthèse structurée](validation.json).

Les tests de service utilisent des paquets/enveloppes/signatures réels et un registre/service de transactions simulé. Les 75 tests Solidity exécutent les vrais contrats sur le réseau local Hardhat. Le navigateur exécute la vraie application React avec réponses API simulées, dont attente, confirmation, revert, interruption réseau, rôles, changement de version et largeur mobile. **Aucune recette complète sur Besu QBFT ni sur les services déjà en cours n'est revendiquée.**

## Reproduire

Depuis la racine, avec Docker, Node 24+ et les dépendances de validation du dépôt :

```powershell
docker compose build sharing-org-a blockchain-org-a
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 -e DATA_DIR=/data -e PUBLICATION_RECOVERY_INTERVAL=0 zerotrustchain-dev-sharing-org-a python -m pytest -q -ra -p no:cacheprovider
docker run --rm --network none --tmpfs /data:uid=10001,gid=10001 zerotrustchain-dev-blockchain-org-a python -m pytest -q -p no:cacheprovider
npm --prefix web test
npm --prefix web run build
npm --prefix contracts test
python tools/contracts/validate.py
docker compose config --quiet
```

Parcours navigateur optionnel, sans compte ni secret réel. Démarrer Vite dans un terminal :

```powershell
node web/node_modules/vite/bin/vite.js web --host 127.0.0.1 --port 15173 --strictPort
```

Dans un autre terminal, Playwright 1.66.0 peut rester hors du dépôt ; Edge doit être installé :

```powershell
$uiTools = Join-Path $env:TEMP 'ztc-us040-ui'
npm install --prefix $uiTools --no-audit --no-fund --save-exact playwright@1.66.0
$env:ZTC_PLAYWRIGHT_MODULE = Join-Path $uiTools 'node_modules/playwright/index.mjs'
$env:ZTC_BROWSER_CHANNEL = 'msedge'
node scripts/e2e_recipient_access_ui.mjs
```

Le script réécrit son rapport et sa capture dans ce dossier. `ZTC_UI_BASE_URL` permet un autre port ; le nom d'hôte doit désigner une organisation (`org-a.localhost`). Sans canal configuré, Playwright utilise son Chromium installé.

## Limites de livraison

Le contrat existant exige **1 à 32 destinataires**. Pour arrêter tout partage, utiliser le retrait de publication US-039. Le producteur doit conserver la clé privée correspondant à son enveloppe d'origine (`ENCRYPTION_PRIVATE_KEY_DIR`, fichiers `<kid>.pem`) ; un ajout est refusé si elle manque. Les rotations de clés, le TLS du laboratoire et le nettoyage des opérations historiques restent dans leurs stories respectives. La définition de terminé Jira exige encore une relecture humaine.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
