# Guide des secrets — US-005

## Périmètre
Le provisionneur initialise localement les clés des organisations A, B, C et D (D est le coordinateur). Il ne crée aucune identité on-chain, n'inscrit aucun validateur Besu et ne réalise ni rotation ni révocation.

## Clés générées
| Clé | Algorithme | Usage |
|---|---|---|
| Chiffrement | RSA 3072 / RSA-OAEP-256 | Déballage des enveloppes |
| Signature des requêtes | Ed25519 | Authentification des échanges |
| Transaction | secp256k1 | Compte Ethereum de publication |
| Validateur | secp256k1 | Identité Besu / QBFT |

Les quatre clés sont générées indépendamment. La clé de transaction et celle du validateur ne sont jamais réutilisées. org_id est un identifiant aléatoire de 32 octets au format 0x suivi de 64 caractères hexadécimaux.

## Installation et commandes
Depuis la racine du dépôt :
~~~bash
python -m pip install -r requirements-secrets.txt
python -m tools.secrets.cli init-secrets --all
python -m tools.secrets.cli check-secrets
python -m tools.secrets.cli export-public --exchange-endpoint https://sharing.example.org/exchange --output ./organizations-public.json
~~~
Pour une seule organisation, remplacer --all par --org A. Le répertoire local par défaut est ~/.local/share/zerotrustchain/secrets. ZTC_SECRETS_DIR permet de le déplacer hors du dépôt Git.

## Stockage et permissions
Chaque organisation possède manifest.json, private/ et public/. Les fichiers privés ne sont jamais exportés. Sur POSIX, les dossiers privés sont en mode 0700 et les fichiers privés en 0600. Sur Windows, protéger le dossier avec les ACL NTFS du compte autorisé ; chmod ne remplace pas une ACL Windows.

Le manifeste local contient l'adresse Ethereum dérivée du compte de transaction. L'export d'annuaire respecte organization.schema.json : tant que l'enregistrement n'a pas eu lieu, status=pending et publisher_account=null. L'adresse générée localement n'est pas présentée comme déjà enregistrée.

## Règles de sécurité
- L'initialisation d'une organisation déjà existante échoue : aucun écrasement silencieux.
- Ne jamais placer le volume de secrets dans le dépôt, dans un partage public ou dans les logs.
- Restreindre l'accès au répertoire à l'opérateur concerné.
- Chiffrer les sauvegardes et conserver les clés de sauvegarde séparément.
- Tester toute restauration dans un répertoire isolé.
- Ne pas copier les clés privées d'une organisation à une autre.
- check-secrets n'affiche jamais les valeurs secrètes.

## Tests
~~~bash
python -m unittest discover -s tests/secrets -v
~~~
Les tests couvrent les permissions POSIX, la non-réécriture, l'indépendance des identités, l'export public, l'endpoint HTTPS et les clés manquantes ou factices.
