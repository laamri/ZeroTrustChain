# Anomalie liée à US-005 : empreinte RSA incompatible

Statut : anomalie documentée à rattacher à US-005 ; aucun ticket Jira créé dans cette étape.

`tools/secrets/cli.py` génère et vérifie l'empreinte RSA par SHA-256 des octets PEM. `tools/contracts/ctishare_crypto.py::public_key_fingerprint` utilise SHA-256 du DER/SPKI. Une même clé a donc deux empreintes et potentiellement deux `kid` dérivés. Le contrôle inter-organisations du provisionneur emploie déjà DER, ce qui ne corrige pas son manifeste exporté.

Cible proposée : `0x + SHA-256(DER/SPKI)` pour RSA, identique au contrat US-020. Ne pas modifier le calcul Ed25519 sur ses octets publics bruts.

Correction à traiter avec le propriétaire US-005 : harmoniser génération, vérification et export ; tester le même résultat pour PEM LF/CRLF ; fournir une migration explicite des manifestes déjà créés. Ne régénérer aucune paire de clés, ne modifier aucun compte ni org_id, et ne renommer aucun kid déjà publié. Pour une référence publiée, préserver son identité et traiter toute incompatibilité par une décision de migration auditée. Une empreinte reçue incorrecte n'est pas acceptée silencieusement par US-020.

Cette préparation US-020 ne réécrit pas le provisionneur ni les fixtures v1.

## Adaptation explicite US-020 et proposition de migration

Le client sharing calcule désormais l'empreinte DER/SPKI de la clé publique provisionnée et conserve le `kid` du manifeste. Il vérifie que l'empreinte source est soit cette empreinte normative, soit l'ancienne SHA-256 du PEM canonique de la même clé. L'écran signale le second cas avec `metadata_migration_required`. La déclaration transmet la valeur DER/SPKI ; aucun fichier source, compte, identifiant ou matériau privé n'est modifié.

À coordonner avec Aya (US-005), sous changement identifié séparément :

1. Inventorier les manifestes et références déjà publiées, avec leurs `kid` actuels.
2. Produire un rapport public de correspondance empreinte PEM → DER/SPKI, à partir des clés publiques existantes ; contrôler les variantes LF/CRLF.
3. Faire approuver la migration des seules métadonnées et conserver une sauvegarde protégée. Ne jamais réécrire une référence d'annuaire déjà publiée.
4. Mettre à jour ensemble génération, vérification et export du provisionneur. Le vérificateur devra accepter les `kid` historiques conservés : sa règle actuelle qui impose `kid == enc-<préfixe empreinte>` empêche une simple substitution d'empreinte.
5. Vérifier l'absence de changement des clés, comptes, `org_id` et `kid`, puis enregistrer la preuve de migration. Le format/versionnement du manifeste et le comportement pour les manifestes historiques restent à valider avec sa propriétaire.

Les tests `services/sharing/tests/test_directory.py` couvrent l'adaptation, LF/CRLF, les métadonnées incohérentes et l'absence d'écriture du manifeste/de la clé privée. Le provisionneur US-005 n'est pas modifié par cette intégration.
