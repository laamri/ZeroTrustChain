# Anomalie liée à US-005 : empreinte RSA incompatible

Statut : anomalie documentée à rattacher à US-005 ; aucun ticket Jira créé dans cette étape.

`tools/secrets/cli.py` génère et vérifie l'empreinte RSA par SHA-256 des octets PEM. `tools/contracts/ctishare_crypto.py::public_key_fingerprint` utilise SHA-256 du DER/SPKI. Une même clé a donc deux empreintes et potentiellement deux `kid` dérivés. Le contrôle inter-organisations du provisionneur emploie déjà DER, ce qui ne corrige pas son manifeste exporté.

Cible proposée : `0x + SHA-256(DER/SPKI)` pour RSA, identique au contrat US-020. Ne pas modifier le calcul Ed25519 sur ses octets publics bruts.

Correction à traiter avec le propriétaire US-005 : harmoniser génération, vérification et export ; tester le même résultat pour PEM LF/CRLF ; fournir une migration explicite des manifestes déjà créés. Ne régénérer aucune paire de clés, ne modifier aucun compte ni org_id, et ne renommer aucun kid déjà publié. Pour une référence publiée, préserver son identité et traiter toute incompatibilité par une décision de migration auditée. Une empreinte reçue incorrecte n'est pas acceptée silencieusement par US-020.

Cette préparation US-020 ne réécrit pas le provisionneur ni les fixtures v1.
