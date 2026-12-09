# US-024 / SCRUM-33 — Stockage privé atomique des paquets

**Statut : implémenté localement, non terminé.** Branche `SCRUM-33-us-024-stockage-prive` (depuis `SCRUM-31-us-022-paquet-chiffre`), non poussée, non fusionnée. Relecture à faire ; aucun statut Jira modifié.

Module : [services/sharing/app/storage.py](../../../services/sharing/app/storage.py), instancié au démarrage du service sur `DATA_DIR` (avec nettoyage des écritures interrompues). Tests : [test_storage.py](../../../services/sharing/tests/test_storage.py).

| Critère | Statut | Preuve |
|---|---|---|
| 1. Relu après redémarrage = mêmes octets et même hash | **réel** : dans un projet Compose séparé (`ztc-scrum33-test`), un paquet CTI1 réel (US-022) est écrit dans le volume `/data` du conteneur `sharing-org-a`, confirmé, puis relu après `docker compose restart` **et** après suppression/recréation du conteneur : même SHA-256 `0x1d5b5258…` recalculé, 1059 octets, état `confirmed` ; conteneur `healthy`. Test unitaire : nouvelle instance sur le même répertoire, puis déchiffrement du paquet relu |
| 2. Écriture interrompue jamais déclarée disponible | **simulé** (injection de pannes) : échec au 2ᵉ fichier, au `fsync`, au renommage → `INTERNAL`, version introuvable, aucun résidu ; processus « tué » en pleine écriture (préparation incomplète laissée sur disque) → invisible après redémarrage, effacée par `recover` |
| 3. Ni URL directe ni traversée | **réel** : identifiants hostiles (`../`, `\..`, majuscules, mauvaise longueur, types non textuels, versions 0, −1, 65536, `"1/../2"`, booléen…) refusés pour `put`, `get`, `delete` et les enveloppes ; lien symbolique vers l'extérieur refusé (exécuté sous Linux dans l'image) ; l'application n'expose que `/internal/sharing/health` ; les URL de type fichier répondent 401/404 ; le volume `sharing-org-<x>-data` n'est monté que dans `sharing-org-<x>` (contrôle de `compose.yaml`) ; l'enveloppe d'une autre organisation n'est jamais servie (`ACCESS_DENIED`) |
| 4. Disque plein ou conflit = erreur, sans écraser une version confirmée | **simulé** pour le disque plein (`ENOSPC` injecté → `INTERNAL` « espace disque insuffisant », version confirmée intacte, aucun résidu) ; **réel** pour les conflits : même version avec un autre contenu ou d'autres enveloppes → `CONFLICT` ; 8 écritures concurrentes de la même version → une seule gagne, 7 `CONFLICT` ; suppression d'une version confirmée refusée |

Décisions :

- **Interface interne en Python, sans route HTTP** : le contrat v1 ne définit aucune route de stockage ; en ajouter une aurait inventé un contrat. Les futures routes (publication, `/exchange/v1/...`) passeront par ce module.
- Codes d'erreur du contrat : `VALIDATION_FAILED`, `HASH_MISMATCH`, `FORMAT_INVALID`, `PAYLOAD_TOO_LARGE`, `CONFLICT`, `NOT_FOUND`, `ACCESS_DENIED`, `PACKAGE_UNAVAILABLE`, `INTERNAL` (disque plein).
- Windows n'a pas de `fsync` de répertoire : seul le renommage atomique y garantit la visibilité ; sous Linux (conteneurs), le répertoire parent est aussi synchronisé.

Non inventé : enveloppes réelles (US-023) — données `TEST-ONLY` dans les tests ; passage à `confirmed` déclenché par la confirmation on-chain (orchestration de publication, story ultérieure).
