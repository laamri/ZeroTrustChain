# US-022 / SCRUM-31 — Paquet chiffré et empreinte

**Statut : implémenté localement, non terminé.** Branche `SCRUM-31-us-022-paquet-chiffre` (depuis `origin/develop` `38fecb8`), non poussée, non fusionnée. Relecture par un autre membre à faire ; aucun statut Jira modifié.

Module : [services/sharing/app/packets.py](../../../services/sharing/app/packets.py). Tests : [test_packets.py](../../../services/sharing/tests/test_packets.py), 46 tests (45 dans l'image : l'interopérabilité directe avec la référence n'y est pas embarquée, le vecteur la couvre).

| Critère | Statut | Preuve |
|---|---|---|
| 1. Le déchiffrement redonne l'instantané exact | **réel** | `seal` avec la clé et le nonce du vecteur produit les **1059 octets exacts** du vecteur et son empreinte `0x126f4ffa…`, comme la référence du contrat ; le vecteur rouvert redonne l'objet ; préparation → ouverture redonne le JSON canonique octet pour octet, y compris non-ASCII ; interopérabilité dans les deux sens avec `tools/contracts/ctishare_crypto.py` |
| 2. Deux préparations n'ont ni le même aléa ni de nonce/clé réutilisés | **réel** (300 préparations : clés, nonces, fichiers et empreintes tous distincts) ; **simulé** pour la panne : générateur forcé à resservir le même aléa → préparation refusée |
| 3. Octet altéré, mauvaise clé ou mauvais contexte = échec | **réel** : chaque octet du fichier altéré un à un → `FORMAT_INVALID` (en-tête) ou `DECRYPT_FAILED`, et `HASH_MISMATCH` avant déchiffrement si l'empreinte est fournie ; vecteurs négatifs NEG-PKT-01 et 02 ; autre clé, clé nulle, autre publication, version ou producteur → `DECRYPT_FAILED` ; clair déchiffré non canonique, dupliqué, flottant, non UTF-8 ou de contexte différent → `FORMAT_INVALID` |
| 4. Hash du fichier final = hash retourné ; aucune clé persistée ou journalisée | **réel** : fichier écrit puis relu → même SHA-256 et même taille ; préparation et ouverture exécutées avec `open`, `os.open` et `socket` interdits ; clé absente des journaux, `repr`, messages d'erreur et du fichier ; `pickle` et `copy` de la clé refusés |

Validations supplémentaires : tailles (clé 32, nonce 12, fichier ≤ 10 Mio → `PAYLOAD_TOO_LARGE`, fichier tronqué), version de format (`CTI2`, `CTI9` refusés explicitement), identifiants bytes32 minuscules, version 1–65535, clair conforme à `plaintext.schema.json`.

Hors périmètre, non inventé : enveloppes RSA-OAEP de la clé (US-023), stockage du paquet (US-024 / SCRUM-33), routes de publication.
