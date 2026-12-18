# Paquet chiffré CTI1 et enveloppes de clés — CTI-SHARE/v1

Statut : **proposé** (ADR-001). Vecteurs : `vectors/packet-v1.json`. Référence exécutable : `tools/contracts/ctishare_crypto.py`.

## 1. Clair

1. Le service CTI produit un `filtered-event` (profil MISP JSON, cf. `schemas/filtered-event.schema.json`).
2. Le service de partage l'encapsule dans un objet `plaintext` (`schema`, `publication_id`, `version`, `producer_org_id`, `content`).
3. Sérialisation **JCS (RFC 8785)**, UTF-8. Le profil v1 n'autorise aucun nombre flottant, ce qui rend `json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)` équivalent à JCS.

## 2. Chiffrement du contenu

US-044 réutilise ce format et ces primitives pour les justifications d'évaluation, dans un magasin séparé.
Le profil `cti-share/assessment-plaintext/v1` est validé par `assessment-plaintext.schema.json` et doit être
explicitement choisi à la préparation et à l'ouverture. L'ouverture normale d'un paquet de renseignement
continue d'exiger `plaintext.schema.json` : aucun profil n'est autodétecté. Le contexte de justification est
la publication évaluée, sa version et l'organisation évaluatrice (`producer_org_id` du paquet de justification).
Le producteur original, le verdict et la confiance sont aussi liés au contenu authentifié. Le hash enregistré
dans AssessmentRegistry porte sur le fichier CTI1 chiffré complet. L'audience v1 est évaluateur + producteur original.

| Paramètre | Valeur |
|---|---|
| Algorithme | AES-256-GCM (`A256GCM`) |
| Clé | 32 octets CSPRNG, **une par paquet**, jamais réutilisée, jamais écrite en clair sur disque |
| Nonce | 12 octets CSPRNG (unicité garantie par la clé unique) |
| Tag | 16 octets |
| AAD | `CTI-SHARE/v1|pkg|<publication_id>|<version>|<producer_org_id>` (ASCII) |

**Fichier** (octets exacts) :

```
+--------+-----------+---------------------------+--------+
| "CTI1" | nonce(12) | ciphertext (len = clair)  | tag(16)|
+--------+-----------+---------------------------+--------+
```

L'AAD n'est **pas** stockée dans le fichier : le destinataire la reconstruit à partir de l'enregistrement du registre (publication, version, compte auteur → org_id). Un paquet valide présenté sous une autre publication ou une autre version échoue donc au déchiffrement, même si une vérification d'empreinte était contournée.

## 3. Empreinte de référence

`ciphertext_sha256 = "0x" || hex(SHA-256(fichier complet))`, c'est-à-dire magic, nonce, ciphertext et tag compris. C'est cette valeur qui est inscrite dans `PublicationRegistry` et comparée par le destinataire **avant** tout déchiffrement (`HASH_MISMATCH` sinon).

Le hash porte sur un contenu chiffré avec de l'aléa, jamais sur un IOC isolé (un espace de valeurs prévisible permettrait de tester des hypothèses).

## 4. Enveloppes de clé

| Paramètre | Valeur |
|---|---|
| Algorithme | RSA-OAEP, SHA-256, MGF1-SHA-256 (`RSA-OAEP-256`) |
| Taille | RSA 3072 bits, e = 65537 |
| Label OAEP | `CTI-SHARE/v1|key|<publication_id>|<version>|<org_id destinataire>` |
| Destinataires | chaque organisation autorisée **et le producteur** (récupération) |
| Clé publique | issue de l'annuaire authentifié, `kid` non révoqué, empreinte recoupée |

Le label lie l'enveloppe à une publication, une version et un destinataire : une enveloppe copiée vers un autre contexte est rejetée par OAEP. L'API d'échange ne sert au demandeur **que sa propre** enveloppe.

La clé de chiffrement RSA est distincte de la clé Ed25519 de signature des requêtes, de la clé de transaction Ethereum et de la clé de validateur.

## 5. Vérification côté destinataire (ordre imposé)

1. Lire la preuve dans le registre : version `active`, demandeur dans `recipients`, auteur actif.
2. Télécharger le fichier et calculer son SHA-256. S'il diffère de `ciphertext_hash` → `HASH_MISMATCH`, arrêt.
3. Vérifier le magic `CTI1` et la taille minimale → `FORMAT_INVALID` sinon.
4. Déballer sa propre enveloppe → `DECRYPT_FAILED` sinon.
5. Déchiffrer avec l'AAD reconstruite → `DECRYPT_FAILED` sinon.
6. Valider le clair contre `plaintext.schema.json` et vérifier que `publication_id`, `version` et `producer_org_id` du clair sont égaux à ceux de la preuve → `FORMAT_INVALID` sinon.
7. Seulement ensuite : prévisualisation, puis import.

## 6. Bibliothèques

Python : `cryptography` (pyca). Aucune primitive maison, aucun mode non authentifié. Les clés privées sont chargées depuis le mécanisme de secrets local, jamais depuis Git ou des variables affichées dans les logs.
