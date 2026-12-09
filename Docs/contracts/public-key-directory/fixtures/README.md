# Fixtures publiques US-020

`declaration.json` décrit la première publication de l'organisation B simulée ; `entry.json` est sa réponse publique attendue. La clé RSA publique provient de `v1/crypto/vectors/test-keys/org-B-enc-rsa3072.pub.pem`. Ce matériel de test, dont la clé privée correspondante existe déjà dans les vecteurs TEST-ONLY v1, ne doit jamais servir à une organisation réelle.

Les cinq fichiers `invalid/` couvrent une empreinte fausse, un algorithme interdit, un compte injecté par le client, un PEM invalide et un identifiant d'opération invalide. L'empreinte fausse est un refus sémantique, même si sa forme satisfait JSON Schema.

Les clés privées utilisées pour les cas de refus et les signatures des tests sont générées temporairement en mémoire. Aucune clé privée supplémentaire n'est conservée dans ces fixtures. L'admission et les comptes sont simulés, sans transaction blockchain.

`approved-admission.json` décrit la nouvelle projection interne de l'autorité d'admission. Ses clés publiques Ed25519 de requête et de passerelle sont distinctes ; leurs clés privées ont été générées temporairement puis abandonnées et ne sont pas distribuées. Ce document est une fixture de schéma, jamais une source d'approbation locale utilisable par la configuration de production.
