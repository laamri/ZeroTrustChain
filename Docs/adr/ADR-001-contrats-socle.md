# ADR-001 — Contrats d'interface et décisions du socle CTI-SHARE v1

| | |
|---|---|
| Statut | **Proposé**, en attente de deux relectures (critère d'acceptation 3) |
| Date | 2026-12-02 |
| Ticket | SCRUM-10 / US-001 (EPIC-08) |
| Auteure | Maryam Ikherazen |
| Relecteurs | ☐ ________ (format, cryptographie) ☐ ________ (frontières de confiance) |
| Traçabilité CdC v1.0 | N01, N02, N05, N08 ; F03 à F12 ; T01 à T14 |

## Contexte

Les services cti, sharing, blockchain, gateway et admin vont être développés en parallèle par des personnes différentes. Sans contrat figé, chaque service inventerait ses identifiants, ses états et ses erreurs. Il faudrait ensuite réécrire les intégrations au sprint 4 (US-033, démonstration A → B). Ce document fige les choix qui coûtent cher à changer après codage.

## Décisions

### D1. Contrats versionnés dans `Docs/contracts/v1`, validés en CI
JSON Schema 2020-12 pour les objets et OpenAPI 3.1 par service, qui référence ces schémas sans les recopier. `make contracts-check` refuse toute dérive. Un changement incompatible crée `v2/`.
*Alternatives écartées* : Pydantic comme source de vérité (couple les contrats à Python et au code d'un service) ; Protobuf/gRPC (outillage plus lourd, pas aligné sur MISP JSON ni sur le front).

### D2. Identifiants opaques en bytes32 partout
`org_id` et `publication_id` sont 32 octets aléatoires, avec la même forme hors chaîne et on-chain : aucune conversion, aucune dérivation d'un nom ou d'un IOC. Les objets purement locaux utilisent des UUID v4.
*Alternatives* : UUID partout, converti en `bytes16` on-chain (deux formats à maintenir) ; `keccak(nom)` (devinable, fuite d'identité).

### D3. Format partagé : profil restreint de MISP JSON
`filtered-event` est un sous-ensemble strict (`additionalProperties: false`) de l'objet `Event` de MISP : uuid, info, date, threat_level_id, analysis, Tag, Attribute. Il est enveloppé avec ses restrictions et ses techniques ATT&CK. L'import est direct par PyMISP (N08).
*Alternative* : STIX 2.1, prévu en extension. MISP JSON évite une double conversion dans le socle.

### D4. MISP est la source des droits de diffusion ; la plateforme ne peut que restreindre
`distribution = 0`, `tlp:red` et les attributs à distribution 0 sont non partageables (`DISTRIBUTION_VIOLATION`). Le contrôle est fait par le service CTI, seul à lire MISP.

### D5. Chiffrement du contenu : AES-256-GCM, une clé et un nonce aléatoires par paquet, AAD liant le contexte
Fichier `CTI1 || nonce(12) || ciphertext || tag(16)`. AAD = `CTI-SHARE/v1|pkg|publication_id|version|producer_org_id`, reconstruite depuis le registre (voir `crypto/packet-format.md`). Empreinte = SHA-256 du fichier exact.
*Ajout par rapport à la proposition du ticket* : l'AAD, sans laquelle un paquet authentique pourrait être présenté sous une autre publication ou version.
*Alternative* : ChaCha20-Poly1305, équivalent en sécurité. AES-GCM est retenu pour l'accélération matérielle et la cohérence avec le CdC.

### D6. Enveloppes de clé : RSA-OAEP-256, RSA 3072, label OAEP contextuel, enveloppe producteur incluse
*Ajout* : le label `CTI-SHARE/v1|key|publication_id|version|org_id` interdit de réutiliser une enveloppe dans un autre contexte.
*Alternatives* : X25519 + HKDF + AES-KW (ou *sealed box* libsodium), avec des clés et enveloppes plus petites et plus rapides. C'est l'**alternative recommandée si l'équipe préfère** : le changement reste local (`alg` dans l'annuaire). RSA est retenu pour la v1 parce qu'il est cité dans le ticket et bien outillé (OpenSSL, `cryptography`, Java, JS).

### D7. Séparation stricte des clés
Une organisation détient quatre clés distinctes :

| Clé | Algo | Détenue par | Usage |
|---|---|---|---|
| chiffrement | RSA 3072 | sharing | déballer les enveloppes |
| signature de requêtes | Ed25519 | sharing (et admin chez le coordinateur) | `/exchange/v1`, annuaire |
| transaction | secp256k1 | blockchain (composant de signature local) | contrats |
| validateur | secp256k1 | opérateur Besu | consensus QBFT |

Aucune n'est dérivée d'une autre. La compromission de l'une n'entraîne pas celle des autres.

### D8. Requêtes inter-organisations signées en Ed25519 sur une chaîne canonique, sous TLS
Chaîne signée : `CTI-SHARE/v1`, chain_id, émetteur, kid, destinataire, méthode, cible, SHA-256 du corps, date, nonce. Fenêtre de ±120 s, nonces retenus 600 s (voir `crypto/request-signing.md`).
*Ajouts par rapport au ticket* : émetteur et `kid` dans la chaîne signée (contre la confusion de clés lors d'une rotation).
*Alternatives* : mTLS seul (identité liée à la session TLS, pas à la requête ; difficile à auditer requête par requête) ; HTTP Message Signatures RFC 9421 (standard, mais outillage Python immature ; migration possible : la chaîne v1 contient les mêmes composants) ; signature avec la clé Ethereum (EIP-191), qui violerait D7.

### D9. Annuaire authentifié distinct des données personnelles
Le coordinateur stocke l'identité légale et les contacts dans sa base (`/api/v1/admin/membership-requests`). L'annuaire `/api/v1/directory` n'expose que `organization.schema.json` : org_id, nom d'affichage, statut, compte, endpoint et clés publiques avec leurs empreintes. Avant usage, une clé est recoupée avec le statut on-chain de l'organisation.
*Limite assumée* : le coordinateur reste une autorité de confiance pour l'enrôlement (CdC p. 8). L'ancrage des empreintes de clés on-chain est une extension possible (US-036).

### D10. États et idempotence
Les cycles `draft` et `import` sont ceux du README. Chaque commande qui modifie un état exige `Idempotency-Key` (= `operation_id`). Le paquet est écrit **avant** la transaction. Seul `available` est annoncé aux destinataires.

### D11. Erreurs RFC 9457 avec un code normatif
24 codes, chacun lié à un statut HTTP (25 depuis US-008 : ajout additif de `RATE_LIMITED`, 429, déjà annoncé par la réponse 429 de `login`). Les messages ne contiennent ni secret, ni paquet, ni IOC.

### D12. Propriété unique des routes
Une route et un préfixe ne relèvent que d'un seul service (`api-owners.md`, contrôle automatique). Le service CTI est le seul à parler à MISP, blockchain le seul à signer des transactions, sharing le seul à manipuler du clair déchiffré et des enveloppes.

### D13. Preuve de contrôle du compte de publication à l'admission (US-015)
Avant d'approuver une demande, le coordinateur exige que l'entreprise prouve qu'elle détient la clé du compte de publication déclaré. Le service admin remet un défi ; l'entreprise le signe localement en EIP-191 (`personal_sign`) avec ce compte, sans jamais transmettre sa clé privée :

`CTI-SHARE/v1|account-proof|<chain_id>|<adresse du registre>|<request_id>|<compte>|<empreinte du dossier>|<nonce>|<expire_le>`

Adresses en minuscules ; empreinte = `0x` + SHA-256 du dossier déposé en JSON canonique (clés triées, sans espace, UTF-8) ; nonce de 256 bits à usage unique ; validité 15 minutes. La preuve est donc liée à la chaîne, au registre, à la demande et au dossier exacts, et ne peut pas être rejouée.

C'est le **seul** usage de la clé de transaction hors transaction. Elle n'authentifie jamais une requête entre organisations : D7 et D8 (Ed25519) restent inchangées. La preuve ne remplace pas le contrôle des justificatifs légaux, attesté séparément par le coordinateur.

### D14. Déclaration initiale depuis une session locale (intégration US-020)

La Gateway émet deux jetons courts distincts à partir de la même session `org_admin` : audience `ztc:sharing` pour l'autorisation locale et audience `ztc:admin` pour la délégation au coordinateur. Cette dernière n'est produite que pour la commande de déclaration ; aucun en-tête de délégation fourni par le navigateur n'est relayé. Sharing vérifie l'égalité utilisateur/organisation/rôle, puis signe la requête ADR-001 avec sa clé privée de requêtes, conservée localement.

La clé privée Ed25519 de **signature des jetons Gateway** est propre à la Gateway et distincte de la clé Ed25519 de **signature des requêtes** de D7. Seule sa clé publique, vérifiée par procédure administrative indépendante, est enrôlée au coordinateur. La signature du compte de D13 ne sert pas à cet enrôlement. Le raccord interne entre membership et annuaire passe par `approved_admission(org_id)` et une source locale validée ; les contrôles du registre restent obligatoires. Procédure et points de coordination : [intégration US-020](../contracts/public-key-directory/integration.md).

Suivi du 10 décembre 2026 : D14 est techniquement validée par le demandeur pour poursuivre l'intégration US-020. Sa validation officielle par l'équipe reste à obtenir en relecture ; le statut général proposé de cet ADR et les cases des relecteurs sont conservés.

## Frontières de confiance (à relire)

```
 Navigateur ──TLS──▶ gateway ──jeton de service──▶ cti ──▶ MISP local
   (aucun secret)          │                   ├──▶ sharing ──▶ stockage paquets + clés RSA/Ed25519
                           │                   └──▶ blockchain ──▶ nœud Besu (clé de transaction)
 ═══════════════ frontière organisation ═════════════════════════════════════════════════════════
 sharing(A) ◀──TLS + requête signée──  sharing(B)          registre Besu : preuves visibles de tous les opérateurs de nœud
 admin(coordinateur) : annuaire (clés publiques) ; jamais d'IOC ni de clé privée
```

| Frontière | Ce qui la traverse | Protection |
|---|---|---|
| navigateur → gateway | identifiants, commandes | TLS, cookie `__Host-` HttpOnly/SameSite=Strict, rôles |
| gateway → services | commandes avec contexte | réseau interne, jeton court par audience |
| organisation → organisation | paquet chiffré, une enveloppe | TLS, signature Ed25519, registre, AES-GCM + AAD |
| services → registre | empreintes, comptes, destinataires | permissioning Besu, `msg.sender`, données minimales |

## Conséquences

- ✅ Les services peuvent démarrer en parallèle avec les mocks et vecteurs fournis.
- ✅ T01 à T06, T08 et T11 ont déjà leurs codes d'erreur et leurs vecteurs négatifs.
- ⚠️ **Métadonnées on-chain** : `recipients` est lisible par tout opérateur de nœud, y compris C s'il exploite un validateur. Le graphe « qui partage avec qui » est donc visible des membres. Le CdC accepte cette limite (p. 12 et 17). Alternative à discuter en relecture : stocker un `policy_ref` (hash de la politique) et vérifier les droits hors chaîne, au prix d'une perte d'auditabilité.
- ⚠️ La révocation n'efface pas une copie déjà importée (T14).
- ⚠️ RSA-OAEP est plus coûteux que X25519. C'est à mesurer dans US-054.

## Points ouverts pour la relecture

1. RSA-OAEP 3072 (retenu) ou X25519 (D6) ?
2. `recipients` en clair on-chain (retenu) ou `policy_ref` seul ?
3. Fenêtre d'horloge de ±120 s acceptable pour un déploiement multi-machines (US-049) ?
4. Taille maximale de paquet de 10 Mio et 5 000 attributs : suffisant pour le corpus US-004 ?
