# Contrats CTI-SHARE v1

Contrat partagé entre les services (gateway, cti, sharing, blockchain, admin) : identifiants, objets, API, erreurs, formats cryptographiques. Ticket : **SCRUM-10 / US-001**. Décisions et alternatives : [`Docs/adr/ADR-001-contrats-socle.md`](../../adr/ADR-001-contrats-socle.md).

> Ces fichiers sont la **source de vérité**. Un service qui a besoin d'un changement ouvre une PR sur `Docs/contracts/` (relecture par le propriétaire de l'objet) **avant** de coder. Tout changement incompatible crée `v2/`.

## Vérifier

```bash
pip install -r tools/contracts/requirements.txt
make contracts-check          # ou : python tools/contracts/validate.py
```

La commande produit `reports/contracts-validation.md` et retourne un code ≠ 0 au moindre échec. Elle est prévue pour être lancée en CI (US-017).

## Contenu

| Dossier | Rôle |
|---|---|
| `schemas/` | JSON Schema 2020-12 : `organization`, `filtered-event`, `plaintext`, `draft`, `package`, `publication`, `assessment`, `import`, `error`, `request-signature`, `deployment-manifest` (US-012), `common` |
| `examples/valid/` | Un exemple accepté par objet (au minimum), cohérent avec les vecteurs crypto |
| `examples/invalid/` | Contre-exemples, chacun avec un `.why.txt` expliquant la règle violée |
| `openapi/` | Un contrat OpenAPI 3.1 par service + `exchange` (surface inter-organisations du service de partage) |
| `api-owners.md` | Matrice route → service propriétaire → rôles |
| `role-matrix.v1.json`, `role-matrix.md` | Matrice des rôles versionnée, **générée** depuis les `x-roles` (`make roles-matrix`) et lue par `libs/ztc_auth` et le front (US-009) |
| `schemas/deployment-manifest.schema.json` | Manifeste public des contrats déployés (chain_id, genesis, adresses, ABI, version du code), écrit par `tools/chain/deploy_core.py` (US-012) et lu par le service blockchain |
| `organization-registry.md` | Interface Solidity, ABI, statuts et événements du registre des organisations (US-007) |
| `crypto/` | Format du paquet CTI1, enveloppes, signature des requêtes, vecteurs de test et clés **TEST-ONLY** |

## Identifiants

| Identifiant | Format | Où | Génération |
|---|---|---|---|
| `org_id` | bytes32 hex `0x…` (64 car.) | hors chaîne **et** on-chain | CSPRNG, par le coordinateur à l'admission |
| `publication_id` | bytes32 hex | hors chaîne et on-chain, commun à toutes les versions | CSPRNG, par le producteur au premier brouillon |
| `version` | entier 1…65535 | idem | +1 par correction |
| `ciphertext_sha256` | bytes32 hex | idem | SHA-256 du fichier CTI1 exact |
| `operation_id` | UUID v4 | local (en-tête `Idempotency-Key`) | client ; rend toute reprise idempotente |
| `draft_id`, `import_id`, `user_id` | UUID v4 | local uniquement | service propriétaire |
| comptes | adresse Ethereum | on-chain | clé de transaction de l'organisation |

Aucun identifiant on-chain n'est dérivé d'un nom, d'un domaine ou d'un IOC.

## Isolation entre organisations

- Chaque organisation exécute sa propre instance des services, avec ses propres bases, son propre stockage et ses propres secrets. Les données de A ne transitent jamais par un service de B, sauf le paquet chiffré servi par `/exchange/v1`.
- Dans une organisation, la passerelle émet un jeton de service portant `org_id`, `user_id` et `role`. Chaque service vérifie l'audience et le rôle (`x-roles` dans OpenAPI). L'`org_id` n'est **jamais** lu depuis le corps de la requête.
- Mise en œuvre (US-009) : jeton EdDSA (Ed25519) de 60 s, `iss = ztc-gateway:<org>`, `aud = ztc:<service>`, `typ = service` ; clé privée dans le volume de la passerelle, clé publique dans le volume `gateway-org-<x>-pub` monté en lecture seule par les services. Contrôle commun : `libs/ztc_auth`, refus par défaut (route absente de la matrice, session absente, rôle inconnu). Le rôle « analyste » des tickets est `contributor`.
- Entre organisations, l'accès repose sur trois contrôles cumulatifs : signature de requête valide, organisation `active` dans le registre, destinataire de **cette** version non retirée.

## Source des droits de diffusion

MISP fait foi. La plateforme peut seulement **restreindre**, jamais élargir :

| Origine MISP | Partage possible ? |
|---|---|
| `distribution = 0` (organisation seule) ou tag `tlp:red` | Non : `DISTRIBUTION_VIOLATION` |
| Attribut à `distribution = 0` | Attribut exclu d'office |
| `tlp:amber` / `amber+strict` | Oui, destinataires explicites seulement |
| `tlp:green` / `clear`, distribution 1 à 4 | Oui |
| `distribution = 5` (hérité) | Résolu sur l'événement avant décision |

Les restrictions retenues (`tlp`, `misp_distribution`) voyagent dans le clair et sont conservées à l'import.

## États

**Publication (tâche locale, `draft.state`)**

```
draft → prepared → submitted → confirmed → available
   \________\___________\___________\→ failed (failure.at_state + retryable)
                                confirmed/available → unavailable (fichier absent)
```

- `prepared` : paquet chiffré, enveloppes et empreinte écrits atomiquement, avant toute transaction.
- `submitted` : `tx_hash` connu mais non confirmé. Jamais affiché comme confirmé.
- `available` : seul état annoncé dans le catalogue des destinataires.
- Statut on-chain séparé (`publication.status`) : `active` ou `withdrawn`. Un retrait ajoute un événement et n'efface rien.

**Réception (`import.state`)**

```
discovered → fetched → verified → imported
      \__________\__________\→ rejected (rejection.code)
```

Un second import de la même `(publication_id, version)` renvoie `ALREADY_IMPORTED` et le lien existant. Une nouvelle version produit un import lié par `previous_import_id`.

## Erreurs

Toutes les erreurs suivent `application/problem+json` (RFC 9457) avec un `code` normatif et un `correlation_id`. `detail` ne contient ni secret, ni contenu de paquet, ni IOC.

| Code | HTTP | Cas typique |
|---|---|---|
| `VALIDATION_FAILED` | 422 | corps non conforme au schéma |
| `UNAUTHENTICATED` | 401 | session ou en-têtes de signature absents |
| `ROLE_FORBIDDEN` | 403 | lecteur qui tente de publier (T02) |
| `ORG_NOT_ACTIVE` | 403 | organisation suspendue ou non admise (T01) |
| `ACCESS_DENIED` | 403 | C demande le paquet de B (T04) |
| `NOT_FOUND` | 404 | objet inconnu |
| `CONFLICT` | 409 | transition d'état interdite |
| `IDEMPOTENCY_CONFLICT` | 409 | même `operation_id` avec un corps différent |
| `ALREADY_IMPORTED` | 409 | double import (T06) |
| `SIGNATURE_INVALID` | 401 | signature, clé ou hash de corps invalide |
| `REPLAY_DETECTED` | 401 | nonce déjà vu (T11) |
| `CLOCK_SKEW` | 401 | date hors fenêtre de ±120 s |
| `HASH_MISMATCH` | 422 | paquet altéré (T05) |
| `DECRYPT_FAILED` | 422 | enveloppe ou tag GCM invalide |
| `FORMAT_INVALID` | 422 | magic, schéma du clair ou contexte incohérent |
| `DISTRIBUTION_VIOLATION` | 422 | sélection qui élargirait la diffusion |
| `TX_PENDING` | 202 | transaction soumise, non confirmée (informatif) |
| `TX_FAILED` | 502 | transaction rejetée ou annulée (revert) |
| `PRODUCER_UNAVAILABLE` | 503 | API d'échange du producteur injoignable (T10) |
| `PACKAGE_UNAVAILABLE` | 410 | version retirée ou fichier absent |
| `MISP_UNREACHABLE` | 503 | MISP local injoignable |
| `MISP_AUTHENTICATION_FAILED` | 502 | clé API refusée par MISP |
| `MISP_INVALID_RESPONSE` | 502 | réponse MISP inattendue ou non exploitable |
| `CHAIN_UNREACHABLE` | 503 | nœud Besu local injoignable |
| `PAYLOAD_TOO_LARGE` | 413 | paquet supérieur à 10 Mio ou à la limite locale plus stricte |
| `STORAGE_QUOTA_EXCEEDED` | 507 | quota local de paquets atteint (US-050), publication non disponible |
| `RATE_LIMITED` | 429 | trop d'essais de connexion ; en-tête `Retry-After` (ajout US-008) |
| `INTERNAL` | 500 | erreur non classée (journalisée avec `correlation_id`) |

## Mocks

Pour développer un service sans les autres :
- **Consommateur d'un paquet** : `crypto/vectors/packet-v1.json`, avec les clés de test de A et B, contient un fichier CTI1, son empreinte, deux enveloppes et des cas négatifs.
- **Serveur `/exchange/v1`** : `crypto/vectors/request-signing-v1.json` contient une requête signée valide et ses variantes refusées.
- **Front et services** : `examples/valid/*.json` sont des réponses plausibles et cohérentes entre elles (mêmes `org_id`, `publication_id` et empreinte).

Les clés de `crypto/vectors/test-keys/TEST-ONLY-*` sont publiques par construction. Elles ne doivent jamais être chargées hors des tests.
