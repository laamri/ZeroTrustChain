# Signature des requêtes inter-organisations — CTI-SHARE/v1

Statut : **proposé** (ADR-001). Vecteurs : `vectors/request-signing-v1.json`. Schéma : `schemas/request-signature.schema.json`.

S'applique à toutes les routes `/exchange/v1/*` et à l'annuaire. Le transport est **TLS 1.2 ou plus** (1.3 recommandé), avec authentification du serveur ; le mTLS reste une extension. La signature authentifie l'**organisation** appelante. L'utilisateur est tracé dans l'audit local du demandeur.

## 1. En-têtes

| En-tête | Contenu |
|---|---|
| `CTI-Share-Org` | org_id du demandeur (bytes32 hex) |
| `CTI-Share-Kid` | identifiant de la clé Ed25519 publiée dans l'annuaire |
| `CTI-Share-Date` | `YYYY-MM-DDTHH:MM:SSZ`, UTC, à la seconde |
| `CTI-Share-Nonce` | 16 octets CSPRNG, base64url sans padding (22 caractères) |
| `CTI-Share-Content-SHA256` | SHA-256 hex du corps exact (corps vide : `e3b0c442…b855`) |
| `CTI-Share-Signature` | Ed25519 (64 octets), base64url sans padding (86 caractères) |

## 2. Chaîne signée

Dix lignes séparées par `\n` (sans `\n` final), UTF-8 :

```
CTI-SHARE/v1
<chain_id>
<org_id du demandeur>
<kid>
<org_id du destinataire>
<MÉTHODE en majuscules>
<cible : chemin + query, telle qu'émise, sans schéma ni hôte>
<sha256 hex du corps>
<date>
<nonce>
```

Les champs `chain_id` et `org_id du destinataire` empêchent de rejouer la requête sur un autre réseau ou contre une autre organisation. `kid` empêche la confusion de clés lors d'une rotation. Un champ contenant `\n` est refusé.

## 3. Vérification par le serveur (ordre imposé)

1. En-têtes présents et conformes au schéma → `UNAUTHENTICATED` sinon.
2. `|now − date| ≤ 120 s` → `CLOCK_SKEW` sinon.
3. Recalculer le SHA-256 du corps reçu et le comparer à l'en-tête → `SIGNATURE_INVALID` sinon.
4. Clé `(org_id, kid)` présente dans l'annuaire et non révoquée → `SIGNATURE_INVALID` sinon.
5. Vérifier la signature Ed25519 sur la chaîne **reconstruite par le serveur**, avec son propre `chain_id` et son propre org_id comme destinataire → `SIGNATURE_INVALID` sinon.
6. Couple `(org_id, nonce)` jamais vu dans les 600 dernières secondes, puis le mémoriser → `REPLAY_DETECTED` sinon. Ce contrôle a lieu **après** la signature, pour qu'un tiers ne puisse pas remplir le cache.
7. Statut **actuel** de l'organisation dans `OrganizationRegistry` = `active` → `ORG_NOT_ACTIVE` sinon.
8. Droits de la publication : demandeur dans `recipients`, version non retirée → `ACCESS_DENIED` / `PACKAGE_UNAVAILABLE`.

Les étapes 2 à 6 ne divulguent pas, dans le message d'erreur, laquelle a échoué au-delà du code.

## 4. Horloge

Toutes les machines du laboratoire sont synchronisées en NTP. La fenêtre de ±120 s et la rétention de 600 s des nonces sont des paramètres de configuration. La rétention doit rester ≥ 2 × la fenêtre.
