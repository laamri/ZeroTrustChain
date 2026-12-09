# US-016 / SCRUM-28 — Créer et habiliter les collaborateurs de son entreprise

**Statut : implémenté localement, relecture à faire.** Branche `SCRUM-28-us-016-collaborateurs` depuis `develop` (US-009 et US-015 fusionnées). Aucun statut Jira modifié.

Code : [collaborators.py](../../../services/gateway/app/collaborators.py), table `activations` et opérations associées dans [store.py](../../../services/gateway/app/store.py), limitation dans [ratelimit.py](../../../services/gateway/app/ratelimit.py), `ACTIVATION_TTL_SECONDS` dans [config.py](../../../services/gateway/app/config.py). Écran : `Collaborators`, `InvitationNotice` et `ActivationForm` dans [main.jsx](../../../web/src/main.jsx), logique pure dans [collaborators.js](../../../web/src/collaborators.js). Contrat : [gateway.openapi.yaml](../../contracts/v1/openapi/gateway.openapi.yaml) (`listUsers`, `createUser`, `updateUserRole`, `reissueInvitation`, `activateAccount`), matrice des rôles régénérée. Tests : [test_collaborators.py](../../../services/gateway/tests/test_collaborators.py), [collaborators.test.mjs](../../../web/tests/collaborators.test.mjs).

| Critère | Statut | Preuve |
|---|---|---|
| 1. Un compte activé rejoint uniquement l'organisation de son invitation avec le rôle prévu | **réel (local)** : passerelle org-a lancée hors Docker derrière Vite ; invitation d'un analyste depuis l'écran, ouverture du lien dans un autre onglet, activation → « actif dans Organisation A », rôle contributeur ; le jeton est retiré de la barre d'adresse au chargement. **Tests** : session ouverte après activation porte l'org A et le rôle prévu ; le même identifiant est refusé sur la passerelle B ; un jeton émis par A n'active rien chez B. |
| 2. Un jeton expiré ou déjà utilisé ne permet pas une seconde activation | **réel (local)** : rejouer le lien après activation → 401. **Tests** : réutilisation → 401 ; expiration (horloge avancée au-delà de la durée, et invitation expirée en base) → 401 et statut « invitation expirée » ; nouvelle invitation → l'ancienne est invalide ; mot de passe non conforme → 422 sans consommer le jeton ; 5 échecs → 429. Jeton absent du fichier SQLite (empreinte seulement) et des réponses de liste. |
| 3. La désactivation bloque la session existante | **réel (local)** pour la désactivation depuis l'écran. **Tests** : session ouverte puis désactivation → la session suivante répond 401 et la connexion est refusée ; un changement de rôle ferme aussi les sessions (nouvelle connexion avec le nouveau rôle) ; désactiver un invité annule son invitation. |
| 4. Un admin-org ne peut se donner le rôle coordinateur ni administrer un collaborateur de B | **Tests** : `coordinator` refusé en création et en modification (422) ; un admin ne modifie pas son propre compte (409/422) ; un `user_id` de B → 404 sur A et le compte de B reste intact ; la session de l'admin de B est refusée par A (401) ; lecteur et analyste → 403 sur toutes les routes. |

Commandes :

```
cd services/gateway && python -m pytest -q      # 104 tests, dont 34 pour US-016
cd web && npm test                              # 19 tests, dont 6 pour US-016
python tools/contracts/validate.py              # 108/108
```

Décisions :

- Invitation = compte désactivé avec un mot de passe provisoire aléatoire jamais communiqué : aucune migration de la table `users`, et le compte reste inutilisable avant activation.
- Lien dans le fragment (`/#activation=…`) : le jeton n'est envoyé au serveur que dans le corps de la requête d'activation, jamais dans une URL journalisée ni dans l'en-tête Referer.
- Réactiver un compte jamais activé est refusé (409) : il faut une nouvelle invitation.
- Ajout au contrat de `GET /api/v1/auth/users`, `POST /api/v1/auth/users/{user_id}/invitation` et `POST /api/v1/auth/activations` ; la réponse de `createUser` porte maintenant l'invitation.
- `test_relay_roles.py` attendait 404 pour `POST /api/v1/auth/users` (« route non livrée ») : l'assertion reflète désormais la route livrée.

Limite connue : l'écran propose « Nouvelle invitation » aussi pour un compte désactivé déjà activé ; la passerelle le refuse avec un message clair (409).
