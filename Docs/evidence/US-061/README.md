# US-061 (SCRUM-71) — Naviguer dans l'application par une barre de navigation et des pages dédiées

Story ajoutée au backlog pour la présentation : toutes les fonctions s'empilaient sur une page unique de 760 px.

## Livré (`web/`)
- **Coque applicative** (`App`, `Shell`, `Sidebar`, `Topbar` dans `src/main.jsx`) : barre latérale (logo, organisation courante, sections « Partage CTI », « Confiance », « Administration »), en-tête (utilisateur, rôle, déconnexion), contenu en cartes, barre repliable sous 900 px.
- **Navigation par fragment** (`src/nav.js`, module pur) : `#/`, `#/renseignements`, `#/catalogue`, `#/annuaire`, `#/blockchain`, `#/equipe`, `#/consortium`, `#/etat`. Retour/avant du navigateur conservés ; le jeton `#activation=…` (US-016) n'est jamais lu comme une route.
- **Filtrage par la matrice des rôles** : une entrée n'apparaît que si au moins une opération requise est permise ; une URL interdite affiche « Accès non autorisé », une URL inconnue « Page introuvable » (jamais de substitution silencieuse). Le serveur reste la seule protection.
- **Tableau de bord** : bandeau d'accueil, identité, nombre d'espaces accessibles, raccourcis, actions de la matrice des rôles.
- **Écran public** (connexion, activation, adhésion) en deux colonnes avec présentation de la plateforme.
- **Icônes** au trait dessinées localement (`src/icons.jsx`) : aucune dépendance ajoutée.
- **Correction** : l'écran `Collaborators` (US-016) n'était plus affiché depuis une fusion ; il est de nouveau accessible dans « Équipe » (org_admin).
- La page « Blockchain » est réservée à US-062 (opération `getChainNetwork`) : invisible tant que la matrice ne la définit pas.

Aucun comportement métier modifié : les panneaux existants sont repris tels quels dans leur page.

## Tests
- `tests/nav.test.mjs` (9) : analyse des fragments, unicité des routes, visibilité par rôle (lecteur, administrateur, coordinateur, rôle inconnu), routes interdites/inconnues, sections vides masquées.
- `npm test` : 77/77 ; `npm run build` OK.
- Vérification visuelle avec un serveur Vite et des réponses factices (non versionnés) : tableau de bord, Renseignements, refus sur `#/consortium` pour un org_admin.

## Limites
- Pas de test de rendu React automatisé (le projet n'a pas de bibliothèque de test DOM) ; la logique de navigation est testée en module pur.
