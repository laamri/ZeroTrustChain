# Consulter les évaluations — US-045

La fiche de publication présente les avis confirmés des organisations pour une version
précise. Un avis reste une appréciation attribuée : ni une empreinte valide, ni le nombre
d'avis, ni leur accord ne prouvent qu'une menace est réelle. La saisie d'un avis relève du
[parcours US-044](assessments.md).

## Lire et comparer

Depuis **Catalogue partagé → Ouvrir la fiche**, lire la section **Évaluations des partenaires**.
Elle est disponible aux lecteurs, analystes et admin-org habilités sur cette version, même
sans lancer une nouvelle réception. Le producteur et les destinataires peuvent aussi ouvrir
la **Chronologie**, puis choisir la **Version des évaluations**.

Chaque carte conserve l'identifiant d'organisation du registre, son nom d'annuaire lorsqu'il
est disponible, la version, le verdict, la confiance de cet avis et la date d'enregistrement.
Deux avis différents restent visibles ensemble. L'avertissement invite à lire leurs
observations ; aucun score de réputation, classement ou verdict de majorité n'est calculé.
Une panne d'annuaire ne remplace jamais l'auteur par un nom inventé : son identifiant reste affiché.

Trois informations restent distinctes :

| Information | Ce qu'elle permet d'observer |
|---|---|
| Confiance annoncée par le producteur | Appréciation et contexte du renseignement initial, visibles dans sa prévisualisation |
| Intégrité vérifiée | Concordance du paquet avec l'empreinte de référence, authentification du contenu ; aucune preuve de véracité |
| Évaluations des partenaires | Avis attribués à leurs organisations sur la version choisie, avec confiance propre à chaque avis |

Les avis sont lus **directement dans AssessmentRegistry**, via une lecture bornée à la
version choisie (33 avis au plus). Une transaction pending ne figure pas dans ce résultat.
L'état de la chronologie est montré séparément : index à jour, en retard, dégradé ou inconnu.
Un retard de l'index ne transforme pas une lecture confirmée du registre en transaction pending,
et l'absence d'une entrée d'index n'est pas utilisée comme preuve d'absence d'avis.

Le **Suivi local de mon évaluation** reste séparé des cartes du registre. Il distingue attente,
échec, rejet et reçu local confirmé encore sans relecture concordante dans le registre. Utiliser
**Actualiser les avis** pour relire les sources. Si l'index ne connaît pas encore une version,
la chronologie peut manquer de références de versions ; son avertissement reste affiché.

## Ouvrir une justification

**Ouvrir la justification vérifiée** est proposé lorsque la politique le permet. La politique
US-044 reste limitée à l'évaluateur et au producteur original : un autre destinataire peut
consulter les métadonnées d'avis sans recevoir leur justification. Une possibilité d'ouverture
ne garantit pas que le fichier ou le service distant soit disponible.

Avant toute restitution, le service :

1. Relit la preuve de version, les droits courants et le statut de son organisation.
2. Retrouve l'avis confirmé et son empreinte dans le registre ; le navigateur ne fournit
   ni URL distante, ni audience, ni empreinte à utiliser comme référence.
3. Résout le service de l'évaluateur dans l'annuaire vérifié, puis réutilise l'échange HTTPS
   signé et anti-rejeu existant. HTTP, redirections et origines non valides sont refusés.
4. Compare le hash du fichier chiffré au hash du registre **avant** de demander l'enveloppe
   et de déchiffrer. L'enveloppe doit appartenir à l'organisation appelante et à son kid local.
5. Authentifie le paquet CTI1 avec le profil d'évaluation explicite. Publication, version,
   évaluateur, producteur original, verdict et confiance doivent correspondre à la preuve.
6. Relit encore les droits et l'avis avant de rendre le texte, sans cache du clair.

Une justification non autorisée, altérée, illisible, associée à un autre avis ou devenue
inaccessible pendant la lecture n'est pas affichée. Une nouvelle ouverture ou actualisation
efface le détail précédent ; un changement de version invalide les réponses tardives de
l'ancienne version. Le frontend contrôle aussi l'identité et la concordance des empreintes
avant affichage et rend le texte sans interpréter de HTML.

Un retrait de publication laisse les avis historiques consultables pour les organisations
encore habilitées aux métadonnées, mais interdit une nouvelle transmission de justification.
Les copies déjà vues et conservées par un utilisateur ne peuvent pas être effacées à distance.

## Interfaces et erreurs

| Route | Fonction |
|---|---|
| `GET /api/v1/chain/proofs/{publication_id}/versions/{version}/assessments` | Métadonnées confirmées d'une version existante, lecteur/analyste/admin-org et appelant `service:sharing` |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/assessments` | Cartes des avis pour une version autorisée, sans contenu de justification |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/assessments/{assessor_org_id}/justification` | Détail après accès et vérifications cryptographiques |

Les interfaces existantes de chronologie et de suivi local fournissent l'état d'index et
de la tâche. Elles restent distinctes de la liste confirmée du registre. Les contrats et
la matrice des rôles versionnée décrivent toutes les routes ; les réponses Sharing portent
`Cache-Control: no-store`. Aucun nouveau secret ni stockage de justification n'est créé.

Une référence mal formée donne 422 ; une version ou un détail inaccessible 404 ; un retrait
bloquant le détail 410 ; un échec d'intégrité/contexte 409 `CONFLICT`. Un registre, annuaire
ou service distant indisponible donne 503. Une réponse de registre incohérente n'est jamais
transformée en liste vide ou partiellement affichée. Le texte des refus reste générique.

## Recettes

Les dépendances et les comptes synthétiques sont ceux du [guide US-044](assessments.md).

```text
node contracts/scripts/run.mjs build --force
python scripts/e2e_assessments.py --partner-view
npm --prefix web test
npm --prefix web run build
node scripts/e2e_assessment_view_ui.mjs
```

La recette du registre démarre son propre Hardhat, les vrais contrats et deux services
blockchain HTTP isolés. Elle vérifie un index volontairement non à jour, l'exclusion d'une
vraie transaction pending, deux avis différents après minage et l'ouverture du détail par
le producteur via l'API Sharing. Une altération du transport est refusée avant récupération
de l'enveloppe. La configuration normale d'US-044 reste disponible sans `--partner-view`.

Le parcours navigateur demande Playwright et un navigateur installé ; utiliser au besoin
`ZTC_PLAYWRIGHT_MODULE` et `ZTC_BROWSER_CHANNEL` (défaut local `msedge`). Il utilise React
compilé et des réponses API synthétiques, dont refus, hash incohérent et réponse tardive.
Rapports : `reports/us045-assessment-view.json`, `reports/us045-ui.json` ; capture entièrement
synthétique dans `Docs/evidence/US-045/`.

Les transports vers les Sharing de fixture et l'annuaire sont simulés, avec signatures et
chiffrement réels ; les deux services blockchain et les contrats sont réels. Aucun MISP,
Besu QBFT, secret d'opérateur ou service payant n'est utilisé. Les processus et données
temporaires appartiennent uniquement à la recette. Relecture indépendante et qualification
sur la topologie cible restent nécessaires avant Done.
