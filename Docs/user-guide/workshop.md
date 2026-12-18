# Atelier A → B avec données synthétiques

But : une personne autre que l'auteur du guide suit ce parcours et remplit la [fiche de relecture](review.md). Prévoir un laboratoire isolé ; ne pas utiliser un événement réel. Les captures ci-dessous proviennent d'une répétition automatisée de l'interface avec API simulées. **L'atelier humain utilise les vraies instances préparées par l'opérateur.**

## Préparation par l'opérateur

Avant de remettre l'atelier au collègue, compléter ces valeurs dans sa fiche privée de laboratoire. Aucun mot de passe ou jeton ne doit être placé dans le dépôt ou dans le compte rendu :

| Élément à remettre | Condition de départ |
|---|---|
| Adresses A, B, coordinateur | Accessibles ; HTTPS et certificat du laboratoire valides hors développement |
| Admin A et B | Comptes actifs, rôle `org_admin`, affectés chacun à leur organisation |
| Analyste A et B | Comptes actifs, rôle `contributor` ; identifiants proposés `analyste-atelier-a` et `analyste-atelier-b` |
| Lecteur B | Compte actif `reader`, proposé `lecteur-atelier-b` |
| Coordinateur | Compte actif `coordinator`, sur l'instance de coordination |
| Membres A et B | Admis et actifs au registre ; points d'échange HTTPS, clés de signature et de chiffrement provisionnés et vérifiés |
| MISP A et B | Connecteurs diagnostiqués avec succès par leur admin ; registre et stockage disponibles |
| Audience | Identifiant réel de B copié depuis l'annuaire vérifié, distinct de celui de A |
| Événement atelier dans MISP A | Deux domaines ci-dessous, propriété de A, aucun commentaire ou objet réel ; TLP:AMBER, distribution Communauté (`1`), attributs hérités (`5`) |

Le [jeu de données](dataset.json) donne titre, date et domaines de référence. Ce fichier décrit l'exemple ; **ce n'est pas un fichier d'import MISP**. Les UUID et identifiants `0xaa…`/`0xbb…` sont illustratifs : relever ceux réellement créés et admis dans le laboratoire.

Créer l'événement par **Renseignements → Créer un événement local** ou dans MISP A : titre `Atelier US-056 — observation synthétique A vers B`, date `2026-12-18`, menace **Non défini**, domaines `atelier.example.org` et `non-partage.example.org`, IDS désactivé. La création par l'interface conserve la diffusion organisation : l'opérateur doit ensuite ajouter `tlp:amber` et régler, **pour cet exemple synthétique seulement**, la distribution de l'événement sur Communauté et celle des attributs sur Hérité de l'événement dans MISP. Vérifier que **Préparer un partage** est disponible ; aucun compte ni secret supplémentaire n'est nécessaire dans ce guide.

Pour l'atelier d'adhésion, utiliser une demande fictive supplémentaire et les clés publiques du laboratoire ; ne pas redéposer A ou B déjà admises. Pour l'atelier de comptes, prévoir un collaborateur jetable supplémentaire afin de ne pas désactiver les comptes utilisés pour la suite.

## 1. Vérifier les accès

1. Le coordinateur ouvre **Adhésions** et retrouve une demande fictive. Suivre le [chapitre adhésion](README.md#3-adhérer-au-consortium) pour distinguer dépôt, preuve de contrôle, décision et confirmation. Si aucune demande n'est préparée, noter cette étape comme non réalisée ; ne pas inventer d'admission.
2. L'admin A ouvre **Équipe**, invite le collaborateur jetable comme lecteur et remet son lien en privé. Le collègue active le compte, puis l'admin change son rôle et le désactive. Vérifier que l'ancienne session est refusée. Ne pas capturer le lien ou le mot de passe.
3. Ouvrir **Annuaire et clés** et relever l'identifiant réel de B et sa clé vérifiée.

## 2. A prépare un seul attribut

1. Se connecter comme analyste A. Dans **Renseignements**, rechercher `Atelier US-056`, puis **Ouvrir**. Vérifier le titre et les deux domaines.
2. Dans **Préparer un partage**, cliquer une fois sur **Préparer le brouillon** sans sélection ni destinataire : l'erreur doit demander une correction, sans annoncer un brouillon prêt.
3. Cocher uniquement `atelier.example.org`. Laisser `non-partage.example.org` décoché. Conserver les étiquettes descriptives ; aucune technique ATT&CK n'est nécessaire pour cet atelier.
4. Dans **Destinataires**, coller l'identifiant réel de B, un par ligne. Préparer le brouillon.
5. Dans l'aperçu figé, vérifier **un seul attribut**, B comme destinataire vérifié, le TLP et la diffusion conservés. Si le deuxième domaine est présent, s'arrêter et corriger avant publication.

![Sélection d'un domaine et d'une audience fictive](images/preparation.png)

Dans la capture, l'identifiant de B est une constante synthétique. Sur les instances réelles, utiliser celui relevé dans l'annuaire.

## 3. A publie et transmet la référence

1. Cliquer **Publier** une fois. Suivre les étapes ; patienter jusqu'à **Disponible** avec transaction confirmée et paquet disponible.
2. Relever l'identifiant de publication et la version `1`. Transmettre ces références à B, sans fichier clair ni clé privée.
3. Dans **Chronologie**, afficher cette publication ; vérifier l'entrée confirmée de v1. Une attente ou un échec doit rester noté comme tel dans la recette.

![Aperçu figé et publication disponible, simulation](images/publication.png)

## 4. B récupère, vérifie puis importe

1. Se déconnecter de A et ouvrir l'adresse B comme analyste B. **Catalogue partagé → Ouvrir la fiche** de la publication repérée à l'étape précédente.
2. Vérifier le producteur A, la version, le statut actif et la référence de preuve ; choisir **Récupérer et vérifier**.
3. Attendre **Vérifiée**. Lire les sections **Intégrité**, **Provenance**, **Restrictions** et **Confiance annoncée par le producteur**. Expliquer à voix haute pourquoi elles ne prouvent pas une menace réelle.
4. Vérifier que le contenu contient `atelier.example.org` et pas `non-partage.example.org`.
5. Choisir **Importer dans mon MISP**, attendre **Importée** et noter l'identifiant MISP de B. Dans MISP B, vérifier le domaine sélectionné et la diffusion organisation. La répétition d'une consultation ne doit pas créer un deuxième import de la même réception.
6. Recharger la page et rouvrir la fiche : **Consulter la réception importée** retrouve la réception terminée. Avec le lecteur B, vérifier que la fiche de métadonnées reste consultable, sans action de récupération ou d'import.

![Contenu sélectionné, provenance et résultat d'import synthétiques](images/import.png)

## 5. Vérifier un refus sans toucher aux données réelles

L'opérateur peut lancer la répétition isolée ci-dessous pour montrer les deux erreurs : empreinte altérée → aucun contenu ni bouton d'import ; MISP indisponible → erreur explicite, puis reprise d'import. Elle n'arrête aucun service du laboratoire et ne modifie aucun paquet réel. Pour valider ces refus sur les vraies API, utiliser la [recette de sécurité dédiée](../security-acceptance.md) dans son environnement prévu.

![Paquet synthétique refusé pour empreinte différente](images/refus.png)

## 6. Lire une correction, des avis et un retrait

Avec la même publication, suivre le [chapitre versions, retrait et évaluations](README.md#6-versions-retrait-et-évaluations) : corriger le domaine dans MISP A, publier v2 après confirmation des destinataires, comparer et importer explicitement chez B. Ajouter auparavant une annotation locale à l'événement v1 dans MISP B et vérifier qu'elle reste dans cet ancien événement. Relever les deux identifiants liés.

B peut ensuite évaluer la version reçue, et A lire l'avis confirmé et sa justification autorisée. Vérifier la version sélectionnée et distinguer la confiance du producteur de celle de l'avis. Enfin A retire la publication et attend la confirmation : B ne peut plus recevoir de nouvelle transmission, mais sa copie MISP et les preuves historiques subsistent. Ne pas effacer cette copie pour simuler une révocation.

Consigner les étapes réellement effectuées, les écarts et les blocages dans la [fiche de relecture](review.md). La présence de captures automatisées ne valide pas à elle seule cette étape humaine.

## Répétition automatisée des écrans

Depuis la racine du dépôt, avec Node, les dépendances de `web` et Playwright installés :

```powershell
npm --prefix web ci
npm --prefix web run build
$env:ZTC_PLAYWRIGHT_MODULE = 'C:/chemin/vers/node_modules/playwright/index.mjs'
$env:ZTC_BROWSER_CHANNEL = 'msedge'
node scripts/e2e_user_guide_ui.mjs
```

Le module peut aussi être résolu par le nom `playwright` si installé dans l'environnement Node. Utiliser `chromium` comme canal s'il est installé à la place d'Edge. La commande écrit les captures de ce guide et `reports/us056-ui.json`. Elle ne teste ni connexion réelle, ni admission, ni MISP, ni registre ; elle répète les écrans du parcours et ses erreurs avec des réponses synthétiques. Les scénarios de correction et d'avis ont leurs recettes dédiées dans les liens du guide.
