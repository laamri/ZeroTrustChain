# Guide des utilisateurs et administrateurs

Ce guide explique comment partager une observation de l'organisation A vers B, puis l'interpréter. Il vise les utilisateurs du laboratoire ZeroTrustChain. **Version US-056, préparée pour relecture** ; le [compte rendu de recette humaine](review.md) reste à remplir par une autre personne.

Commencer par les rôles ci-dessous, puis suivre l'[atelier A → B](workshop.md). Les captures montrent l'interface compilée avec des réponses API synthétiques ; elles ne prouvent pas un échange entre instances réelles. Le [dossier de preuves](../evidence/US-056/README.md) précise les vérifications effectuées.

## 1. Se connecter au bon espace

L'opérateur remet les adresses de A, B et du coordinateur, ainsi que votre compte, par le canal prévu par l'équipe. Utiliser l'adresse de son organisation, vérifier le certificat HTTPS du laboratoire et se connecter. Un compte A n'est pas un compte B. Sur le poste de développement, les adresses sont `http://org-a.localhost:5173`, `http://org-b.localhost:5173` et `http://org-d.localhost:5173` ; ce sont des adresses locales, pas les adresses d'un déploiement distant.

Sur le **Tableau de bord**, contrôler son rôle et son organisation avant toute action. Utiliser **Se déconnecter** avant de changer de compte. Ne jamais joindre mot de passe, cookie, lien d'activation, jeton de suivi ou clé privée à une capture ou un ticket. Pour préparer le laboratoire, l'opérateur suit le [démarrage](../../README.md#démarrer-lenvironnement-de-développement-us-002) et la [recette HTTPS](../../infra/recipe/README.md).

## 2. Qui peut faire quoi ?

Les droits dépendent aussi de l'organisation, de son statut courant et des destinataires de la version. Un rôle seul ne donne pas accès à toutes les publications.

| Rôle affiché | Actions habituelles | Limite à retenir |
|---|---|---|
| Coordinateur (`coordinator`) | Instruire les adhésions, décider l'admission, suspendre une organisation, consulter les diagnostics autorisés | Ce rôle n'accorde pas automatiquement les actions CTI d'un analyste ni la gestion des collaborateurs d'une entreprise |
| Administrateur de l'organisation (`org_admin`) | Inviter et habiliter ses collaborateurs, configurer son MISP et sa clé publique ; effectuer les actions CTI autorisées | Administrer A ne permet pas d'administrer B ni de s'attribuer le rôle coordinateur |
| Analyste (`contributor`) | Créer et enrichir un événement local, préparer et publier, récupérer et importer, évaluer | Pas de gestion des comptes ni d'adhésion ; restrictions de diffusion et audience toujours vérifiées |
| Lecteur (`reader`) | Consulter les événements locaux, les métadonnées accessibles, les preuves et les avis autorisés | Pas de création, publication, récupération de nouveau paquet, import ou soumission d'avis ; une prévisualisation déjà disponible reste soumise aux contrôles d'accès |

Les menus cachent les actions indisponibles. Les services contrôlent les droits à chaque demande. La [matrice des rôles](../contracts/v1/role-matrix.md) constitue la référence détaillée.

## 3. Adhérer au consortium

Le représentant d'une entreprise ouvre l'espace du coordinateur sans session et utilise le formulaire de demande d'adhésion. L'opérateur doit avoir préparé le point d'échange **HTTPS**, les clés **publiques** de chiffrement RSA 3072 et de signature Ed25519, leurs identifiants et le compte de publication. Ne jamais coller leurs clés privées dans la plateforme.

1. Renseigner raison sociale, contact, nom d'affichage, point d'échange, clés publiques et compte de publication ; choisir **Déposer la demande**.
2. Conserver l'identifiant et le jeton de suivi dans le stockage protégé de l'équipe. Le jeton est affiché une fois. **Une demande enregistrée n'ouvre aucun droit de partage.**
3. Dans le suivi, saisir identifiant et jeton, puis **Consulter**. Utiliser **Obtenir le message à signer** ; faire signer ce message exact par le détenteur du compte, dans son outil local, puis **Envoyer la preuve**. Aucun transfert de clé privée n'est nécessaire.
4. Le coordinateur se connecte, ouvre **Adhésions**, puis **Voir**. Il vérifie l'identité et les justificatifs hors plateforme, le contrôle du compte, les clés et le point d'échange. Il renseigne identifiant court, vérification des justificatifs et motif, puis **Approuver** ou **Refuser**.
5. Si la transaction attend, utiliser **Actualiser l'état de la transaction**. Une demande en cours d'approbation ne vaut pas admission confirmée. Attendre l'organisation active dans le registre et l'annuaire avant le partage.

![File d'adhésion synthétique du coordinateur](images/adhesions.png)

Illustration : une demande fictive en attente. Elle ne montre aucun jeton. Une erreur de saisie demande une correction ; un doublon demande de retrouver la demande existante ; une limitation demande d'attendre le délai indiqué. Ne pas répéter les dépôts pour contourner l'attente.

## 4. Administrer les collaborateurs et les accès

Dans son organisation, l'admin ouvre **Équipe**, saisit un identifiant et choisit **Lecteur**, **Analyste (contributeur)** ou **Administrateur de l'organisation**, puis **Inviter**. Il remet le lien affiché à son seul destinataire par un canal protégé, puis **J’ai remis le lien**. Le destinataire ouvre le lien sur la bonne organisation, choisit et confirme un mot de passe d'au moins 12 caractères, puis **Activer mon compte** et se connecte.

Le lien est à usage unique et expire à la date indiquée. En cas de lien expiré ou déjà utilisé, demander une nouvelle invitation ; ne pas publier le lien pour obtenir de l'aide. L'admin peut changer le rôle d'un autre compte ou le **Désactiver** : les sessions concernées sont invalidées et une nouvelle connexion est nécessaire. Il ne modifie pas son propre compte depuis cette liste. Pour un compte déjà activé puis désactivé, utiliser **Réactiver** ; un invité jamais activé nécessite une nouvelle invitation.

![Gestion de trois comptes fictifs, sans lien d'invitation](images/collaborateurs.png)

Dans **Annuaire et clés**, l'admin vérifie l'identifiant et l'empreinte de la clé publique provisionnée de son organisation avant de la publier dans l'annuaire. Un analyste y retrouve l'identifiant d'organisation de son destinataire. Un nom d'affichage ne suffit pas à choisir une audience. En cas de clé absente, expirée ou incohérente, faire intervenir l'admin et le coordinateur avant de préparer le partage.

## 5. Préparer, publier, recevoir et importer

L'[atelier A → B](workshop.md) donne les données, les comptes à préparer et chaque action avec le résultat attendu. Les étapes sont :

1. A ouvre **Renseignements**, recherche son événement puis **Ouvrir**. Dans **Préparer un partage**, il coche uniquement les attributs à transmettre et saisit les identifiants d'organisation des destinataires.
2. **Préparer le brouillon** produit un aperçu figé. Vérifier contenu exact, restrictions et destinataires avant **Publier**. Un changement ultérieur dans MISP ne change pas cet aperçu.
3. Attendre **Disponible**. Une transaction soumise ou une preuve confirmée avec paquet indisponible ne suffit pas à annoncer que le contenu est récupérable.
4. B ouvre **Catalogue partagé**, **Ouvrir la fiche**, puis **Récupérer et vérifier**. Lire séparément intégrité, provenance, restrictions, confiance annoncée et contenu.
5. B décide explicitement **Importer dans mon MISP**. Attendre **Importée** et relever l'identifiant MISP. Une prévisualisation vérifiée n'est pas encore un import.

Créer un événement depuis l'interface le conserve initialement dans le MISP local, non publié, avec diffusion « Organisation seulement ». Il ne devient pas partageable par le seul clic **Publier**. Seul le responsable autorisé peut revoir ses restrictions dans MISP. Ne jamais élargir la diffusion d'un renseignement réel simplement pour débloquer un bouton.

## 6. Versions, retrait et évaluations

### Corriger sans écraser

Le producteur corrige d'abord son événement dans MISP, puis ouvre **Chronologie**, saisit l'identifiant de publication et **Afficher la chronologie**. Depuis la dernière version active, **Corriger cette publication…** charge le contenu actuel. Il vérifie la sélection, confirme les destinataires, prépare et publie la correction. La nouvelle version conserve le même identifiant de publication et un numéro supérieur ; l'ancienne preuve et l'ancien paquet demeurent.

Le destinataire récupère la nouvelle version depuis sa fiche. Il compare ajouts, retraits et modifications ; il coche **J’accepte cette correction comme nouvelle version liée, en conservant mon analyse locale.**, puis **Accepter et importer v2** (ou le numéro affiché). Un nouvel événement lié est créé : l'ancien événement et ses annotations locales sont conservés. La correction n'est jamais importée automatiquement. Voir le [parcours détaillé des versions](../evidence/US-042/README.md).

![Entrée de version confirmée dans la chronologie](images/chronologie.png)

### Retirer une publication

Le producteur utilise **Retirer cette publication…** dans la chronologie, renseigne un motif local puis confirme la demande. Attendre sa confirmation avant de considérer le retrait effectif ; suivre l'état affiché. Le retrait bloque les nouvelles transmissions, mais conserve les preuves et l'historique consultables selon les droits courants. Le producteur ne peut pas effacer à distance les copies déjà déchiffrées, exportées ou importées dans MISP chez un partenaire.

Retirer une audience ou suspendre une organisation vise également ses accès futurs ; ce n'est pas une révocation des connaissances déjà reçues. Prévenir les partenaires concernés suivant la procédure de l'équipe si une copie doit être corrigée ou supprimée par leurs soins.

### Lire et soumettre un avis

Après une réception vérifiée, un analyste autorisé peut soumettre un verdict, sa confiance et une justification depuis le formulaire d'évaluation. Attendre la confirmation ; le suivi local d'une transaction en attente n'est pas encore un avis confirmé du registre. Voir les [conditions d'évaluation](../assessments.md).

Dans la fiche ou la **Chronologie**, consulter les cartes **Évaluations des partenaires** et choisir la **Version des évaluations**. Chaque avis garde son auteur, son verdict et sa confiance propres. Des désaccords restent visibles ; aucune majorité ne transforme le renseignement en vérité. L'index peut être en retard : lire l'avertissement et actualiser plutôt que conclure à une absence définitive d'avis.

**Ouvrir la justification vérifiée** n'apparaît que lorsque la politique le permet. L'évaluateur et le producteur original peuvent recevoir la justification ; un autre destinataire peut lire l'avis sans pouvoir ouvrir ce détail. Une justification inaccessible ou altérée n'est pas affichée. Le [guide des évaluations partenaires](../partner-assessments.md) précise cette politique.

![Avis contradictoires synthétiques, capture de référence US-045](../evidence/US-045/partner-opinions.png)

Cette dernière capture provient de la recette US-045 ; les autres illustrations sont produites par la recette US-056. Toutes utilisent des données synthétiques.

## 7. Ce qu'une preuve permet de conclure

| Question | Ce que l'on vérifie | Ce que cela ne démontre pas |
|---|---|---|
| Intégrité | Le paquet correspond à l'empreinte et passe les contrôles cryptographiques | Que son contenu décrit une menace réelle |
| Attribution / provenance | La publication est rattachée à une organisation et une version enregistrées | Que son auteur est infaillible, ni que son compte n'a jamais été compromis |
| Véracité / qualité | L'analyste confronte observations, contexte, date et avis attribués | Une vérité automatique déduite d'un hash, d'un niveau de confiance ou d'un vote |
| Retrait / accès | Les droits courants autorisent ou refusent une nouvelle transmission | L'effacement des copies déjà déchiffrées ou une disponibilité permanente du fichier |

Un domaine de l'atelier est fictif ; sa présence dans un paquet valide ne justifie aucun blocage de sécurité. Hors atelier, qualifier l'observation avant exploitation et respecter ses restrictions. Ce guide ne délivre aucune certification ou conformité réglementaire automatique.

## 8. Comprendre une erreur

| Situation affichée | Action de l'utilisateur |
|---|---|
| Session expirée / compte désactivé | Se reconnecter sur la bonne organisation ; si refus, contacter son admin |
| Rôle interdit | Faire vérifier son habilitation ; changer d'URL ne change pas les droits |
| Événement non partageable / TLP absent ou trop restrictif | Revoir la diffusion avec le responsable de l'information ; conserver les restrictions tant qu'aucune décision n'est prise |
| Clé destinataire absente ou non vérifiée | Vérifier l'identifiant d'organisation dans l'annuaire avec l'admin ; aucun brouillon ne doit être supposé prêt |
| Aucune preuve accessible / publication introuvable | Vérifier identifiant, version et organisation ; une référence inconnue et une référence non autorisée peuvent produire le même refus |
| Producteur ou registre indisponible | Attendre ; reprendre la tâche existante. La visibilité des métadonnées ne garantit pas l'accès au fichier |
| Empreinte différente / déchiffrement impossible | Ne pas importer ; noter l'identifiant de publication, la version et le code d'erreur pour l'opérateur |
| MISP local indisponible | L'import n'est pas confirmé. Rétablir la connexion puis reprendre la réception et réessayer l'import |
| Transaction en attente / index en retard | Actualiser le suivi ; conserver la distinction entre tâche locale et entrée confirmée |

Après interruption, rouvrir la fiche : **Reprendre la réception** reprend une tâche existante ; **Consulter la réception importée** retrouve un import déjà effectué. Ne pas recréer des événements pour chaque tentative. Pour les diagnostics, remettre à l'admin l'heure, l'organisation, l'identifiant de publication/version et la référence de trace affichée, sans joindre de contenu confidentiel. L'admin utilise [Exploitation](../operations.md) et [Audit utilisateur](../evidence/US-059/README.md).
