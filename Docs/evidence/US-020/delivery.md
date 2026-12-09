# Préparation de livraison US-020 / SCRUM-27

Date : 9 décembre 2026. Branche : `feature/public-key-directory-integration`. Révision de recette : `a898ea4277efc25343facca00997c9c71b00870f` avec les changements locaux inventoriés. La recette réelle et les tests ont été acceptés par le demandeur pour préparer la livraison. Aucun nouveau périmètre fonctionnel n'est ajouté pendant cette préparation.

Actualisation du 10 décembre : D14 est techniquement validée pour poursuivre l'intégration, sa validation officielle reste à obtenir en équipe. La version initiale est préservée dans `580c5c2` et `restore/us020-besu-validated-2026-12-10`. Le develop confirmé `5355ac0` est fusionné dans `e879e25`, puis le nouveau `96f86ea5b98895c9092911c234b7a8ed9400140c` dans `171c5d4`, avec le correctif ATT&CK et US-021. L'analyse de `8b84cec` ci-dessous est historique ; les résolutions et résultats courants sont dans [le bilan du 10 décembre](integration-2026-12-10.md). Aucun push ou merge vers develop n'est autorisé ni effectué.

## D14 — texte exact proposé dans ADR-001

### D14. Déclaration initiale depuis une session locale (intégration US-020)

La Gateway émet deux jetons courts distincts à partir de la même session `org_admin` : audience `ztc:sharing` pour l'autorisation locale et audience `ztc:admin` pour la délégation au coordinateur. Cette dernière n'est produite que pour la commande de déclaration ; aucun en-tête de délégation fourni par le navigateur n'est relayé. Sharing vérifie l'égalité utilisateur/organisation/rôle, puis signe la requête ADR-001 avec sa clé privée de requêtes, conservée localement.

La clé privée Ed25519 de **signature des jetons Gateway** est propre à la Gateway et distincte de la clé Ed25519 de **signature des requêtes** de D7. Seule sa clé publique, vérifiée par procédure administrative indépendante, est enrôlée au coordinateur. La signature du compte de D13 ne sert pas à cet enrôlement. Le raccord interne entre membership et annuaire passe par `approved_admission(org_id)` et une source locale validée ; les contrôles du registre restent obligatoires. Procédure et points de coordination : [intégration US-020](../../contracts/public-key-directory/integration.md).

Le texte ci-dessus reproduit D14 sans changement de fond ; seul le lien relatif est adapté au présent document. Le statut général d'ADR-001 reste **Proposé** et aucune signature de relecteur n'est ajoutée.

## Justification et conséquences

L'administrateur possède une session locale validée par sa Gateway. Sharing doit être autorisé localement, tandis que le coordinateur doit vérifier une délégation destinée à son propre service. Deux audiences distinctes permettent ces deux vérifications avec le mécanisme `ServiceTokenIssuer` existant. La signature Ed25519 ADR-001 prouve séparément l'origine de la requête inter-organisations et lie son corps, sa cible, sa chaîne, sa date et son nonce.

Le navigateur envoie une commande `operation_id` ; la Gateway reconstruit l'identité et les délégations. Sharing ne reçoit pas la clé privée Gateway et le coordinateur ne reçoit aucune clé privée de l'organisation. La clé Gateway vérifiée est persistée par l'opérateur du coordinateur ; son remplacement et la rotation demeurent hors du parcours initial. Les délais courts des jetons imposent de repartir d'une session valide lors d'une reprise ; l'opération idempotente reste la même, avec une signature et un nonce nouveaux.

La source locale assemble la projection d'admission confirmée et l'enrôlement vérifié dans le même service admin. Elle évite un aller-retour HTTP sans réduire les contrôles cryptographiques, de compte ou de statut on-chain. L'opérateur doit gérer explicitement le lien entre l'identifiant US-005 et l'identifiant US-015. Le manifeste source, les clés et les kid ne sont pas modifiés. Les empreintes historiques PEM sont reconnues uniquement pour la même clé locale ; la déclaration utilise DER/SPKI et affiche l'écart de métadonnée.

À valider par l'équipe : la double audience et la portée unique de la délégation ; le canal indépendant et les personnes habilitées à attester la clé Gateway ; la conservation de la preuve d'enrôlement ; la liaison explicite des identifiants ; la distinction entre enrôlement initial et future rotation. La recette locale contrôle directement les déploiements ; elle ne valide pas la procédure d'identification d'un opérateur distant.

## Coordinations restantes

| Personne | Périmètre | Décision ou livrable attendu |
|---|---|---|
| Maryam | US-014/US-015 et ADR-001 | Relire D14, confirmer le contrat de projection déjà réutilisé, valider avec Hiba la provenance Gateway et la liaison des identifiants. Aucune réimplémentation de membership. |
| Hiba | Gateway et exploitation blockchain US-012/US-013 | Valider l'usage de ServiceTokenIssuer, la séparation des clés/audiences, les opérateurs habilités et l'empreinte indépendante ; confirmer l'exploitation des manifestes et montages existants. |
| Aya | US-005 | Préparer une migration explicite des métadonnées RSA vers DER/SPKI (génération, vérification, export, cas LF/CRLF), en conservant clés, comptes, org_id et kid. Le raccord compatible actuel ne modifie pas le provisionneur. |
| Maryam | TLS de développement US-014 | Traiter séparément le certificat sans Authority Key Identifier produit par `scripts/dev_admin_tls.py`, refusé en validation stricte Python 3.14. Ajouter les extensions X.509 appropriées, tester la chaîne, puis planifier tout renouvellement avec l'opérateur. Aucun certificat existant remplacé automatiquement. |
| Autre membre de l'équipe | Relecture de livraison | Relire le diff, D14 et les preuves des quatre critères ; enregistrer l'avis humain. L'acceptation de recette du demandeur ne vaut pas signature fictive d'un relecteur. |

La recette supportée reste Python 3.12, version des images/CI du dépôt, avec vérification TLS et CA activées. Il n'existe aucune instruction de désactivation TLS dans la procédure. L'anomalie Python 3.14 n'est pas corrigée dans US-020 et n'est pas masquée par une régénération de certificat. Aucun message, ticket ou commentaire n'est publié au nom des propriétaires.

## Cohérence des critères et des preuves

| Critère SCRUM-27 | Contrôles observés dans les rapports réels |
|---|---|
| 1. Déclaration valide par une organisation active, association au compte vérifiable | A/B membership deposited, EIP-191 account proof, admission confirmed, registry account and active status, admission receipt, admission event matches dossier, administrative Gateway enrollment, authenticated concurrent publication. |
| 2. Pas de remplacement ni d'usurpation | A cannot publish for B, A cannot impersonate B, Missing Gateway delegation refused, Forged Gateway token refused, Reader cannot declare, Implicit replacement refused, Changed body with same operation refused, Gateway replacement refused. |
| 3. Clé/empreinte/version publiques et cohérentes | Provisioned key and preserved kid, A reads B immutable RSA key, Only eight public contract fields returned after Besu restart, Restart preserves sessions and directory, Restart preserves idempotent result, US-005 manifests public keys and kid unchanged. |
| 4. Inactif, clé invalide ou organisation inconnue refusés | Malformed RSA refused, Unapproved valid RSA refused, Wrong fingerprint refused, Wrong algorithm refused, Unknown kid refused, Unknown organization refused, inactive blocks interorganization read, inactive cannot replay successful declaration. |

Les rapports [parcours](besu-journey-2026-12-09.json) et [refus complémentaires](besu-refusals-2026-12-09.json) sont complets, réels, sans mock et réussissent respectivement 52/52 et 36/36 contrôles. Les doublons entre rapports sont assumés ; dix transactions métier distinctes ont des reçus de statut 1. Les preuves simulées restent étiquetées et séparées. Le contrôle de livraison relit les reçus et l'état on-chain sans envoyer de transaction ni relancer la recette.

La déclaration depuis les sessions est prouvée par HTTP réel. Le contrôle visuel antérieur de React reposait sur une fixture publique ; la livraison ne prétend pas disposer d'une recette navigateur connectée à Besu ni d'une validation multi-machines.

## Cible develop actualisée : synchronisation à prévoir

Le fetch de lecture seule du 9 décembre donne `origin/develop = 8b84cec34af9c02782db807359d966c38158b630`, après les fusions US-018 et US-016 et des changements CTI US-010. La branche locale et la recette restent fondées sur `a898ea4`. Aucun merge/rebase n'est exécuté.

Dix fichiers sont modifiés des deux côtés. Une comparaison à trois versions, en fichiers temporaires hors dépôt et avec fins de ligne normalisées, prévoit quatre conflits textuels :

| Fichier | Résolution attendue lors d'une synchronisation explicitement validée |
|---|---|
| `web/package.json` | Conserver toutes les suites existantes et celles d'annuaire, collaborateurs et événements. |
| `web/src/main.jsx` | Conserver les écrans US-016/US-018 et leur logique de session, puis y raccorder DirectoryPanel sans réécrire les autres fonctionnalités. |
| `web/src/style.css` | Conserver les blocs des trois écrans, avec les styles annuaire. |
| `reports/contracts-validation.md` | Régénérer après intégration des contrats/matrices courants ; ne pas choisir un ancien rapport comme preuve du résultat intégré. |

Les six autres fichiers communs sont `Docs/contracts/v1/api-owners.md`, les deux matrices de rôles, `compose.yaml`, `services/gateway/README.md` et `services/gateway/app/main.py`. Leur combinaison textuelle ne présente pas de conflit dans cette prévision ; leur cohérence sémantique devra néanmoins être testée. Conserver notamment les montages MISP séparés A/B et les nouvelles routes Gateway/CTI. Les matrices doivent être revalidées avec les contrats réunis.

Les résultats acceptés ne certifient pas encore cet assemblage avec le nouveau develop. Avant une livraison fusionnable : synchronisation explicitement autorisée, résolutions limitées aux raccords, validation des contrats/matrices, suites US-014/015/016/018 et US-020, build frontend et reprise réelle sur le même Besu si le chemin exécuté change. La présente préparation fournit le diff exact de la branche et un projet de PR vers develop ; elle n'annonce pas une PR déjà fusionnable.

## Diff, contrôle des candidats et exploitation

L'[inventaire final](changed-files-final.txt) couvre fichiers suivis modifiés et nouveaux non ignorés ; `git diff --stat` seul omet ces derniers. La [revue initiale des 49 fichiers](reviewed-files.md) reste historique. Les fonctionnalités, corrections, tests et preuves sont distingués dans l'inventaire de livraison joint au bilan ; un patch complet incluant les nouveaux fichiers est préparé hors Git, sans modifier l'index réel.

Le [contrôle de sécurité final](security-review.json) recherche matériel privé réel, jetons et identifiants de recette, marqueurs de clés/API, fichiers temporaires, bases SQLite, fichiers de configuration opérateur et artefacts ignorés. Seul le modèle de configuration à valeurs vides est candidat. Les clés de fixtures déjà suivies et explicitement TEST-ONLY ne font pas partie des changements de cette livraison.

Le démarrage, la démonstration et la reprise sans nouvel environnement sont décrits dans [la procédure](../../contracts/public-key-directory/integration.md#livraison--démarrer-démontrer-et-reprendre-le-laboratoire-existant). Les nœuds, identités, clés, bases, certificats et preuves historiques sont conservés. La préparation du 9 décembre n'avait créé aucun commit ; les commits locaux et fusions autorisés le 10 sont suivis dans le bilan courant. Aucun push, création de PR, rebase ou merge de la branche dans develop n'est effectué.
