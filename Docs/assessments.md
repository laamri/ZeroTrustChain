# Soumettre une évaluation protégée — US-044

Un analyste (`contributor`) ou un admin-org peut évaluer une version reçue et vérifiée,
avec un verdict, un niveau de confiance et des observations justifiées. Un avis exprime
l'appréciation de son organisation ; ni son hash ni sa confirmation ne prouvent la véracité
du renseignement. La comparaison des avis des partenaires relève d'US-045.

## Parcours utilisateur

1. Ouvrir **Catalogue partagé**, puis la fiche de la version accessible.
2. Récupérer/vérifier la réception ou consulter celle déjà vérifiée/importée.
3. Dans **Évaluer cette version reçue**, choisir `Corroboré`, `Plausible`, `Douteux` ou
   `Faux positif`, une confiance de 0 à 100, puis **Observations et justification**
   (10 à 4 000 caractères non vides). Les verdicts sont ceux du contrat existant ; exprimer
   les réserves et les points indéterminés dans les observations, sans inventer un verdict
   de consensus. L'import MISP n'est pas obligatoire pour évaluer une réception vérifiée.
4. Soumettre. **Transaction en attente** ou **Résultat à vérifier** ne signifie jamais
   confirmation. La page suit la même opération ; après une réponse perdue, utiliser
   **Reprendre la même demande**. Le texte n'est pas placé dans le stockage du navigateur.
5. Recharger la page retrouve la tâche locale par publication/version. Après réception
   d'un reçu valide, elle présente **Avis confirmé**, son organisation évaluatrice et la
   référence de transaction. **Ouvrir ma justification vérifiée** relit les droits et le
   registre, puis revérifie le contenu protégé avant de l'afficher.

Une préparation interrompue avant enregistrement du paquet peut nécessiter de ressaisir
le texte initial avec la même demande ; une modification donne un conflit d'idempotence.
Après un échec définitif ou un revert, une nouvelle demande est possible. Une opération
dont l'issue reste inconnue conserve sa clé et son paquet pour être suivie, sans générer
un nouvel avis. Le contrat autorise **un avis par organisation et version** : un avis
confirmé n'est pas modifiable par ce parcours.

## Protection et accès

L'évaluateur doit avoir une réception réellement vérifiée/importée. Le service relit la
version, son empreinte, son auteur et les droits courants, puis revérifie le paquet local
avec le code de réception. Une copie absente/altérée, une version inaccessible/retirée ou
une organisation suspendue empêche une nouvelle évaluation.

La justification utilise les primitives existantes : JSON canonique, paquet CTI1 AES-256-GCM,
RSA-OAEP-256 avec clés RSA 3072 vérifiées dans l'annuaire. Le profil explicite
[`assessment-plaintext.schema.json`](contracts/v1/schemas/assessment-plaintext.schema.json)
empêche de traiter la justification comme un événement MISP. Le contexte est la publication,
la version et l'organisation **évaluatrice** ; le producteur original, le verdict et la
confiance sont inclus dans le contenu authentifié.

La politique v1 se limite à **l'évaluateur et au producteur original**. Le service produit
exactement deux enveloppes ; les autres destinataires de la publication ne reçoivent pas
automatiquement la justification. C non autorisée ne reçoit ni paquet ni enveloppe.
L'organisation évaluatrice héberge ces fichiers dans son propre service Sharing ; son
endpoint HTTPS reste celui de l'annuaire. L'échange exige les signatures et protections
anti-rejeu existantes, puis une nouvelle lecture des droits et de `AssessmentRegistry`.

`justification_sha256` désigne le SHA-256 des **octets chiffrés exacts du paquet CTI1**,
en-tête/nonce/tag compris. Le registre reçoit uniquement référence, verdict, confiance et
empreinte ; l'organisation évaluatrice est déduite de son compte signataire. Aucun texte
libre ni clé de contenu n'est envoyé au registre. Un reçu de transaction puis la confirmation
du fichier local sont nécessaires pour que la tâche devienne `confirmed`.

Une révocation ou un retrait bloque les nouvelles transmissions. Ils ne détruisent pas
une copie déjà reçue et déchiffrée. Un index/registre indisponible ou une empreinte différente
interdit l'ouverture de la justification : aucun contenu partiel n'est affiché.

## API et exploitation

| Route Sharing | Usage |
|---|---|
| `POST /api/v1/sharing/assessments` | Même corps que le contrat existant, `Idempotency-Key` UUID v4 obligatoire ; 202 nouvelle tâche, 200 reprise, 409 autre corps/auteur ou avis déjà en cours/confirmé |
| `GET /api/v1/sharing/assessments?publication_id=…&version=…` | Retrouver la dernière tâche de l'organisation après rechargement |
| `GET /api/v1/sharing/assessments/{operation_id}` | Suivre la même tâche et son reçu |
| `GET /api/v1/sharing/assessments/{operation_id}/justification` | Ouvrir sa justification confirmée, après contrôle du registre et déchiffrement |
| `GET /exchange/v1/assessments/{publication_id}/versions/{version}/package` | Demande inter-org signée au service de l'évaluateur, paquet chiffré confirmé |
| `GET /exchange/v1/assessments/{publication_id}/versions/{version}/key-envelope` | Même contrôle ; une seule enveloppe, celle du demandeur |

Les lectures locales sont permises à `reader`, `contributor` et `org_admin` ; l'écriture
aux deux derniers. La passerelle applique également la matrice versionnée. Le navigateur
ne peut pas fournir `assessor_org_id`, une audience ou une empreinte à la place du serveur.
Toutes les réponses sensibles portent `Cache-Control: no-store`.

Les états sont `preparing`, `pending`, `submitted`, `confirmed`, `reverted`, `failed`.
Un échec de stockage avant soumission donne `PREPARATION_FAILED`, sans transaction ; un
refus/revert donne `TRANSACTION_REJECTED`. Une issue inconnue ou un fichier devenu illisible
pendant le suivi donne `RESULT_PENDING`, avec conservation de l'opération pour vérification.
La lecture de tâche poursuit le suivi ; aucun worker de reprise d'évaluation séparé n'est requis.

Sous `DATA_DIR`, `assessments/assessments.sqlite3` conserve seulement métadonnées, empreinte
de demande et état ; `assessment-material/` contient paquets chiffrés et enveloppes. Un verrou
interprocessus et une contrainte SQLite protègent la réservation d'un avis. Le `PacketStore`
réutilise publication atomique, permissions privées et limites de stockage ; son quota est
indépendant de celui des paquets de publication dans ce répertoire distinct. Sauvegarder le
`DATA_DIR` complet et toutes les clés privées encore référencées selon [US-047](backup-restore.md).
Un paquet confirmé n'est jamais supprimé par ce workflow.

`CHAIN_URL`, les clés locales de service/signature/chiffrement et l'annuaire doivent être
provisionnés comme pour la réception. Le manifeste du service blockchain doit contenir le
vrai `AssessmentRegistry` d'US-043. Le suivi utilise les interfaces de transaction existantes.
L'historique du registre est désormais aussi ouvert explicitement à `service:sharing`.

La recette réelle a révélé [SCRUM-76](https://zerotrustchain.atlassian.net/browse/SCRUM-76) :
les lectures mixtes utilisateur/service choisissaient uniquement l'authentification de
passerelle et `service:*` était traité littéralement. La correction limitée, suivie dans
un commit distinct, authentifie les appelants installés uniquement lorsque la route les
autorise. Les rôles humains, signatures, audiences, organisations et refus restent contrôlés.

## Reproduire les preuves

Tests backend : construire l'image Sharing avec les contextes existants, puis lancer pytest.
Pour la recette du registre, utiliser un environnement Python isolé avec :

```text
pip install -r services/sharing/requirements-dev.txt -r libs/ztc_auth/requirements.txt -r libs/ztc_chain/requirements.txt
npm --prefix contracts ci --no-audit --no-fund
node contracts/scripts/run.mjs build --force
python scripts/e2e_assessments.py
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
node scripts/e2e_assessments_ui.mjs
```

Node 24.15.0 et Python 3.12+ sont utilisés en CI. La recette démarre uniquement son nœud
Hardhat et son service blockchain sur des ports loopback éphémères, crée/fonde des comptes
synthétiques, déploie les trois vrais registres, vérifie réception, attribution, empreinte,
reprise, refus pour C et changement des droits, puis arrête ses processus.
Elle n'accepte aucune URL RPC externe ni clé d'opérateur. Aucun service payant n'est nécessaire.

Le parcours navigateur exige Playwright et un navigateur installé : définir
`ZTC_PLAYWRIGHT_MODULE` si le module se trouve hors du projet, `ZTC_BROWSER_CHANNEL` si
nécessaire (défaut local `msedge`). Il exerce React compilé avec des réponses API synthétiques,
et produit un rapport ainsi qu'une capture synthétique dans `Docs/evidence/US-044/`.

Les rapports assainis sont `reports/us044-assessments.json` et `reports/us044-ui.json`.
Hardhat est un réseau EVM de test, sans consensus QBFT. La recette du registre utilise une
réception signée via transport simulé et un annuaire de clés vérifiées de fixture ; elle ne
démarre ni MISP, ni producteur HTTP, ni annuaire coordinateur réel. Les tests de refus/revert
et de concurrence s'ajoutent à cette recette. Relecture indépendante et qualification sur
la topologie déployée restent nécessaires avant Done.
