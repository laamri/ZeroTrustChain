# US-020 — revue et recette Besu

**Actualisation du 10 décembre :** la version initiale est commitée dans `580c5c2` et préservée par une branche de restauration locale. Le dernier develop observé `96f86ea` est fusionné dans `171c5d4`, avec US-021 et le correctif ATT&CK. Les conflits, tests de l'assemblage et nouvelles preuves réelles sont décrits dans [le bilan de synchronisation](integration-2026-12-10.md). La validation technique de D14 est accordée ; la validation officielle de l'équipe reste à obtenir. Les résultats du 9 décembre ci-dessous sont conservés comme historique.

9 décembre 2026, branche feature/public-key-directory-integration, base a898ea4. **Recette réelle réussie : 52/52 contrôles du parcours complet, puis 36/36 contrôles complémentaires après redémarrage des quatre nœuds.** Les deux rapports indiquent real_besu=true, mock_used=false, completed=true. Certaines vérifications sont répétées ; il ne s'agit pas de 88 scénarios distincts.

Les [49 fichiers initiaux](changed-files.txt) ont été [relus individuellement](reviewed-files.md). La [revue technique](review-2026-12-09.md) décrit les corrections, frontières ADR-001, composants réutilisés, propriétaires et coordinations. Deux validations sharing ont été renforcées (dates impossibles et champs JSON dupliqués), un libellé React corrigé et la recette réelle séparée de la simulation.

Au relevé du 9 décembre, aucun commit, push ou merge n'avait été créé. Les commits locaux et fusions du 10 sont détaillés dans le bilan courant. Aucun changement local de contrat Solidity, provisionneur US-005 ou logique blockchain n'est introduit ; les évolutions membership apportées par develop sont conservées.

## Preuves réelles

| Observation | Preuve |
|---|---|
| Quatre nœuds Besu 26.10.2, QBFT, chaîne 20261, même genesis, trois pairs chacun, transaction à prix nul confirmée | [besu-network-2026-12-09.json](besu-network-2026-12-09.json) |
| Redémarrage par le script US-003 : bloc 924 conservé, production et synchronisation après reprise | [besu-restart-2026-12-09.txt](besu-restart-2026-12-09.txt), commande terminée avec code 0 |
| Dépôt A/B, preuve EIP-191, approbation D, événements/comptes/reçus réels, enrôlement, sessions, publications concurrentes, lecture A vers B, refus et redémarrage de tous les services | [besu-journey-2026-12-09.json](besu-journey-2026-12-09.json), 52/52 |
| Même état après redémarrage Besu : organisation inconnue, JWT forgé, conflit idempotent, provenance Gateway manquante/incorrecte, remplacement et déclaration d'un membre suspendu | [besu-refusals-2026-12-09.json](besu-refusals-2026-12-09.json), 36/36 |
| Contrôle US-012 après reprise : codes, genesis, gouvernance et référence entre les deux vrais contrats compatibles | deploy_core.py check, code 0 ; adresses/code hashes dans les rapports |
| Contrôle final indépendant : A/B actives, dix reçus métier distincts, quatre nœuds sur la même chaîne | [besu-final-state-2026-12-09.json](besu-final-state-2026-12-09.json) |
| Scan des candidats Git et comparaison aux secrets réellement utilisés ; contrôle des journaux privés | [security-review.json](security-review.json), aucune occurrence trouvée |

OrganizationRegistry : 0xdB68Af1B9b70331066fEc9e2252B191Ed3CbE72D, déployé bloc 328. PublicationRegistry réel : 0xBa54C1650fBbb5FE9ad6efd6888CF095280daFa3, bloc 329. Gouvernance D : 0x1668Cd57CA102b1B617446D448519C5c4CF91dC3. Aucun contrat de test dans le manifeste de recette.

| Organisation | Compte vérifié | Transaction d'admission | Bloc |
|---|---|---|---|
| A | 0x525724D2e6cca41C516E29357467199d55245592 | 0x51b8dff5b6f99c9aebad6a081de91509e5313970e0d2d297f743af6f0d50cbdd | 793 |
| B | 0x878FD8E7C0ee572c85Dad3170dbd286f8D8a1B85 | 0x72c526f388985a9358b86395fffd611d48a62fc3397c8dd12d278dc11f5c179c | 797 |

Tous les reçus d'admission/suspension/réactivation observés ont le statut 1 et un émetteur D. Les événements OrganizationRegistered correspondent aux identifiants et comptes déposés. Les deux rapports contiennent **dix transactions métier distinctes** : deux admissions et huit suspensions/réactivations. Les admissions ne sont pas recréées lors de la seconde exécution. A et B restent actives.

## Quatre critères SCRUM-27

| Critère relu dans Jira | Démonstration réelle |
|---|---|
| 1. Organisation active, clé valide, association vérifiable au compte | Dépôt, défi EIP-191 et refus de rejeu, décision coordinator, reçu/événement, registre actif et compte identique, enrôlement Gateway puis quatre déclarations concurrentes avec le même résultat 201 pour chaque organisation. RSA 3072, empreinte DER/SPKI et kid US-005 préservé. |
| 2. Aucun autre compte ne remplace la clé ou ne déclare au nom de B | A vers la route B : 403 ; A prétendant signer pour B : 401 ; délégation absente/JWT forgé : 401 ; lecteur : 403 ; remplacement : 409 ; corps différent avec la même opération : 409 IDEMPOTENCY_CONFLICT ; remplacement Gateway refusé. |
| 3. Lecture publique cohérente de la clé, empreinte et version | Lecture signée A → B égale à la publication, huit champs publics stricts, même kid/empreinte, résultat conservé après redémarrage des services puis des nœuds. Aucune fuite trouvée ; sources publiques US-005 identiques avant/après. |
| 4. Inactif, clé invalide ou organisation inconnue refusés | Suspensions réelles de A puis B : lectures et reprise d'une déclaration antérieure refusées 403 ORG_NOT_ACTIVE. RSA mal formée, autre RSA valide non approuvée, mauvaise empreinte, algorithme interdit : 422. Organisation inconnue et kid inconnu : 404. |

Les nonces rejoués sont refusés avant et après redémarrage. La reprise idempotente restitue le même résultat avec Idempotency-Replayed=true. Admission, enrôlement, clé, session et opérations persistent. Aucun contrôle de sécurité n'est désactivé.

## Régressions exécutées

| Suite | Résultat |
|---|---|
| Admin, dont US-014/US-015, HTTP/TLS, concurrence et persistance | 89 tests OK |
| Gateway et authentification partagée | 136 tests OK |
| Sharing, dont US-022/US-024 et deux cas de revue ajoutés | 194 tests OK |
| Contrats annuaire | 25 tests OK |
| Frontend | 16 tests OK, build React/Vite réussi |
| Intégration simulée réservée à la CI, désormais sans mode live | 1 test OK |
| Validation globale et scanner des fichiers suivis/nouveaux non ignorés | 108/108 ; [rapport](../../../reports/contracts-validation.md) |
| US-005 check-secrets A/B/D | Conforme |

Services testés dans Python 3.12, données de tests dans /tmp, sources en lecture seule ; frontend sous Node 24. Avertissements de dépréciation sans échec. La vérification visuelle antérieure utilisait une fixture publique temporaire : elle n'est pas une recette navigateur connectée à Besu. La recette actuelle démontre le parcours réel par HTTP et sessions, avec les factories de production.

## État conservé et limites

Les clés A/B/D, genesis et clés validateurs étaient absents au début : création initiale par les scripts US-005/US-003 existants. Aucune clé existante régénérée, supprimée ou renommée. Manifeste produit par US-012, sans reset ni option de mock. Clés d'organisation et état opérateur hors Git ; genesis/manifeste dans leurs répertoires locaux ignorés. Les quatre nœuds restent actifs ; les processus applicatifs temporaires de recette sont arrêtés. MISP et les autres piles sont conservés.

Recette sur une machine avec dossiers synthétiques : elle ne certifie ni des justificatifs légaux réels, ni une administration entre machines, ni le déploiement complet de l'application par la surcharge Compose. La surcharge a été validée structurellement ; la recette utilise des processus distincts, TLS inter-organisations vérifié et le vrai service blockchain.

À coordonner : canal indépendant Gateway (Maryam/Hiba), migration explicite des seules métadonnées RSA (Aya), générateur TLS de développement sur Python 3.14 (Maryam), relecture par un autre membre et validation D14. Détails et propriétaires dans la revue. Aucun ticket ou message externe créé automatiquement.

Reprise avec les mêmes clés et données : [procédure](../../contracts/public-key-directory/integration.md). [journey.json](journey.json) conserve la preuve historique **simulée**, distincte des deux rapports Besu. [Empreintes des sources relues](source-review-sha256.json).

Préparation initiale : [D14 exact, justification et coordinations](delivery.md). L'analyse historique de `8b84cec` est remplacée par [la synchronisation du 10 décembre](integration-2026-12-10.md), qui couvre les nouvelles cibles et les résolutions effectives. Aucun rebase, push ou merge de cette branche dans develop n'est effectué.
