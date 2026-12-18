# État du projet — audit du 18 décembre 2026

**Le projet n'est pas encore intégralement validé.** Jira indique **56 US Done sur 63**, **sept US ouvertes**, et quatre tâches correctives en revue. Les PR #65 et #66 sont fusionnées dans `develop` (`7c66222`). Les PR #67 et #68 sont ouvertes ; leurs branches ont été actualisées sur ce develop et leurs conflits résolus pendant cet audit. Aucune fusion ni clôture automatique n'a été effectuée.

[Relevé structuré exhaustif Jira/GitHub](project-audit-2026-12-18.json). Le statut Done est celui de Jira ; il ne remplace pas l'inspection du périmètre réel/simulé et des relectures conservées dans chaque preuve.

## Travail des derniers échanges et reliquat

| US / ticket | Livraison | Situation vérifiée | Ce qui reste avant clôture |
|---|---|---|---|
| US-036 / SCRUM-48 | Rotation authentifiée, historique versionné, migration, ancien/nouveau trousseau et confirmation UI — [PR #67](https://github.com/laamri/ZeroTrustChain/pull/67) | In Review, pas encore fusionnée | Revue et intégration ; déploiement/configuration propres au laboratoire |
| US-049 / SCRUM-47 | Quatre profils Compose par hôte, inventaire et contrôles — [PR #66 fusionnée](https://github.com/laamri/ZeroTrustChain/pull/66) | In Progress malgré la fusion | Échange TLS A/B sur deux hôtes distincts et relevés des quatre validateurs |
| US-053 / SCRUM-63 | Panne QBFT réelle locale, reprise, rapports — [PR #68](https://github.com/laamri/ZeroTrustChain/pull/68) | In Progress ; mono-hôte vérifié | Arrêts producteur/indexeur et reprises dans la topologie multi-hôtes ; relecture |
| US-054 / SCRUM-64 | Pilote HTTPS et protocole MISP/registre — PR #68 | In Progress ; deux tests de pilote réussis | Mesures réelles et ressources sur 10/100/1 000 événements, répétitions et justification des volumes omis |
| US-055 / SCRUM-67 | Guide technique et récupération — PR #66 fusionnée | In Progress | Installation, premier partage et restauration par un autre membre sur un environnement propre ; compte rendu |
| US-056 / SCRUM-68 | Guide illustré et atelier A → B — [PR #64 fusionnée](https://github.com/laamri/ZeroTrustChain/pull/64) | Done dans Jira | Conserver les limites des captures synthétiques et toute preuve de relecture de l'équipe |
| US-057 / SCRUM-69 | Rapport candidat, rejeu composé et tag de qualification — PR #68 | In Progress | Intégration finale, résultats manquants, accord des cinq membres et rejeu indépendant avant version finale |
| US-060 / SCRUM-65 | Matrice préparatoire 34 identifiants F/N/T — PR #66 fusionnée, actualisée dans l'audit | In Progress | CdC source, correspondances exactes T01–T14, consolidation des mesures/pannes et relecture des pièces |

Le catalogue de captures [PR #65 fusionnée](https://github.com/laamri/ZeroTrustChain/pull/65) référence 23 captures historiques pour 13 US ; la nouvelle capture de rotation reste dans la PR #67 jusqu'à son intégration. Les images déjà dans `develop` sont accessibles depuis [le catalogue](../evidence/README.md).

Les dernières livraisons antérieures également **Done dans Jira** comprennent US-044/045 (évaluations), US-046 (exploitation), US-047 (sauvegarde), US-048 (TLS), US-051 (sécurité API), US-052 (invariants) et US-058 (reprise des réceptions). L'inventaire complet ci-dessous évite de limiter le bilan à cette sélection.

## Corrections suivies séparément

| Ticket | Travail proposé / observé | Statut Jira |
|---|---|---|
| SCRUM-74 | Concurrence stockage : dix courses renforcées, ancien échec non reproduit avec le verrou courant ; PR #67 | In Review |
| SCRUM-75 | Première liaison de gouvernance réservée au compte de déploiement ; PR #67, exige un nouveau déploiement pour bénéficier du correctif | In Review |
| SCRUM-76 | Authentification des lectures mixtes registre corrigée lors de US-044 ; revue séparée encore ouverte | In Review |
| SCRUM-77 | Connexion NonceStore fermée dans #67, complément CTI et harnais dans #68 | In Review |

## Vérifications et limites

Avant l'actualisation de cet audit, les têtes de #67 et #68 avaient respectivement 10/10 et 11/11 jobs CI réussis. Les nouvelles fusions de develop déclenchent de nouvelles exécutions : consulter les checks des PR pour leur état courant. Les cinq tests de profils multi-hôtes ont été rejoués localement après actualisation. Les marqueurs de conflit et les liens du bilan sont contrôlés.

Le tag `qualification-20261218-rc1` demeure une référence historique immuable : il ne contient pas les fusions de develop faites pendant cet audit et ne devient pas une livraison finale par le seul fait que les PR ont avancé. Le rapport courant distingue cette référence du nouvel état des branches.

Le CdC exact n'a pas été retrouvé dans le dépôt, par la recherche Confluence antérieure ni dans les recherches Google Drive de cet audit. Aucun document sans rapport n'a été utilisé pour inventer ses exigences. Les accès aux hôtes et aux endpoints/API MISP A/B restent nécessaires aux recettes réelles. Ces éléments empêchent de déclarer les sept US totalement terminées par simple changement de statut.

## Inventaire des 63 US

Le tableau suivant reprend les statuts Jira relevés pendant cet audit.

| US | Ticket | Intitul? | Statut Jira |
|---|---|---|---|
| US-001 | [SCRUM-10](https://zerotrustchain.atlassian.net/browse/SCRUM-10) | Figer les contrats d’interface et les décisions du socle | Done |
| US-002 | [SCRUM-11](https://zerotrustchain.atlassian.net/browse/SCRUM-11) | Créer le dépôt et les applications minimales exécutables | Done |
| US-003 | [SCRUM-12](https://zerotrustchain.atlassian.net/browse/SCRUM-12) | Démarrer quatre validateurs Besu QBFT sans frais de transaction | Done |
| US-004 | [SCRUM-17](https://zerotrustchain.atlassian.net/browse/SCRUM-17) | Préparer le corpus synthétique de référence A, B et C | Done |
| US-005 | [SCRUM-13](https://zerotrustchain.atlassian.net/browse/SCRUM-13) | Provisionner les secrets et les clés propres à chaque organisation | Done |
| US-006 | [SCRUM-18](https://zerotrustchain.atlassian.net/browse/SCRUM-18) | Installer deux MISP isolés avec stockage persistant | Done |
| US-007 | [SCRUM-14](https://zerotrustchain.atlassian.net/browse/SCRUM-14) | Implémenter le registre des organisations et des habilitations | Done |
| US-008 | [SCRUM-15](https://zerotrustchain.atlassian.net/browse/SCRUM-15) | Se connecter et fermer une session utilisateur locale | Done |
| US-009 | [SCRUM-16](https://zerotrustchain.atlassian.net/browse/SCRUM-16) | Appliquer les rôles et l’isolation entre organisations | Done |
| US-010 | [SCRUM-20](https://zerotrustchain.atlassian.net/browse/SCRUM-20) | Connecter le service CTI au MISP local et diagnostiquer la liaison | Done |
| US-011 | [SCRUM-21](https://zerotrustchain.atlassian.net/browse/SCRUM-21) | Implémenter le contrat des publications et de leur cycle de vie | Done |
| US-012 | [SCRUM-22](https://zerotrustchain.atlassian.net/browse/SCRUM-22) | Déployer les contrats du socle et publier leurs adresses | Done |
| US-013 | [SCRUM-23](https://zerotrustchain.atlassian.net/browse/SCRUM-23) | Soumettre une transaction signée depuis le service blockchain local | Done |
| US-014 | [SCRUM-25](https://zerotrustchain.atlassian.net/browse/SCRUM-25) | Déposer et suivre une demande d’adhésion d’entreprise | Done |
| US-015 | [SCRUM-26](https://zerotrustchain.atlassian.net/browse/SCRUM-26) | Approuver une entreprise et lier son compte au registre | Done |
| US-016 | [SCRUM-28](https://zerotrustchain.atlassian.net/browse/SCRUM-28) | Créer et habiliter les collaborateurs de son entreprise | Done |
| US-017 | [SCRUM-19](https://zerotrustchain.atlassian.net/browse/SCRUM-19) | Vérifier les changements par un pipeline reproductible | Done |
| US-018 | [SCRUM-24](https://zerotrustchain.atlassian.net/browse/SCRUM-24) | Parcourir et consulter les événements du MISP local | Done |
| US-019 | [SCRUM-29](https://zerotrustchain.atlassian.net/browse/SCRUM-29) | Créer un événement local avec des IOC valides syntaxiquement | Done |
| US-020 | [SCRUM-27](https://zerotrustchain.atlassian.net/browse/SCRUM-27) | Publier un annuaire authentifié des clés publiques de chiffrement | Done |
| US-021 | [SCRUM-30](https://zerotrustchain.atlassian.net/browse/SCRUM-30) | Préparer un brouillon avec champs et destinataires choisis | Done |
| US-022 | [SCRUM-31](https://zerotrustchain.atlassian.net/browse/SCRUM-31) | Produire un paquet chiffré et son empreinte de référence | Done |
| US-023 | [SCRUM-32](https://zerotrustchain.atlassian.net/browse/SCRUM-32) | Protéger la clé du paquet pour les destinataires autorisés | Done |
| US-024 | [SCRUM-33](https://zerotrustchain.atlassian.net/browse/SCRUM-33) | Conserver un paquet chiffré dans un stockage privé atomique | Done |
| US-025 | [SCRUM-34](https://zerotrustchain.atlassian.net/browse/SCRUM-34) | Consulter une preuve et ses droits depuis le registre de référence | Done |
| US-026 | [SCRUM-35](https://zerotrustchain.atlassian.net/browse/SCRUM-35) | Publier un brouillon jusqu’à confirmation de sa preuve | Done |
| US-027 | [SCRUM-38](https://zerotrustchain.atlassian.net/browse/SCRUM-38) | Indexer les événements confirmés et reprendre après redémarrage | Done |
| US-028 | [SCRUM-36](https://zerotrustchain.atlassian.net/browse/SCRUM-36) | Authentifier une requête d’échange et empêcher son rejeu | Done |
| US-029 | [SCRUM-40](https://zerotrustchain.atlassian.net/browse/SCRUM-40) | Servir uniquement le paquet d’une publication autorisée | Done |
| US-030 | [SCRUM-41](https://zerotrustchain.atlassian.net/browse/SCRUM-41) | Consulter un catalogue de publications accessibles à son entreprise | Done |
| US-031 | [SCRUM-42](https://zerotrustchain.atlassian.net/browse/SCRUM-42) | Récupérer, vérifier et prévisualiser un paquet reçu | Done |
| US-032 | [SCRUM-43](https://zerotrustchain.atlassian.net/browse/SCRUM-43) | Importer une publication vérifiée dans son MISP sans doublon | Done |
| US-033 | [SCRUM-44](https://zerotrustchain.atlassian.net/browse/SCRUM-44) | Démontrer le premier parcours complet A vers B avec refus pour C | Done |
| US-034 | [SCRUM-39](https://zerotrustchain.atlassian.net/browse/SCRUM-39) | Documenter les observations et le contexte ATT&CK d’un événement | Done |
| US-035 | [SCRUM-45](https://zerotrustchain.atlassian.net/browse/SCRUM-45) | Suspendre une entreprise et faire appliquer son statut courant | Done |
| US-036 | [SCRUM-48](https://zerotrustchain.atlassian.net/browse/SCRUM-48) | Renouveler une clé de chiffrement sans perdre les anciennes versions | In Review |
| US-037 | [SCRUM-46](https://zerotrustchain.atlassian.net/browse/SCRUM-46) | Reprendre une publication interrompue sans la dupliquer | Done |
| US-038 | [SCRUM-50](https://zerotrustchain.atlassian.net/browse/SCRUM-50) | Publier une correction liée à la version précédente | Done |
| US-039 | [SCRUM-51](https://zerotrustchain.atlassian.net/browse/SCRUM-51) | Retirer une publication tout en conservant sa trace | Done |
| US-040 | [SCRUM-52](https://zerotrustchain.atlassian.net/browse/SCRUM-52) | Accorder ou retirer l’accès d’un destinataire à une publication | Done |
| US-041 | [SCRUM-57](https://zerotrustchain.atlassian.net/browse/SCRUM-57) | Consulter la chronologie des versions et décisions de partage | Done |
| US-042 | [SCRUM-58](https://zerotrustchain.atlassian.net/browse/SCRUM-58) | Importer une nouvelle version sans écraser l’analyse locale | Done |
| US-043 | [SCRUM-49](https://zerotrustchain.atlassian.net/browse/SCRUM-49) | Déployer un registre d’évaluations attribuées aux organisations | Done |
| US-044 | [SCRUM-59](https://zerotrustchain.atlassian.net/browse/SCRUM-59) | Soumettre une évaluation documentée d’un renseignement reçu | Done |
| US-045 | [SCRUM-60](https://zerotrustchain.atlassian.net/browse/SCRUM-60) | Afficher les évaluations sans les confondre avec une preuve de vérité | Done |
| US-046 | [SCRUM-53](https://zerotrustchain.atlassian.net/browse/SCRUM-53) | Corréler les opérations et surveiller l’état des services | Done |
| US-047 | [SCRUM-54](https://zerotrustchain.atlassian.net/browse/SCRUM-54) | Sauvegarder et restaurer les données hors chaîne et secrets protégés | Done |
| US-048 | [SCRUM-37](https://zerotrustchain.atlassian.net/browse/SCRUM-37) | Protéger les interfaces et échanges par TLS et des règles réseau | Done |
| US-049 | [SCRUM-47](https://zerotrustchain.atlassian.net/browse/SCRUM-47) | Répartir le laboratoire sur plusieurs machines | In Progress |
| US-050 | [SCRUM-66](https://zerotrustchain.atlassian.net/browse/SCRUM-66) | Limiter le stockage et nettoyer les préparations orphelines | Done |
| US-051 | [SCRUM-61](https://zerotrustchain.atlassian.net/browse/SCRUM-61) | Exécuter la recette de sécurité des API et de l’isolation | Done |
| US-052 | [SCRUM-62](https://zerotrustchain.atlassian.net/browse/SCRUM-62) | Vérifier les invariants des contrats face aux appels abusifs | Done |
| US-053 | [SCRUM-63](https://zerotrustchain.atlassian.net/browse/SCRUM-63) | Vérifier la reprise après panne et l’indisponibilité des contenus | In Progress |
| US-054 | [SCRUM-64](https://zerotrustchain.atlassian.net/browse/SCRUM-64) | Mesurer le coût du registre par rapport au partage MISP seul | In Progress |
| US-055 | [SCRUM-67](https://zerotrustchain.atlassian.net/browse/SCRUM-67) | Rédiger et faire tester le guide de déploiement et de récupération | In Progress |
| US-056 | [SCRUM-68](https://zerotrustchain.atlassian.net/browse/SCRUM-68) | Rédiger le guide des utilisateurs et des administrateurs | Done |
| US-057 | [SCRUM-69](https://zerotrustchain.atlassian.net/browse/SCRUM-69) | Livrer le rapport final et une démonstration reproductible | In Progress |
| US-058 | [SCRUM-55](https://zerotrustchain.atlassian.net/browse/SCRUM-55) | Suivre et reprendre une réception interrompue sans double import | Done |
| US-059 | [SCRUM-56](https://zerotrustchain.atlassian.net/browse/SCRUM-56) | Auditer les actions des utilisateurs sans exposer leurs secrets | Done |
| US-060 | [SCRUM-65](https://zerotrustchain.atlassian.net/browse/SCRUM-65) | Relier les exigences du cahier des charges aux preuves de recette | In Progress |
| US-061 | [SCRUM-71](https://zerotrustchain.atlassian.net/browse/SCRUM-71) | Naviguer dans l'application par une barre de navigation et des pages dédiées | Done |
| US-062 | [SCRUM-72](https://zerotrustchain.atlassian.net/browse/SCRUM-72) | Observer le réseau blockchain et vérifier une preuve depuis l'application | Done |
| US-063 | [SCRUM-73](https://zerotrustchain.atlassian.net/browse/SCRUM-73) | Gouverner les admissions par un vote multi-signatures du consortium | Done |
