# Corrections et vérifications — SCRUM-75 / 77 / 74

Branche `SCRUM-75-security-and-key-lifecycle`. Les tickets restent distincts de la rotation US-036.

## SCRUM-75 : première liaison de gouvernance

Le constructeur mémorise le compte de déploiement (`registryInitializer`). Seul ce compte peut effectuer la première liaison au registre qui désigne cette gouvernance ; la liaison reste unique. Le scénario d'exploitation est remplacé par un test de refus, suivi d'une liaison nominale réussie et d'un second refus de substitution. La suite Solidity complète passe : **90 tests**, ABI régénérée et vérifiée.

Le rôle d'initialisation est une autorisation de bootstrap, pas un accès aux votes. Le déployeur doit vérifier la cible avant de signer ; la protection ne corrige pas une erreur de cible de ce compte autorisé. Le script de déploiement existant exécute déjà la liaison avec ce compte.

**Contrat existant immuable :** ce changement protège les nouveaux déploiements. Il ne met pas à jour un contrat déjà déployé. Les manifestes doivent correspondre aux nouveaux artefacts ; planifier une nouvelle version et la migration du laboratoire avec l'opérateur. Aucun contrat du réseau courant n'a été redéployé pendant cette tâche.

## SCRUM-77 : durée de vie SQLite des nonces

La connexion d'initialisation est fermée dans un `finally`. Le nouveau test garde des références fortes aux connexions et vérifie qu'elles refusent une requête après fermeture, puis vérifie le rejet d'un nonce après réouverture et la suppression du fichier jetable. Aucun `gc.collect()` n'est requis par ce test. Suite d'authentification : **115 tests réussis**.

## SCRUM-74 : concurrence Windows

La version courante utilise déjà un verrou de stockage inter-processus et entre fils, introduit dans les travaux de quotas. L'ancien échec n'a pas été reproduit ici. Le test est renforcé par une barrière de départ et dix répétitions : **un gagnant et sept CONFLICT** dans chacune. La suite stockage donne **55 réussis, 1 ignoré**. Aucun changement métier au stockage n'est ajouté pour masquer un code d'erreur. Ce résultat est une observation sur ce poste Windows, pas une preuve d'absence universelle de course.

Les suites API d'annuaire, de cryptographie, du frontend et des contrats sont également vérifiées pour la rotation US-036. La recette avec réponses API synthétiques ne remplace pas la validation multi-hôtes restée ouverte dans la PR #66.
