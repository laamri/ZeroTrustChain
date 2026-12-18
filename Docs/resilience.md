# Recette de résilience — US-053

## Panne QBFT réelle, isolée sur un poste

```text
python scripts/qualify_qbft_failure.py --report reports/us053-qbft-local.json
```

Prérequis : Docker, image Besu 26.10.2 disponible, Python ; aucun secret du laboratoire n'est utilisé. La recette crée un nom de projet aléatoire `ztc-fault-*`, quatre identités jetables, un sous-réseau et des ports RPC de boucle locale propres au test. Elle réutilise le générateur et les contrôles US-003, sans modifier le projet Besu existant. Un conflit de réseau ou de port fait échouer ce nouvel essai.

Ordre : démarrer quatre validateurs, vérifier chain ID/genesis/pairs/blocs communs, arrêter D, observer la progression avec les trois restants, vérifier la liste inchangée, redémarrer D et contrôler le rattrapage. Le rapport contient topologie, état initial/final, actions horodatées et délais. Avec quatre validateurs QBFT et une panne, le quorum restant est trois ; cet essai ne prouve pas la tolérance à deux pannes ni à toute collusion.

**Nettoyage ciblé :** à la fin, seuls les conteneurs/réseaux/volumes du nom de projet aléatoire de cette invocation sont supprimés. Les identités privées jetables restent sous `.secrets/resilience/`, ignoré par Git. Aucun répertoire de secrets opérateur n'est effacé. Après un échec du nettoyage, inspecter le projet indiqué localement avant toute action manuelle.

## Résultat observé

Le [rapport local](../reports/us053-qbft-local.json) montre un essai réussi avec quatre vrais conteneurs Besu sur **un seul moteur Docker** : les blocs ont avancé après l'arrêt de D et les quatre nœuds ont ensuite retrouvé le même bloc récent. Les ressources Docker propres à l'essai ont été supprimées. Il ne s'agit pas de quatre machines indépendantes ; le critère multi-hôtes reste ouvert.

## Publication, producteur et réception

Les recettes existantes `services/sharing/tests/test_recovery.py`, `test_receptions.py`, `test_reception_resume.py` et `services/blockchain/tests/test_indexer.py` couvrent les tâches persistées, la perte de producteur, les reprises sans doublon et l'indexeur. Le [rejeu composé](../scripts/project_demo.py) exécute les scénarios de partage/reprise avec MISP/registre simulés ; il ne transforme pas ces résultats en panne réelle du producteur sur plusieurs machines.

Sur les hôtes US-049, compléter le compte rendu : topologie et versions, publication confirmée initiale et hash, arrêt du producteur **de recette**, preuve toujours lisible, récupération explicitement indisponible, redémarrage et reprise de la même tâche. Interrompre une publication après soumission puis une réception avant import ; vérifier reçus, fichiers et identifiant d'import unique après reprise. Redémarrer un indexeur en retard puis vérifier son checkpoint et le bloc de référence. Ne modifier manuellement aucune base pour obtenir le résultat attendu. Ces opérations sur les vrais hôtes ne sont pas encore exécutées ; elles exigent l'environnement et les accès opérateur.
