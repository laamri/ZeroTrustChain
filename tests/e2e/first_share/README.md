# Premier partage A → B, refus pour C (US-033)

```
python tests/e2e/first_share/run_first_share.py --report Docs/evidence/US-033/first-share-report.json
```

Prérequis : Python 3.12+ avec les dépendances des services CTI et sharing et de `libs/ztc_auth`
(`pip install -r services/cti/requirements-dev.txt -r services/sharing/requirements-dev.txt`).

**Mode composé.** Les applications réelles CTI A/B et sharing A/B/C tournent dans un seul processus, reliées par
leurs API et leurs authentifications réelles (jetons de passerelle, jetons d'appelant `service:sharing`, requêtes
d'échange signées). Le registre Besu, l'annuaire du coordinateur et les MISP sont simulés en mémoire. Aucune base
n'est modifiée à la main ; les répertoires de données sont temporaires et supprimés à la fin.

Étapes et assertions : sélection d'un événement par CTI A → brouillon filtré et chiffré pour B → publication
(preuve : auteur et compte de A, empreinte = paquet stocké, destinataires = B) → réception par B (empreinte
recalculée avant déchiffrement, prévisualisation = sélection de A, restrictions conservées) → import dans MISP B
(publication, version, source, empreinte, diffusion locale ; second import sans doublon) → C : 404 côté réception,
403 de l'API d'échange de A pour le paquet et l'enveloppe, aucun fichier ni MISP alimenté.

Le rapport JSON contient le commit, les assertions et les identifiants publics ; un contrôle refuse tout rapport
contenant une clé, un jeton ou la clé d'API MISP.

**Non couvert ici** : exécution sur l'environnement Docker réel (Besu QBFT, MISP, passerelle TLS — US-048).
