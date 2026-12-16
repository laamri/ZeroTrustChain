# Reprendre une réception — US-058

Depuis le catalogue, ouvrir la publication : les 100 dernières tâches locales de cette
version sont relues depuis SQLite. Le suivi reste disponible après rechargement du navigateur
et redémarrage du service. Aucun contenu déchiffré n'est conservé dans le navigateur.

- **Découverte** : demande enregistrée, transfert non terminé.
- **Récupérée** : transfert effectué, vérification pas encore terminée.
- **Vérifiée** : intégrité et déchiffrement contrôlés ; import MISP encore distinct.
- **Importée** : événement MISP logique connu, aucune nouvelle transmission lors d'une relance.
- **Refusée** : paquet ou enveloppe refusé ; fichiers intermédiaires supprimés.

« Reprendre la réception » est réservé aux contributeurs et administrateurs de l'organisation.
L'identifiant de tâche et l'opération restent identiques. Les droits, le statut de l'organisation
et la preuve courante sont relus avant tout téléchargement. Chaque nouvelle requête est signée
avec un nonce neuf. Les anciens fichiers partiels sont supprimés avant une nouvelle acquisition ;
le paquet complet est vérifié à nouveau, même si une ancienne tentative avait réussi.

Si le producteur reste indisponible, la tâche demeure découverte : relancer plus tard.
Retrait, révocation ou suspension bloquent la nouvelle récupération. Les copies historiques
déjà déchiffrées ne sont pas effacées par une révocation.

Après vérification, consulter le contenu et confirmer l'import comme auparavant. Une correction
demande toujours l'accord explicite après comparaison. Pour une demande `auto_import=true`,
la reprise tente aussi l'import existant. Une réponse MISP perdue n'entraîne pas un deuxième
événement logique : le service CTI garde son idempotence par producteur/publication/version.

## API

`GET /api/v1/sharing/receptions?publication_id=<bytes32>&version=<1..65535>` renvoie
`{"items": [...]}`, du plus récent au plus ancien (maximum 100), sans cache. Accessible aux
lecteurs, contributeurs et administrateurs de la même organisation.

`POST /api/v1/sharing/receptions/{import_id}/retry` renvoie 202 et la tâche actuelle.
Aucun nouvel `Idempotency-Key` n'est nécessaire : le serveur reprend l'opération persistée.
Une tâche déjà importée renvoie son événement connu sans téléchargement ni écriture.
Une indisponibilité renvoie le problème existant (503) ; la tâche est retrouvable via le GET.
Les autorisations sont contrôlées par la passerelle et par Sharing à partir de la matrice
de rôles OpenAPI, indépendamment des boutons de l'interface.

Les fichiers temporaires sont privés (répertoires 0700, fichiers 0600 sous Linux), écrits
atomiquement, et ne sont pas promus comme vérifiés après une erreur d'intégrité.

Vérifications : `python -m pytest tests/test_reception_resume.py -q` dans Sharing ;
`npm --prefix web test`, `npm --prefix web run build`, puis
`node scripts/e2e_reception_resume_ui.mjs` avec `ZTC_PLAYWRIGHT_MODULE` et éventuellement
`ZTC_BROWSER_CHANNEL`. Le test navigateur sert le build sur le port local 5188 et emploie
des réponses API synthétiques ; il ne modifie aucune instance MISP.
