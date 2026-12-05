# Preuve de chargement du corpus US 004

Le **3 décembre 2026**, les 12 événements synthétiques de US-004 ont été chargés dans MISP A depuis `develop`, révision `052bea342073d2237c5e8d1fae9d955ea88c8aa4`, puis vérifiés par lecture complète de l'API MISP. Le [relevé JSON](live-import-2026-12-03.json) conserve les résultats et les deux exécutions du script.

| Contrôle | Résultat |
|---|---|
| Instance | MISP A, `https://localhost:8443`, conteneur `misp-a-misp-core-1` |
| Événements avant chargement | 1 événement extérieur au corpus ; aucune des 12 fixtures présente |
| Premier passage de `scripts/seed_misp.py seed` | 12 ajouts, zéro événement déjà présent, zéro conflit |
| Lecture des événements créés | 12/12 conformes aux fixtures, avec 27 attributs au total |
| Événement préexistant | Contenu inchangé |
| Exemples invalides | Les huit UUID des fixtures invalides sont absents |
| Second passage du même script | Zéro ajout, 12 déjà présents, zéro conflit |
| État après le second passage | 13 événements ; mêmes UUID et mêmes contenus |
| Accès API de vérification | Clé temporaire supprimée après les contrôles ; aucune clé existante réinitialisée |

## Événements présents dans MISP

| Fixture | Identifiant MISP | Attributs | Comparaison au dépôt |
|---|---|---|---|
| evt-001 | 2 | 3 | Conforme |
| evt-002 | 3 | 2 | Conforme |
| evt-003 | 4 | 3 | Conforme |
| evt-004 | 5 | 1 | Conforme |
| evt-005 | 6 | 4 | Conforme |
| evt-006 | 7 | 1 | Conforme |
| evt-007 | 8 | 2 | Conforme |
| evt-008 | 9 | 2 | Conforme |
| evt-009 | 10 | 2 | Conforme |
| evt-010 | 11 | 1 | Conforme |
| evt-011 | 12 | 3 | Conforme |
| evt-012 | 13 | 3 | Conforme |

La comparaison couvre les UUID des événements et attributs, le libellé, la date, le niveau de menace, l'analyse, la distribution, l'état de publication, les tags attendus, les types et catégories d'attributs, leurs valeurs, commentaires, flags `to_ids` et dates `first_seen`/`last_seen` lorsqu'elles existent. Les dates ont été comparées après normalisation de leur fuseau. L'ensemble des UUID d'attributs correspond exactement à celui de chaque fixture.

## Commande utilisée

Le script du dépôt a été exécuté sans modification, avec une clé transmise uniquement par l'environnement du processus :

```powershell
python scripts/seed_misp.py seed --url https://localhost:8443 --insecure
```

Une interrogation complète de `/events/restSearch` avant, après et après le second passage a vérifié les créations, l'absence des exemples invalides et la conservation des contenus. Le second passage n'a modifié ni le nombre ni le contenu des événements.

## Écart de diffusion restant

Les fixtures ont été importées **telles qu'elles sont versionnées** : `distribution=0`, attributs héritant de cette distribution et événements non publiés. Les données locales et leurs droits n'ont pas été élargis. Le [manifeste](../../../tests/fixtures/cti/manifest.json) prévoit toutefois B comme destinataire de 11 événements, alors que les contrats interdisent de partager un événement à distribution 0.

Le chargement et l'absence de doublons sont donc vérifiés. La politique des futures démonstrations A vers B reste à aligner avec les contrats, comme expliqué dans [l'audit](../../tracking/done-stories-audit-2026-12-03.md). Modifier les fixtures sur disque puis relancer le script ne mettra pas à jour ces événements existants : le chargeur les laisse inchangés.
