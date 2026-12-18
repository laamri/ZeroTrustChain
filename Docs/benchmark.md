# Comparaison MISP seul / parcours avec registre — US-054

Le script [benchmark_lab.py](../tools/benchmark_lab.py) exécute les deux parcours sur **les mêmes instances MISP A/B**, avec des domaines synthétiques `.example.org`, IDS désactivé et TLP:AMBER. Il crée des événements ; ne pas le pointer sur des données de production. Aucun nettoyage ni effacement automatique n'est effectué.

## Protocole fixé avant l'essai

- Volumes par défaut : 10, 100 et 1 000 événements, trois répétitions. Commencer par 10 ; ne lancer les volumes supérieurs que si quotas, disque et durée le permettent. Consigner explicitement les volumes omis.
- Même nombre d'attributs, même contenu synthétique et mêmes ressources A/B pour les deux parcours ; UUID et domaines uniques par événement pour éviter les reprises et doublons artificiels.
- MISP seul : création dans A, import JSON direct dans B via leurs API MISP, avec diffusion locale « organisation » à l'arrivée comme pour le parcours avec registre. Pas de preuve blockchain, d'enveloppe RSA ou de vérification de paquet ; ce scénario n'a donc pas les mêmes garanties.
- Avec registre : création MISP A, brouillon filtré, publication jusqu'à `available`, récupération/vérification B, puis import explicite B. Les contrats, clés, annuaire et comptes doivent déjà être opérationnels. Les temps de login sont exclus ; aucun échauffement d'événements n'est masqué.
- Ordre MISP/registre alterné à chaque répétition, événements séquentiels. Ce protocole mesure une latence de parcours, pas un débit de production.
- Horloge monotone : préparation, confirmation, réception, import, total. Les étapes absentes du parcours MISP restent absentes, jamais des zéros inventés. Taille du JSON source mesurée en octets ; la taille du paquet chiffré n'est pas exposée par le pilote et doit être relevée séparément si requise.
- Médiane et p95 par méthode du rang supérieur, échecs inclus dans le décompte et exclus des percentiles de succès. Les données par événement sont conservées. Les échantillons Docker CPU/RAM sont instantanés après chaque méthode de chaque répétition, conservés séparément par méthode, **pas des maxima ni un profil continu**.

## Configuration privée

Créer hors Git un fichier JSON avec cette structure, adapter les chemins et renseigner B depuis l'annuaire :

```json
{
  "public_topology": "Description anonymisee du materiel, CPU/RAM, OS et repartition des roles",
  "ca_file": "/srv/private/trust/ca.pem",
  "timeout_s": 120,
  "a": {
    "url": "https://org-a.lab.example:8445",
    "username": "analyste-benchmark-a",
    "password_file": "/srv/private/a-password",
    "misp_url": "https://misp-a.lab.example",
    "misp_key_file": "/srv/private/a-misp-api-key"
  },
  "b": {
    "url": "https://org-b.lab.example:8445",
    "username": "analyste-benchmark-b",
    "password_file": "/srv/private/b-password",
    "misp_url": "https://misp-b.lab.example",
    "misp_key_file": "/srv/private/b-misp-api-key",
    "org_id": "identifiant reel de B (0x et 64 hexadecimaux)"
  },
  "monitor_containers": {
    "misp-a": "nom local du conteneur MISP A",
    "misp-b": "nom local du conteneur MISP B"
  }
}
```

Les fichiers de mot de passe et de clé API sont locaux et protégés ; leurs valeurs ne sont jamais placées dans les arguments ou les résultats. La même CA/bundle doit vérifier tous les endpoints. La résolution des noms, TLS, droits de création MISP et cookies de session doivent fonctionner depuis le poste de mesure. Les conteneurs à observer doivent être accessibles dans son contexte Docker ; pour des hôtes distincts, compléter avec des relevés horodatés sur chaque hôte. Les étiquettes de conteneurs exportées et `public_topology` doivent être anonymisées.

```text
python tools/benchmark_lab.py --config /srv/private/benchmark.json --output reports/benchmark-10.json --volumes 10 --repeats 3
python tools/benchmark_lab.py --config /srv/private/benchmark.json --output reports/benchmark-100-1000.json --volumes 100,1000 --repeats 3
```

Le résultat ne peut pas écraser un fichier existant. Le protocole est écrit avant le premier appel ; chaque répétition terminée sauvegarde ses données brutes. Un HTTP 200 MISP contenant une erreur n'est pas accepté comme une création. Une publication non disponible, une réception refusée et un import non confirmé restent des échecs.

## Résultats disponibles

**Aucune mesure MISP réelle de 10/100/1 000 n'a encore été exécutée pour cette US.** MISP B et les identifiants de mesure ne sont pas fournis. Les tests du pilote utilisent HTTP simulé : ils vérifient les deux suites d'appels, les refus et les statistiques ; leurs temps ne sont pas publiés comme performances du projet. Le cahier des charges et le protocole doivent être relus avant une comparaison finale ; aucun gain de vitesse n'est présupposé.
