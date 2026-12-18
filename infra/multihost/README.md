# Laboratoire multi-hôtes — US-049

Le générateur `tools/multihost.py` découpe les profils existants US-048 en quatre projets locaux A/B/C/D. A et B doivent avoir des IPv4 différentes. Chaque projet reçoit son validateur ; D reçoit aussi la coordination. C héberge uniquement son validateur. Cette répartition ne prouve pas une indépendance d'administration.

**État : profils vérifiés avec Docker Compose ; échange réel sur deux machines non encore exécuté.** Les noms et adresses du laboratoire doivent être remis par l'opérateur avant la recette. Aucun secret n'est copié par le générateur : il écrit uniquement Compose, Nginx, genesis public et liste publique des enodes.

## Inventaire public

Créer hors des secrets un JSON de cette forme, avec quatre entrées `a`, `b`, `c`, `d` :

```json
{
  "chain_id": 20261,
  "genesis_sha256": "empreinte SHA-256 du fichier genesis commun, 64 hexadécimaux",
  "validators": ["adresse publique A", "adresse publique B", "adresse publique C", "adresse publique D"],
  "hosts": {
    "a": {
      "address": "192.0.2.10",
      "enode_public_key": "clé publique de noeud, 128 hexadécimaux sans préfixe",
      "ui_name": "org-a.lab.example",
      "exchange_name": "exchange-a.lab.example"
    }
  }
}
```

Ce schéma illustratif n'est pas un inventaire exécutable : compléter les quatre entrées avec les valeurs publiques réelles. Ne pas mettre de clé privée, mot de passe ou jeton dans ce fichier : les champs supplémentaires sont refusés. Conserver le même genesis que le réseau retenu ; ne pas régénérer les clés ou genesis d'un réseau déjà utilisé. Les adresses `192.0.2.*` et domaines `.example` sont des exemples, pas des cibles déployées.

## Préparer chaque machine

Cloner la même révision du dépôt sur chaque hôte. Installer Docker Compose 2.24.4+ et Python 3.12+. Le script est exécuté **sur l'hôte cible** : ses chemins absolus sont propres à ce clone. Distribuer le genesis, les manifestes de déploiement publics et l'inventaire commun. Les contrats sont déployés une seule fois sur cette chaîne ; conserver le manifeste identique, vérifier adresses/code/chain ID avec les commandes de [déploiement des contrats](../../contracts/README.md).

Provisionner séparément les secrets de chaque organisation, dans un répertoire privé local (exemple `/srv/ztc-private`). Il contient le fichier `org-a.env` pour A (B/D selon l'hôte), les sous-répertoires utilisés par les montages `.secrets` du profil de base et `validator/key` pour **ce seul validateur**. Le fichier d'environnement est obligatoire ; les valeurs du fichier exemple du dépôt restent les valeurs de départ publiques. Configurer les chemins de clés et manifestes selon les variables documentées dans `config/org-*.env.example`.

Ne jamais distribuer le répertoire `infra/besu/generated/nodes` entier à un membre. Remettre uniquement son identité de noeud ; les enodes et adresses des autres restent publics. Vérifier que la clé locale correspond à l'enode et à l'adresse de validateur de l'inventaire. La restauration d'un validateur exige d'arrêter son ancienne instance avant réemploi de son identité.

Pour TLS, provisionner sous `tls/trust/ca.pem` la racine publique commune et sous `tls/servers/edge/` le certificat/clé de ce frontal. Le certificat couvre son `ui_name`, son `exchange_name` et `localhost` (sonde locale). La clé de CA reste chez son détenteur, hors des montages applicatifs. La commande TLS locale US-048 génère des noms `.localhost` : **ces certificats ne conviennent pas aux noms multi-hôtes**. Faire émettre les certificats avec les SAN réels par l'autorité du laboratoire. Ne pas désactiver la validation TLS.

Les MISP propres à A et B suivent le [profil HTTPS existant](../recipe/README.md), sur les réseaux `ztc-recipe-misp-a/b`. Le réseau RPC local est `ztc-recipe-rpc-a/b/d`, le validateur y est accessible par `node-a/b/d:8545`. Les services CTI, Sharing et blockchain réutilisent leurs configurations existantes ; aucune logique métier n'est modifiée.

## Résolution et règles réseau

Configurer DNS (ou fichiers hosts **sur les machines et dans la résolution des conteneurs**) pour tous les noms de l'inventaire. `.localhost` désigne la machine courante et ne convient pas entre hôtes. L'annuaire signé doit annoncer les origines réelles `https://exchange-a.lab.example:8445` et B équivalente, avec les clés publiques actuelles.

| Flux | Autoriser | Garder fermé |
|---|---|---|
| Postes de recette → frontal local | TCP 8445 | HTTP 80, API internes directes |
| A/B → origine d'échange du partenaire | TCP 8445, TLS vérifié, signatures applicatives | Base SQL, cache, stockage, MISP direct |
| Les quatre validateurs entre eux | TCP et UDP 30303, adresses inventoriées seulement | P2P depuis une adresse extérieure au labo |
| Service blockchain → son noeud | Réseau RPC Docker local | RPC 8545 distant : publication sur boucle locale uniquement |

Le réseau d'échange autorise la sortie pour joindre l'autre hôte ; les réseaux d'organisation et RPC restent privés. Le filtrage inter-hôtes est une règle du pare-feu de l'opérateur, pas une garantie fournie par un réseau bridge Docker. Aucun service Sharing ne publie son propre port hôte.

## Générer et vérifier

Depuis le clone de l'hôte A, adapter les chemins (sous Windows, utiliser des chemins absolus Windows) :

```text
python tools/multihost.py validate --inventory inventory.json
python tools/multihost.py render --inventory inventory.json --host a --private-root /srv/ztc-private --genesis /srv/ztc-public/genesis.json --output /srv/ztc-public/profile-a
docker compose -f /srv/ztc-public/profile-a/compose.json config --no-env-resolution --quiet
docker compose -f /srv/ztc-public/profile-a/compose.json up -d --build
docker compose -f /srv/ztc-public/profile-a/compose.json ps
python tools/multihost.py observe --inventory inventory.json --rpc-url http://127.0.0.1:8545
curl --fail --cacert /srv/ztc-private/tls/trust/ca.pem https://org-a.lab.example:8445/status/gateway
```

Le dossier de sortie doit être neuf ; aucun fichier existant n'est écrasé. Répéter sur B/C/D avec le rôle correspondant. Les clés, données et certificats doivent exister avant le démarrage. `observe` relit chain ID, nombre de pairs, liste exacte des quatre validateurs et hash du bloc genesis. Une différence ou une route RPC fermée renvoie un code de sortie non nul. Comparer le hash du bloc genesis dans les quatre relevés ; le hash du bloc n'est pas le SHA-256 du fichier genesis. La sonde HTTPS atteste le frontal accessible, pas le premier partage.

## Recette multi-hôtes à consigner

Sur les vraies instances, suivre l'[atelier A → B](../../Docs/user-guide/workshop.md), avec les noms distants et comptes du laboratoire. Conserver : révision Git et images, inventaire anonymisé, sorties `observe` des quatre hôtes, résultat HTTPS depuis A vers B et inversement, publication/version/transaction, réception vérifiée, import MISP B, refus de C et heure des observations. Ne pas publier les fichiers d'environnement, cookies ou clés. Un test Compose local ou deux conteneurs sur le même moteur ne remplace pas ce critère.

En cas de route fermée : vérifier résolution DNS depuis le conteneur émetteur, port autorisé, SAN/CA et annuaire. Si zéro pair : vérifier TCP/UDP 30303, enodes, permissionnement et genesis. Si preuve visible mais paquet inaccessible : vérifier le frontal d'échange, le statut des membres et le stockage du producteur ; ne pas qualifier cela d'import réussi. Les erreurs métier restent traitées par les services existants.
