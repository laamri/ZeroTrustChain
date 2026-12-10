# US-027 (SCRUM-38) — Indexer les événements confirmés et reprendre après redémarrage

## Livré
- `services/blockchain/app/ledger/indexer.py` (`EventIndexer`), SQLite `DATA_DIR/chain-index.sqlite3` :
  - événements de tous les contrats **réels** du manifeste (les contrats simulés sont ignorés), par tranches jusqu'à `tête − INDEX_CONFIRMATIONS` ;
  - unicité `(tx_hash, log_index)` ; chaque tranche et son checkpoint sont écrits dans **une seule transaction** ;
  - départ : `INDEX_START_BLOCK`, sinon le plus ancien bloc de déploiement du manifeste ;
  - notification interne `proof_notifications` (une par `PublicationVersionPublished`, jamais dupliquée, `mark_delivered`) ;
  - état dégradé persistant (`status()` : checkpoint, nombre d'événements, notifications en attente, `degraded`, `last_error`).
- Rattrapage automatique dans la boucle de fond existante du service (20 tranches par passage) ; erreur journalisée par son code seulement.
- Commandes : `python -m app.ledger.indexer catch-up | rebuild | status` (sortie JSON).

## Tests (`services/blockchain/tests/test_indexer.py`, 16 tests, chaîne simulée)
| Critère | Tests |
|---|---|
| CA1 une seule fois malgré relecture | `test_publication_confirmee_indexee_une_seule_fois`, `test_references_publiques_minimales` |
| CA2 redémarrage sans trou ni doublon | `test_interruption_puis_redemarrage_rattrape_sans_trou`, `test_erreur_au_milieu_d_une_tranche_n_ecrit_rien_de_partiel` |
| CA3 reconstruction identique, sans secret | `test_reconstruction_produit_les_memes_references`, `test_aucun_secret_dans_l_index` |
| CA4 erreur RPC : checkpoint conservé, état dégradé | `test_erreur_rpc_conserve_le_checkpoint_et_signale_l_etat_degrade`, `test_noeud_injoignable_avant_lecture`, `test_journal_hors_tranche_refuse` |
| Commandes et configuration | `test_commande_rebuild_et_status`, `test_commande_sans_registre`, `test_configuration_invalide`, confirmations, bloc de départ, contrat simulé |

Service blockchain complet dans son image : 92 tests réussis.

## Limites
- Pas d'exécution contre Besu réel : `blockchain-org-a` n'a pas de manifeste monté sur la pile de développement ; `PublicationRegistry` dépend d'US-012 (branche de hiba non fusionnée).
- Pas de gestion de réorganisation : QBFT a une finalité immédiate ; `block_hash` est conservé pour un contrôle futur.
- La notification est une boîte de sortie locale ; son consommateur (catalogue US-030) n'existe pas encore.
