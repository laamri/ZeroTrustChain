# US-037 (SCRUM-46) — Reprendre une publication interrompue sans la dupliquer

## Livré (`services/sharing`)
- **Worker de reprise** `RecoveryWorker` (`app/publications.py`), démarré avec le service (`PUBLICATION_RECOVERY_INTERVAL`, 30 s ; 0 = désactivé) : reprend les tâches durables du workflow US-026 dont la publication a été demandée et qui ne sont pas terminées (`draft`, `prepared`, `submitted`, `confirmed`), et les échecs **transitoires** arrivés à échéance.
- **Réconciliation avant tout envoi** : si une opération du registre est déjà enregistrée pour la tâche, elle est relue (`ledger.get`) avant toute soumission ; connue → suivie jusqu'à confirmation ; jamais de seconde transaction pour la même tâche.
- **Reprise bornée** : attente exponentielle (`backoff_s · 2^n`), au plus `max_attempts` (5) reprises automatiques ; au-delà, échec explicite non retentable (« Abandon après n reprises automatiques »). Les erreurs définitives ne sont jamais reprises automatiquement.
- **Opération close** : un échec qui retire le paquet (rien d'envoyé, ou transaction rejetée) efface l'operation_id ; la reprise repart d'un nouveau paquet et d'une nouvelle opération. Issue inconnue : paquet et opération conservés, relus d'abord.
- **Verrouillage** : bail en base (`lease_owner`, `lease_until` dans `drafts.sqlite3`, `UPDATE … WHERE` atomique) — deux workers (threads ou processus) ne traitent jamais la même tâche ; un bail expiré (worker arrêté) est repris.
- **Paquet manquant** : une preuve confirmée dont le fichier manque reste `unavailable` ; la relance ne fait que relire le stockage, ne resoumet ni ne réécrit la preuve.
- **Relance habilitée** `POST /api/v1/sharing/drafts/{draft_id}/retry` (`retryDraftPublication`, contributor/org_admin) : seulement depuis `failed` ou `unavailable` (sinon 409) ; compteur de reprises remis à zéro ; organisation suspendue refusée (US-035).
- Web : bouton « Relancer la publication » / « Revérifier le paquet ».

## Tests (`tests/test_recovery.py`, 10)
| Critère | Tests |
|---|---|
| CA1 arrêt juste après soumission | `test_arret_apres_soumission_retrouve_la_confirmation_sans_seconde_publication`, `test_reprise_d_une_tache_soumise_suit_la_meme_operation` |
| CA2 transitoire borné / définitif explicite | `test_erreur_transitoire_reprise_de_facon_bornee`, `test_reprise_transitoire_aboutit_des_que_le_service_revient`, `test_erreur_definitive_reste_en_echec_explicite`, `test_transaction_rejetee_relancee_avec_une_nouvelle_operation` |
| CA3 un seul worker par tâche | `test_tache_sous_bail_d_un_autre_worker_non_traitee`, `test_deux_workers_simultanes_une_seule_soumission` |
| CA4 fichier manquant, preuve non réécrite | `test_preuve_confirmee_fichier_manquant_jamais_disponible_ni_reecrite` |
| Relance habilitée | `test_relance_refusee_hors_echec_et_pour_un_lecteur` ; web `tests/publication.test.mjs` |

## Limites
- **Unitaire uniquement** : service blockchain simulé (FakeLedger) ; stockage et base SQLite réels. Pas de test sur Besu réel.
- Le bail suppose une horloge cohérente entre workers partageant le même volume de données.
- Hors périmètre : rendre disponible un fichier perdu (seule la revérification est proposée) et reprendre les imports reçus.

## Exécution (hors Docker, venv local Python 3.13)
- sharing : 466 passed, 1 skipped (dont 10 nouveaux dans `test_recovery.py` ; `test_storage.py` autorise la nouvelle route de relance, qui ne sert aucun fichier).
- web : `npm test` 68/68, `npm run build` OK.
- contrats : `tools/contracts/validate.py` 108/108.
