# US-035 (SCRUM-45) — Suspendre une entreprise et faire appliquer son statut courant

## Livré
- **Admin** `PATCH /api/v1/admin/organizations/{org_id}/status` (`setOrgStatus`, coordinator) — `services/admin/app/membership/suspension.py` :
  - motif obligatoire, `Idempotency-Key` ; seul un membre **admis** et **actif dans OrganizationRegistry** peut être suspendu ; une seule demande en cours par organisation ; le coordinateur ne peut pas se suspendre ;
  - commande `suspend_org` soumise au service blockchain du coordinateur (compte de gouvernance, jamais détenu par admin) ; la décision n'est **effective** qu'après confirmation **et** relecture du registre (statut suspendu) ;
  - suivi : la reprise avec la même clé relit la transaction sans la dupliquer ; résultat inconnu → `unknown`, relu plus tard ; transaction revertée/échouée → `failed`, erreur visible, statut inchangé ;
  - audit dans le journal de la demande d'adhésion : `suspension_requested`, `suspension_submitted`, `suspension_confirmed` / `suspension_failed` ; l'admission reste approuvée, rien n'est effacé.
- **Application du statut courant** (relu à chaque action, aucun cache) :
  - inter-organisations : l'API d'échange refuse une organisation suspendue (`ORG_NOT_ACTIVE`, US-028) — y compris une **requête signée avant la suspension** ; l'annuaire écarte les organisations suspendues (US-020) ;
  - publication : PublicationRegistry refuse (`requireActivePublisher`) ; le service de partage refuse désormais **avant** tout chiffrement ou transaction (`ORG_NOT_ACTIVE`), même avec une **session antérieure** ;
  - réception : refus de toute nouvelle transmission demandée par une organisation suspendue ;
  - les publications et réceptions antérieures restent lisibles (preuves attribuées à leur compte, copies non déclarées effacées).
- Web : formulaire « Suspendre l'entreprise » dans la fiche d'une demande approuvée (coordinateur), avec suivi de la transaction ; `web/src/suspension.js`.
- Contrat `admin.openapi.yaml` : description, schéma de la réponse 202, 422 et 503.

## Tests
| Critère | Tests |
|---|---|
| CA1 coordinateur seul, membre actif, effective après confirmation | admin `test_suspension_effective_only_after_confirmation`, `test_only_the_coordinator_can_suspend`, `test_only_an_active_admitted_member`, `test_validation_and_idempotency` |
| CA2 plus de publication ni de nouvelle transmission | sharing `test_requete_signee_avant_la_suspension_refusee_apres`, `test_organisation_suspendue` (existant), `test_publication_refusee_apres_suspension_avec_session_anterieure`, `test_reception_refusee_apres_suspension` |
| CA3 transaction échouée : état cohérent, erreur visible | admin `test_failed_transaction_keeps_a_consistent_visible_state`, `test_unknown_result_then_resume_without_duplicate`, `test_refused_before_sending`, `test_unreadable_registry_or_missing_ledger` |
| CA4 antériorité conservée, rien d'effacé | admin `test_audit_keeps_admission_and_suspension_and_erases_nothing` ; sharing `test_publication_anterieure_reste_lisible_apres_suspension`, `test_reception_anterieure_reste_lisible_apres_suspension` |
| Web | `web/tests/suspension.test.mjs` |

## Limites
- **Unitaire uniquement** : service blockchain et registre simulés côté admin ; pas de transaction `suspendOrganization` sur un vrai réseau Besu ici (le contrat et son test Solidity existent déjà, US-012).
- Réactivation (`status: active`) non prise en charge : 422 (hors périmètre).
- Le refus anticipé du partage n'a lieu que si le registre est lisible ; sinon PublicationRegistry et l'API d'échange du producteur appliquent le statut.
- Les sessions utilisateur de la passerelle ne sont pas révoquées : chaque action sensible relit le statut dans le registre.
