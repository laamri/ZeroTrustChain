# US 020 integration with current develop

The administrator screen and member listing from PR #35 (`f2cc98e`) are combined with yesterday's previously unpublished admission integration (`d5cd344`).

The current screen uses `/api/v1/sharing/encryption-key` and `/api/v1/sharing/directory`. The original interface under `/api/v1/sharing/directory/` remains compatible. Both use the same approved identity, provisioned key, verified Gateway delegation and signed TLS connection.

## Criteria and results

| Acceptance criterion | Evidence |
|---|---|
| Active organisation declares its approved public key | Approved membership plus independently verified Gateway enrollment supplies the association. The integration test completes approval and publication. Real Besu checks reuse A/B's existing declarations through the current screen API. |
| Another organisation cannot replace a key or declare for B | Tests cover organisation binding, role, user/audience confusion and immutable entries. Integration checks inactive callers/targets and conflicting publication. |
| Reads return coherent public key, fingerprint and version | Both interfaces use the same kid and DER/SPKI fingerprint. Current own-key and directory APIs are checked with real A/B admissions and published keys. |
| Inactive, invalid and unknown references fail | Tests cover suspension, unknown references, malformed keys, invalid signatures and unavailable dependencies. |

Validation on 10 December 2026:

- Sharing: **313 tests passed**, including current screen API use with provisioned identity.
- Admin: **105 tests passed**.
- Gateway and shared authentication: **207 tests passed**; after restoring the replay response header, the **17 relevant relay/delegation tests** passed again.
- Frontend: **52 tests passed**, production build passed.
- Contracts: **108/108 checks passed**, matrix regenerated for **55 operations**, Compose configuration passed.
- Process integration: **one journey passed** with real local HTTPS, sessions, signatures and SQLite against a simulated registry. It covers both interfaces, concurrent retry, cross-organisation reads, suspension refusal and restart persistence.
- Existing Besu environment: [**12/12 checks passed**](us020-merged-live-2026-12-10.json). Current screen APIs read and idempotently republish existing A/B keys; directory reads return active admitted organisations; US-021 retrieves B's actual published key.

The live verification sent **zero chain transactions**, created **zero new admissions**, and checked that public key material and US-005 manifests remained unchanged. Temporary verification processes were stopped afterwards.

## Merge resolutions and operation

The current develop UI, listing, publication contracts, transaction commands, envelope module, proof reader and indexer are preserved. `app/provisioned_directory.py` shares the existing recipient validation types, including the public key needed by US-023. Both declaration operation names remain supported, and the Gateway strips client credentials before issuing its own audiences.

Use the [operator setup](../../contracts/public-key-directory/integration.md) for approved identity, Gateway enrollment and key mounts. The US-005 PEM-fingerprint discrepancy remains a separate migration issue; this integration computes DER/SPKI without changing existing keys, accounts, kid values or manifests.

The local API journey is verified. Fresh visual browser acceptance and independent team review remain separate acceptance evidence.

Earlier evidence: [delivery](delivery.md), [integration history](integration-2026-12-10.md), [real Besu journey](besu-latest-journey-2026-12-10.json), [refusal checks](besu-latest-refusals-2026-12-10.json).
