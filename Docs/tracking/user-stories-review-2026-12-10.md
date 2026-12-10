# Review of sprint user stories on 10 December 2026

The stories marked Done in Jira are mostly implemented. US-025 has a reproduced runtime defect; US-010 and US-018 still have an error-reporting gap; US-028 has a requirement discrepancy.

Develop was updated to PR #35 (`f2cc98e`). Its US-020 screen and directory listing were combined with yesterday's unpushed admission integration. The combined API journey passed 12 real Besu checks using existing organisations and keys. [US-020 evidence](../evidence/US-020/README.md).

| User story | Result |
|---|---|
| US-010 MISP connection and diagnostic | Implemented and tested; Nginx masks distinct backend errors. Live diagnostic failure scenarios still need acceptance evidence. |
| US-011 Publication contract | Implementation and invariants verified by contract tests. |
| US-012 Contract deployment | Implementation, deployed bytecode and recorded real-chain deployment checks verified. |
| US-013 Locally signed transactions | Implementation and recorded real Besu signing/confirmation checks verified. |
| US-016 Collaborators | Invitation, activation, expiry, role restrictions, session invalidation and isolation tested. |
| US-020 Authenticated public-key directory | Combined membership integration, current admin API, directory reads and real A/B keys verified. Operator configuration and Gateway enrollment remain required setup. |
| US-018 MISP event browsing | Implementation present; real-MISP pagination/filter acceptance and browser error reporting remain open. |
| US-014 Membership requests | Implementation and recorded gateway-to-admin workflow verified. |
| US-015 Approval and on-chain admission | Implementation tested; imported US-020 evidence includes real approved A/B admissions. A new complete admission was not executed during merge verification. |
| US-019 Local event creation | Implementation tested and existing real-MISP creation/readback evidence verified. |
| US-021 Frozen sharing draft | Selection, snapshot, restrictions and refusals tested. Its connection to the real US-020 recipient key is now verified. |
| US-022 Encrypted packet and hash | Real cryptographic round trips, randomness, tampering and hash checks pass. |
| US-023 Recipient key envelopes | Recipient/producer recovery and unauthorised organisation/key-version refusals pass. |
| US-024 Atomic private storage | Persistence, interrupted writes, path restrictions and conflict handling tested. |
| US-025 Proof and rights reads | Incomplete: the unbounded event-log request is rejected by real Besu's range limit. Bound the query and demonstrate a confirmed proof readback. |
| US-028 Exchange request authentication | Ed25519 signing and replay protection work in tests; Jira says EIP-191. Align the accepted requirement. |
| US-027 Confirmed-event indexer | Checkpoint, recovery, rebuild and failure behaviour tested; live indexing of existing events verified in the earlier audit. |
| Health-contract task | Sharing/blockchain health routes and ownership contracts verified by the validator. |

Each row states the technical evidence available. Required peer reviews remain a separate acceptance requirement; missing recorded evidence does not establish that implementation is absent.
