# Relation, Adjacency, and Opaque Resource-Reference Transport Qualification (`#166`, `#168`, `#177`)

This document records Dactyl's transport qualification for Decapod's schema-native
engineering-state initiative (`DecapodLabs/decapod#2277`, `DecapodLabs/dactyl#166`,
`DecapodLabs/dactyl#168`, and `DecapodLabs/dactyl#177`).

## 1. Architectural Boundary & API Sufficiency Decision

Dactyl adds **no** `graph.*` API, **no** `evidence.*` API, **no** second storage
engine, and **no** domain policy or authorization interpreter:

- **Agent interface isolation**: All agent-facing graph, relation, and evidence
  operations enter through `decapod` CLI / `decapod rpc`, pass Decapod domain
  admission, and reach Dactyl through the existing trusted connector. SQL and
  hosted HTTP routes remain internal transport surfaces, never an alternate
  agent interface.
- **Application-owned semantics**: Callers (Decapod) own logical table schemas,
  coordinate systems (`(stream, seq)` total order per stream, CAS `revision`,
  `lease_generation`), relevance/scoring, evidence applicability, and grant
  policy.
- **Existing surfaces suffice with two targeted contract fixes**:
  1. `StorageContext`, `Operation::{read, write, schema}`, `Connection::{read, visit_rows, write_with_attempt, atomic, atomic_with_attempt, inspect_snapshot}`, `ResourceBudget`, `SnapshotLimits`, `OperationalDisposition`, and `ActionReceipt` (`append`, `reconcile`, `stream`, including `#177` `EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION = 2` already shipped in `dactyl-db 0.25.0`) already carry bounded adjacency reads, atomic graph+event writes, and opaque resource-reference retrieval/receipt integrity.
  2. Two concrete transport/storage gaps were closed without expanding the public API surface:
     - **SQLite read-only `atomic()` snapshot coherence (`src/adapter/sqlite/mod.rs`)**: Read-only `Connection::atomic(&[Operation::read(...), ...])` batches now execute inside a drop-safe `BEGIN DEFERRED` .. `ROLLBACK` read snapshot so multi-statement reads (e.g., `[snapshot_revision, bounded_adjacency_page]` or `[snapshot_header, suffix_events]`) observe one exact SQLite snapshot without acquiring write locks or suffering mixed-generation torn reads under concurrent writers, matching single-transaction PostgreSQL/Cloud `/batch` reads.
     - **Portable `#166`/`#168` Cloud error allowlist and disposition classification (`src/http_pool.rs`, `src/error.rs`)**: Preserves typed remote refusal/staleness codes end-to-end instead of dropping them at the closed allowlist.

## 2. Portable `#166` / `#168` Cloud Error & Disposition Table

| Wire Code | `AdapterErrorKind` | `MutationOutcome` (Write) | `OperationalAction` | `ServiceOutcomeClass` | Auto-Retried by `ReadRetryPolicy`? |
| --- | --- | --- | --- | --- | --- |
| `capability_unsupported` | `Capability` | `NotAttempted` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `stale_cursor` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `cursor_expired` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `snapshot_changed` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `snapshot_stale` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `generation_mismatch` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `receipt_cursor_mismatch` | `Conflict` | `RolledBack` | `InspectAndDecide` | `StaleStateRequiresFreshRead` | Never |
| `cursor_version_mismatch` | `Protocol` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `cursor_scope_mismatch` | `Authorization` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `reference_not_found` | `NotFound` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `reference_redacted` | `Authorization` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `reference_expired` | `NotFound` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |
| `reference_digest_mismatch` | `Corrupt` | `RolledBack` | `Stop` | `DeniedOrCapacityLimited` | Never |

## 3. Portable Numeric Receipt Encoding Status (`#177`)

Client, local SQLite, and signed Cloud HTTP/RPC support for `#177`
(`src/receipt_numeric_v2.rs`, `EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION = 2`,
`ActionReceiptAppendRequest::into_exact_numeric_profile`,
`CloudConnector::with_exact_numeric_receipts`, and pinned legacy v1 vectors in
`tests/fixtures/action_receipt_v1_numeric.json`) is already merged and published
in `dactyl-db 0.25.0`. `tests/relation_and_reference_transport_166_168.rs`
additionally exercises exact-numeric v2 envelopes carrying opaque resource
references across SQLite persistence, transient-connection retirement readback,
and signed Cloud gateway streaming. Live hosted Propodus v2 round-trip
qualification remains external to offline driver tests.

## 4. Paired-Reference Transport Conformance (`#168` / `DecapodLabs/decapod#2394`)

`tests/paired_reference_conformance_168.rs` qualifies Dactyl's existing read-only
envelopes (`StorageContext`, `Operation::read`, coherent read-only SQLite
`Connection::atomic`, `Connection::visit_rows`, `CloudConnector::control_request_with_attempt_async`,
`stream_action_receipts_async`, `reconcile_action_receipt_async`, and
`read_observation_async`) with **zero public API changes** because no envelope
incompatibility was reproduced:

- **Interleaved same-label / distinct-revision fixture**: Interleaves bounded
  pages for two exact immutable references sharing the identical display label
  (`src/auth/policy.rs`) with distinct revisions (`REV_A`, `REV_B`) against a
  serial baseline oracle on both `local_sqlite` and `synthetic_http` (`supabase`).
- **Delay, cancellation, and observation generation transition**: Delays Ref A's
  page 2 while cancelling Ref B's in-flight retrieval (`visit_rows` early stop on
  SQLite yielding `ScanOutcome { complete: false }`; Tokio future cancellation on
  Cloud releasing the `ResourceBudget` HTTP pool permit under `max_in_flight = 2`),
  then advances observation generation (`1 -> 2`) and points the shared display
  label at a newer `REV_C` before resuming.
- **Fail-closed resume and exact restart verification**: Resuming Ref A's `gen = 1`
  cursor under `gen = 2` fails closed (`StaleGeneration` on SQLite; `409
  generation_mismatch` -> `AdapterErrorKind::Conflict` / `InspectAndDecide` /
  `StaleStateRequiresFreshRead` with zero auto-retries even under
  `ReadRetryPolicy::bounded()` on Cloud). Cross-scope cursors
  (`cursor_scope_mismatch`), missing bases (`projection_base_missing`),
  delayed/reordered wrong-stream receipt pages (`receipt_cursor_mismatch`), and
  revoked grants (`grant_revoked`) fail closed without touching a retained local
  SQLite database. Fresh restart reads pinned to exact `REV_A` and `REV_B` match
  the serial oracle byte-for-byte with zero implicit latest substitution to `REV_C`
  and zero cross-reference mixing, and exact historical receipts survive transient
  writer retirement.

## 5. Proof Scope & Non-Proven Boundaries

- **`local_sqlite` (`tests/relation_and_reference_transport_166_168.rs`, `tests/paired_reference_conformance_168.rs`)**:
  Verified against host SQLite C-ABI — concurrent-writer read-only `atomic()`
  snapshot coherence, 16-node / dense / cyclic bounded adjacency keyset
  pagination, tight `ResourceBudget` and `SnapshotLimits` enforcement, atomic
  graph+event rollback and dual-stream `(stream, seq)` isolation, interleaved
  paired-reference delay/cancel/generation-change conformance against serial
  reads, and historical readback/tamper detection for v1/v2 opaque
  resource-reference receipts.
- **`synthetic_http` (`tests/relation_and_reference_transport_166_168.rs`, `tests/paired_reference_conformance_168.rs`)**:
  Verified against loopback DPoP-authenticated Cloud gateway fixtures — all 12
  portable `#166`/`#168` error codes with `ReadRetryPolicy::bounded()` (zero
  auto-retries, zero SQLite fallback), commit-before-ack socket drop on atomic
  graph+event writes (`Uncertain` -> `Reconcile` via `ServerReadback` with zero
  replay), async interleaved paired-reference delay/cancellation/generation-change
  conformance with HTTP pool permit release and exact observation/receipt
  readback, and exact-numeric v2 receipt append/stream/tamper rejection.
- **Released Decapod CLI/RPC consumer (`DecapodLabs/decapod#2338`, merged `339e71d7`, shipped in `decapod v0.188.0+`)**:
  Consumes published `dactyl-db = "=0.26.0"` and qualifies bounded graph reads,
  mutation+event writes, read-only `atomic()` snapshot coherence, and all 12
  portable `#166`/`#168` error dispositions through `decapod` CLI/RPC.
- **`live_propodus`, `hosted_supabase`, `local_postgres`**:
  **Explicitly unavailable / not attested here.** Successful local driver and
  loopback fixtures never substitute for live hosted service qualification.
