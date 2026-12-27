# dactyl

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.203.2-dc2626)](https://github.com/DecapodLabs/decapod)

One small Rust datastore surface over local SQLite, Vercel Neon, and managed
Supabase HTTP/RPC — without rewriting driver code per backend or guessing
whether a remote write landed.

`dactyl-db` binds typed values, normalizes returned rows, executes
all-or-nothing atomic batches, enforces explicit per-call resource budgets, and
classifies every failure so applications know whether a mutation was never
attempted, cleanly rolled back, or requires readback reconciliation.

Dactyl is deliberately not database-administration tooling. Callers own schema
design, migration ids and ordering, grouping policy, retries, analytics, and
business intelligence. Dactyl owns only physical execution, local durability,
atomic batch boundaries, access mode, and result/error normalization.

## Quick start

Add `dactyl-db` (Rust and Cargo 1.85 or newer) with the features you need:

```toml
[dependencies]
dactyl-db = { version = "0.30.2", features = ["sqlite", "neon", "supabase"] }
```

For independent per-workspace selection, use `LogicalTarget::local` (local
SQLite) and `LogicalTarget::cloud` (Decapod Cloud) with `LogicalConnector` as
described in [logical connectors](docs/cloud-connectors.md).
Local resolves to SQLite; Decapod Cloud discovers the native Supabase RPC
profile and uses the current managed user access token (with optional
caller-supplied `DPoP` proofs via `RequestProofSigner`). The caller retains
private session and key custody.

For an explicit local route, open a `Connection` directly:

```rust
use dactyl_db::{Connection, DatastoreRoute, Parameter};

let db = Connection::open(DatastoreRoute::sqlite("/tmp/app.db"))?;
db.write(
    "update accounts set last_seen = $1 where id = $2",
    &[Parameter::Integer(1_725_000_000), Parameter::Integer(7)],
)?;
```

Or use the ambient compatibility API with environment selectors:

```text
DATASTORE=sqlite DATASTORE_ROUTE=/path/to/app.db
# or
DATASTORE=neon DATASTORE_ROUTE=https://your-neon-service.example DATASTORE_TOKEN=...
# or
DATASTORE=supabase DATASTORE_ROUTE=https://storage-service.example DATASTORE_TOKEN=...
```

```rust
use dactyl_db::{read, write, Parameter};

fn load_app_rows() -> Result<(), dactyl_db::DactylError> {
    write(
        "insert into app_events (name) values ($1)",
        &[Parameter::Text("opened".into())],
    )?;

    let rows = read("select name from app_events order by id", &[])?;
    for row in rows.iter() {
        println!("{}", row.get_str("name")?);
    }
    Ok(())
}
```

Remote callers provide application-owned context separately from the physical
route. The context payload must be a JSON object and its fields are opaque to
Dactyl:

```rust
use dactyl_db::{Connection, DatastoreRoute, StorageContext};
use serde_json::json;

let context = StorageContext::new(
    1,
    json!({"opaque_target": "target", "opaque_session": "session"}),
)?;
let db = Connection::open_with_context(
    DatastoreRoute::neon("https://your-neon-service.example", None),
    Some(context),
)?;
```

Neon requests without a valid context fail closed with a typed
`authentication_required` or `invalid_context` error before Dactyl sends SQL.

Use an explicit physical batch and generated-key result when those semantics
matter:

```rust
use dactyl_db::{Connection, DatastoreRoute, Operation, Parameter};

let db = Connection::open(DatastoreRoute::sqlite("/tmp/app.db"))?;
let result = db.atomic(&[
    Operation::schema("create table if not exists events (id integer primary key, name text)", Vec::new()),
    Operation::write("insert into events (name) values ($1)", vec![Parameter::Text("opened".into())]),
])?;
```

## Rust compatibility

Dactyl requires Rust and Cargo 1.85 or newer. Consumers using Rust 1.75 must
upgrade their toolchain before adopting the next 0.x minor release. Public
Rust APIs and transport behavior are unchanged by this MSRV increase.

Cargo resolves reqwest's inactive HTTP/3 dependencies even though Dactyl does
not enable HTTP/3. The manifest requires patched `quinn-proto` 0.11.19 or newer
in that graph. Its Rand dependency uses Edition 2024, which Cargo 1.75 cannot
parse. The proof suite checks both this package's lock and a lock-free consumer
on Rust 1.85, alongside the existing feature matrix, lint and package checks.
An inactive dependency is not an advisory exemption; the version-floor checks
are specific regression guards and do not replace a consumer's full audit.

## What is shared

SQLite, Neon, and Supabase expose the same application contract:

- `read(sql, params)` returns owned `Rows`; `Connection::visit_rows(sql, params, visitor)`
  streams normalized `Row` values incrementally and distinguishes deliberate
  early stop (`ScanOutcome.complete = false`) from resource-budget errors.
- `Connection::open_with_budget(route, options, context, ResourceBudget)`
  applies explicit per-operation and per-batch bounds on SQL, context,
  parameters, wire bodies, columns, rows, decoded result bytes, and HTTP
  deadlines while keeping `OpenOptions { access_mode, lock_timeout }` struct
  literals source-compatible. See [resource budgets](docs/datastore/resource-budgets.md).
- `DactylError::failure_origin()` and `DactylError::mutation_outcome()` classify
  `LocalBudget` vs `RemotePolicy` vs `MalformedResponse` and `NotAttempted` vs
  `RolledBack` vs `Uncertain` so callers never blindly replay an uncertain
  remote write without idempotency.
- `write(sql, params)` returns the affected-row count for compatibility;
  `write_result` also returns explicit generated keys.
- `atomic(&[Operation])` executes an opaque all-or-nothing batch and preserves
  result order. Empty batches are no-ops, and a failed batch persists nothing.
  It does not implement retry, nesting, or idempotency policy.
- `OpenOptions { access_mode: ReadOnly, .. }` opens a non-mutating handle.
- Values are bound as `Null`, `Bool`, `Integer`, `Real`, `Text`, or `Blob`.
- The HTTP adapters forward SQL to `/query` and atomic batches to `/batch`.
- `StorageContext` is a versioned opaque `{ version, payload }` envelope. It
  is ignored by local storage and forwarded unchanged by remote adapters; Dactyl does not
  interpret tenancy or authorization fields.
- Adapter failures use typed categories including busy/locked/timeout,
  constraint/conflict/version-conflict/transaction-aborted, read-only,
  capability, value, storage, transport, authentication/authorization, quota,
  rate-limit, and protocol failures. Remote stable error codes are available
  through `DactylError::adapter_code()` without parsing provider messages.

The local implementation is a thin private C-ABI connection behind the same
public contract. The optional `sqlite` feature dynamically loads the host's
shared SQLite library at runtime; Dactyl does not compile or bundle SQLite,
and does not duplicate SQLite's file format, parser, pager, journal, or query
planner. The route name and `DATASTORE=sqlite` setting therefore mean what
they say: the requested path is an ordinary SQLite database.

## Bounded local diagnostics

Bounded local diagnostics use `Connection::inspect_snapshot(SnapshotLimits,
callback)`. Open a dedicated read-only SQLite connection, then use
`SnapshotReader::read` or its incremental `visit` method within the callback.
All queries share one snapshot and resource budget. Early stop is explicit;
budget exhaustion returns an error. Remote adapters currently reject this
capability without issuing a request. See [snapshot inspection](docs/snapshot-inspection.md)
for guarantees and limits.

## Logical local SQLite and Decapod Cloud connectors

Applications select local SQLite (`LogicalTarget::local`) or Decapod Cloud
(`LogicalTarget::cloud`) per workspace through `LogicalTarget` and
`LogicalConnector` (or `DatastoreRoute::for_backend`) without process-global
state or ambient environment variables. Portable connector, session, proof, and
account types (`LogicalTarget`, `LogicalConnector`, `AuthenticationSecrets`,
`AuthenticationStart`, `UserSession`, `AccountOperation`, `AuthScheme`,
`RequestProof`, `RequestProofInput`, `RequestProofSigner`,
`CloudResponseMetadata`, `ScmProvider`, `ScmCredential`) compile across all
feature combinations. Dactyl resolves local targets to SQLite and Decapod Cloud
targets to native Supabase RPC, never falls back to SQLite on cloud discovery
or capability errors, and surfaces `outcome_unknown` /
`MutationOutcome::Uncertain` on post-send ambiguous one-time or mutating calls
so callers never blindly replay them. `LogicalConnector` and `CloudConnector`
discover the public deployment profile at `/functions/v1/decapod-onboarding`
(with bounded HTTP `404` fallback to legacy `/functions/v1/propodus-onboarding`
during cutover), support caller-supplied RFC 9449 `DPoP` proofs via
`RequestProofSigner` alongside explicit `Bearer` compatibility mode, capture
redacted `Decapod-Cloud-*` / `DPoP-Nonce` response metadata, and transport
managed authentication, device enrollment, and account readiness operations
(`Register`, `Status`, `Quote`, `Checkout`, `Manage`, `Portal`,
`DeviceChallenge`, `DeviceEnroll`, `DeviceStepUp`, `DeviceRevoke`). The
application owns browser interaction, key generation/keystore custody, and
private session storage, while Decapod Cloud enforces identity, repository
roles, and RLS. See [the connector and auth contract](docs/cloud-connectors.md).

Opaque authenticated control functions use `LogicalConnector::control_request`
(or `CloudConnector::control_request`) with the existing managed bearer and native
RPC profile. Calls explicitly classify read-only versus mutating transport loss,
including audit writes. See [control RPC and consumer migration](docs/control-rpc.md)
for wire bounds, uncertainty, server-owned authority and release evidence.

## Supabase service route (opt-in)

Enable the `supabase` feature and select `DATASTORE=supabase` with
`DATASTORE_ROUTE=https://your-storage-service.example` and a user bearer in
`DATASTORE_TOKEN`. Or use `DatastoreRoute::supabase(endpoint, Some(user_token))`
with `Connection::open_with_context(route, Some(context))`.

The route is an authenticated SQL-over-HTTP service backed by Supabase Postgres,
not a Supabase REST API URL or a PostgreSQL connection string. Database provider
and hosting provider are independent. `DatastoreRoute::transport()` reports
`DatastoreTransport::Local` for SQLite and `Http` for Neon/Supabase. No query has
a provider selector. Existing SQLite/Neon configuration and default features
are unchanged; an uncompiled provider fails instead of falling back locally.

A user bearer and the existing opaque `StorageContext` are required. The service
owns identity, org/group/team/user authorization, SQL capabilities and physical
PostgreSQL transactions. Shared database passwords and service-role keys must
remain server-side. The adapter never invents tenant policy from context.

Remote service endpoints must use HTTPS. Plain HTTP is accepted only for literal
loopback IP addresses for disposable local tests, never DNS names. Redirects are
refused, requests have a 15-second total budget and 5-second connection budget,
and request/response JSON is limited to 4 MiB. Errors and route debug output
redact credentials, URLs and server messages. There are no automatic retries.

See [the Supabase service contract](docs/supabase-service.md) for the exact wire,
portable value/SQL profile, connection-mode boundary, and proof limits. This
client capability does not prove that every SQLite schema or Decapod subsystem
can run on a configured service. Full PostgreSQL service conformance and live
Supabase authorization remain separate release gates.

The [real-service conformance profile](docs/supabase-conformance.md) is ready
for an externally managed disposable PostgreSQL service. It is opt-in and
separate from the default synthetic HTTP tests. No hosted Supabase instance is
included or required to prepare the profile; an actual service and independent
database observations are required before claiming backend conformance.

## Local SQLite route

`DATASTORE=sqlite DATASTORE_ROUTE=/path/to/app.db` opens the file directly.
Existing SQLite files remain readable and writable without conversion. A
read/write route creates a missing file and its parent directory; a read-only
route requires an existing file. SQLite supplies locking, journaling, crash
recovery, and its supported SQL surface. Dactyl applies the configured busy
timeout and maps SQLite busy, locked, constraint, read-only, corrupt, and
storage outcomes into its typed error categories.

The [SQLite connector report](docs/whitepapers/dactyl-sqlite-connector.md)
records the boundary and the compatibility proof. The same report is published
from `docs/` as GitHub Pages.

`Connection::inspect_schema()` returns a backend-neutral catalog containing
tables, columns, nullability/defaults, primary and unique keys, indexes,
foreign keys, delete actions, and row counts. When callers only need to check a
single table or column without full schema inspection or table row counts,
`Connection::has_table(name)` and `Connection::has_column(table, column)`
execute a single bound SQLite catalog query and return typed capability errors
(`unsupported_schema_inspection`) on remote adapters without network I/O; see
[catalog predicates](docs/datastore/catalog-predicates.md). Callers do not need to issue
SQLite-specific catalog queries. Blobs are normalized to JSON arrays of bytes
and are read back with `Row::get_blob`; NULL, text, integer, REAL, and blob
values remain distinct through the public row contract.

Schema versioning, migration ordering, import from legacy stores,
retry/backoff, idempotency keys, and domain-level version/CAS policy remain
with the calling application or hosted service; Dactyl owns the physical local
SQLite maintenance contract described below. The Neon adapter maps the stable
hosted service v1 error codes it receives, but it does not invent the
resource-route translation or claim live cloud parity when that service
contract is unavailable.

## Explicit SQLite maintenance and recovery

Local callers can use the additive `Connection` methods
`verify_integrity()`, `backup(destination)`, and
`recover_from_dump_reload(RecoveryOptions)`. These methods are deliberately
not part of ordinary connection startup: Dactyl never silently repairs,
renames, overwrites, or replaces a database during open or validation.
Neon returns typed capability errors for these local-only operations.

`verify_integrity()` runs SQLite's full `PRAGMA integrity_check`. A successful
call returns the observed journal mode, `user_version`, and `application_id`.
Malformed files and damaged indexes return `AdapterErrorKind::Corrupt` with a
stable code such as `malformed_database`, `corrupt_database`, or
`integrity_check_failed`; busy/locked, unavailable, and filesystem failures
remain separate typed outcomes.

`backup(destination)` uses SQLite's online backup API against the live
connection. It is the supported live snapshot operation: WAL and SHM are read
through SQLite and are not copied independently, so copying only the main
database file is not used as a live-backup strategy. Dactyl writes a temporary
destination, integrity-checks it, syncs it, and atomically publishes it. The
backup is durable only to the extent that the host filesystem honors the file
and directory sync operations. The destination is standalone and no partial
destination is published on a backup, validation, sync, or rename failure.

`recover_from_dump_reload(RecoveryOptions::new(archive_path,
RecoveryJournalMode::Delete))` is an explicit operator action for a file-backed
SQLite route. Dactyl starts a bounded exclusive SQLite transaction, rebuilds a
new database from schema and table data using full-table reads that bypass
secondary indexes, restores `user_version`, `application_id`, and
`sqlite_sequence`, validates the new database, syncs it, preserves the
original database plus any `-wal`/`-shm`/`-journal` sidecars at `archive_path`,
and then activates the verified replacement with an atomic no-replace rename. The original is retained until
activation is ready; rename, sync, and reopen failures attempt rollback and
restore the original when possible; blocked rollback preserves the archived
original and returns a typed error. An existing archive path is a typed conflict.

Recovery now allocates private same-filesystem staging beneath the database
parent. On Linux/Android, creation-time `0700` directories and `0600` rebuilt
files/journals protect contents even under umask `000`; validated activation
preserves supported source mode/owner/group, including trusted-group sharing.
Unsupported access-policy metadata and platforms fail closed before destructive
mutation. See [the secure recovery contract](docs/sqlite-recovery.md) for supported
metadata, quiescence requirements, retained diagnostics and crash outcomes.

Logical dump/reload intentionally does not preserve `PRAGMA journal_mode`.
Dactyl always activates recovered databases in DELETE rollback-journal mode,
which keeps replacement a single-file operation. The recovery result exposes
the selected mode. Re-enabling WAL is a separate, explicit caller operation
after reopening; it is not part of recovery atomicity.

Recovery requires every other Dactyl connection in the current process to be
closed and uses SQLite's configured busy timeout for cooperating clients. A
live backup may run while other Dactyl connections are open. Dactyl cannot
detect idle handles in another process, coordinate arbitrary external SQLite
writers, or guarantee correctness on mounted filesystems that do not reliably
propagate advisory locks. Operators must quiesce cooperating clients before
replacement; Decapod's canonical coordination layer remains responsible for
that higher-level process boundary.

## Local and mock conformance matrix

`tests/storage_fixtures.rs` is the backend-neutral fixture suite. The same
cases run against the local store and, when the `neon` feature is enabled, an
in-process executing mock that speaks the Neon `/query` and `/batch` envelope.

| Case | Local SQLite | Neon executing mock | Live hosted service / Vercel Neon |
|---|---|---|---|
| Parameterized read/write and result normalization | proved | proved | unavailable unless `DACTYL_LIVE_PROPODUS_ROUTE` is set; still not claimed here |
| Explicit caller-owned ids and affected-row counts | proved | proved | unavailable |
| Conditional `UPDATE` / CAS and zero-row stale writes | proved as `affected_rows = 0` | proved as `affected_rows = 0` | live `version_conflict` remains a service-side proof |
| Atomic state-plus-event commit and rollback | proved | proved | unavailable |
| Read-only handles | proved | covered by the Neon adapter tests | unavailable |
| Typed constraint / timeout errors | proved | proved for constraint | live transport and provider codes remain a service-side proof |
| Concurrent scoped writes and `DROP` cleanup | proved | not required of the HTTP mock | unavailable |
| Opaque `StorageContext` | ignored; tenancy fields are unnecessary | forwarded unchanged; missing/invalid context and `repository_not_authorized` are typed | live authorization directory remains a service-side proof |

A skipped live backend is recorded as `unavailable`, never `passed`. Local
CAS is a zero-row observation on a caller-owned `version` predicate. Dactyl
does not invent a version-conflict policy for the local store.

## Environment

| Variable | Meaning |
|---|---|
| `DATASTORE` | `sqlite`, `neon` or `supabase` (explicit service HTTP, not native RPC) |
| `DATASTORE_ROUTE` | Local SQLite path or the selected Neon/Supabase service endpoint |
| `DATASTORE_TOKEN` | Opaque user bearer for remote routes; required for Supabase service HTTP |
| `DACTYL_SQLITE_LIBRARY` | Optional explicit host SQLite shared-library path for non-standard loader paths |

`DATASTORE` is the only ambient selector. Dactyl requires a non-empty
`DATASTORE_ROUTE` for whichever selector is chosen and fails before adapter
construction when either value is missing, empty, or unsupported. There is no
implicit SQLite fallback, so a deployment cannot silently write to a local
file when its remote configuration is malformed. `DATASTORE_TOKEN` is read only
for remote selectors; an unset or blank token is treated as absent, which the
Supabase service rejects before a request. The remote context requirement remains
independent of token presence. Explicit `Connection::open` routes bypass ambient
selection without changing the free-function signatures.

Native RPC uses `DatastoreRoute::supabase_rpc` or a cloud `LogicalConnector`,
with a public project key, current managed bearer and API schema. It does not
reinterpret `DATASTORE=supabase`. `CloudConnector::from_runtime` separately accepts
`DACTYL_CLOUD_ORIGIN` and an explicitly provisioned `DACTYL_CLOUD_PUBLISHABLE_KEY`;
these connector inputs do not mutate a project's logical backend setting. Never
supply a database password or service-role key to a client route.

## Release and consumer verification

Rust and Cargo 1.85 are required. The manifest and quick-start example describe
the 0.30.x series (`0.30.2`); verify the exact registry artifact and lockfile
when adopting a release. A clean consumer must resolve `dactyl-db` from
crates.io without a Git dependency or path patch and enable its intended
features. The repository's path-based package/MSRV proof is preparation
evidence; it cannot establish registry availability or hosted Supabase
acceptance. Live hosted service verification and protected credentials remain
separately scoped outside this repository's offline proof suite. Package
publication follows normal release automation after review; source changes do
not activate a service.

The database schema and backend endpoint contract are application-owned. Dactyl
executes caller-supplied schema statements but does not assign migration ids,
order migrations, create hidden tables, or administer recovery policy.

## License

MIT.
