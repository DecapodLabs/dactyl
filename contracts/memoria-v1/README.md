# Memoria v1 interoperability examples

The four messages in [examples.json](examples.json) describe one deterministic exchange. The writer stores an empty Git tree, a commit pointing to that tree, a one-chunk sample archive and its manifest. It creates one ref. A separate read requests the original objects, ref and archive. The example archive payload is synthetic. It tests membership and byte transport without claiming a production archive was restored.

The [object store schema](memoria.object-store.v1.schema.json) covers the canonical message inside the control envelope. The [Git schema](memoria.git-object-store.v1.schema.json) covers nested object metadata, chunk manifests and symbolic HEAD. A Git schema identifier in the outer envelope is invalid. Provider-specific compatibility aliases remain a separate decoding concern.

| Message | Interoperability checks |
|---|---|
| Commit | Use the string `schema_version`, equal `repository_scope` and `project_id`, a stable idempotency key and one operation per ref. Send `if_none_match` as `"*"` for create-only. The canonical target field is `new_target_oid`. |
| Receipt | Each update has one corresponding ref. A supplied generation advances by exactly one. A new ref can have a prior history. The returned positive generation is authoritative where the predecessor is unknown. `archives_sealed` contains descriptors in request order. |
| Read | Request only the keys, ref names and archive IDs needed. Selectors for metadata and listing are `head_keys` and `list_objects`. |
| Readback | Compare verified bytes to the chosen revision. Use `heads`, `objects_truncated`, `next_object_cursor`, `ledger_page` and `archives` when present. Treat absent or invalid evidence as inconclusive. |

The schemas describe structure. Byte limits, equality across messages, generation arithmetic, object identity, sequence continuity and authorization require independent checks. Use the typed client to validate the specific operation. Dactyl never grants repository access based on fixture content.

Run the Rust tests from the repository root. The second command is an independent Draft 2020-12 validation with Python and native Git. It adds no library dependency.

```sh
cargo test --locked --features supabase --test memoria_transport
uv run --isolated --no-project --no-build --with jsonschema==4.25.1 python contracts/memoria-v1/verify.py
```

## Request limits

The complete direct or gateway envelope for a typed Memoria request is capped at 1,572,864 bytes. The lower of the caller's wire and control request limits still applies. Set a tighter limit with `ResourceBudget::with_max_control_request_bytes`. A local `payload_too_large` occurs before proof signing or transmission. Stage immutable objects in smaller batches while keeping the final atomic ref transaction together. A malformed receipt after dispatch is an uncertain outcome. Preserve the original operation identity and reconcile through independent readback.
