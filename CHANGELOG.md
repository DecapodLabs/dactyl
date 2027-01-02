# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.31.0](https://github.com/DecapodLabs/dactyl/compare/v0.30.3...v0.31.0) (2027-01-02)


### Features

* **ci:** add optional local CI failure triage boundary controls ([#230](https://github.com/DecapodLabs/dactyl/issues/230)) ([#231](https://github.com/DecapodLabs/dactyl/issues/231)) ([c1b8632](https://github.com/DecapodLabs/dactyl/commit/c1b8632e5d06d072f1af0f82b91119f4e437b212))

## [0.30.3](https://github.com/DecapodLabs/dactyl/compare/v0.30.2...v0.30.3) (2026-12-27)


### Bug Fixes

* **ci:** keep release-please-action@v4 comment after SHA pin for base-verifier compatibility ([643f42e](https://github.com/DecapodLabs/dactyl/commit/643f42e3d30442c3b622ffa457fd10874827c279))

## [0.30.2](https://github.com/DecapodLabs/dactyl/compare/v0.30.1...v0.30.2) (2026-12-27)


### Bug Fixes

* **memoria:** bind archive and ref receipts to bounded control requests ([#223](https://github.com/DecapodLabs/dactyl/issues/223), [#220](https://github.com/DecapodLabs/dactyl/issues/220)) ([9ff8653](https://github.com/DecapodLabs/dactyl/commit/9ff8653c6b92c195ccfe1ce425c4bb436012b941))
* **memoria:** validate bounded requests and bind ref and archive receipts ([70654f3](https://github.com/DecapodLabs/dactyl/commit/70654f3919a4f8c1815e5e618108da2a0af1d76b))

## [0.30.1](https://github.com/DecapodLabs/dactyl/compare/v0.30.0...v0.30.1) (2026-12-26)


### Bug Fixes

* **sqlite,receipts:** decode MAX(expected_custody_generation) via serde_json::Value ([#208](https://github.com/DecapodLabs/dactyl/issues/208)) ([d468450](https://github.com/DecapodLabs/dactyl/commit/d468450706fd02d5ec62565e6cac899681f9faf8))
* **sqlite,receipts:** enforce monotonic expected_custody_generation fencing in append_action_receipt ([#208](https://github.com/DecapodLabs/dactyl/issues/208)) ([abcf528](https://github.com/DecapodLabs/dactyl/commit/abcf528194884f1259647e1da27800ef792797d4))
* **sqlite,receipts:** enforce monotonic expected_custody_generation fencing in append_action_receipt ([#208](https://github.com/DecapodLabs/dactyl/issues/208)) ([c8aa5d0](https://github.com/DecapodLabs/dactyl/commit/c8aa5d070f630f76c5fb9c6efdcf66cfed5325e4))

## [0.30.0](https://github.com/DecapodLabs/dactyl/compare/v0.29.0...v0.30.0) (2026-12-25)


### Features

* **memoria:** add S3-style object, ledger, archive, and CAS-ref cloud transport ([#210](https://github.com/DecapodLabs/dactyl/issues/210)) ([0fdf2f2](https://github.com/DecapodLabs/dactyl/commit/0fdf2f284ef4355eda190384961519fe56d0c69b))
* **memoria:** add S3-style object, ledger, archive, and CAS-ref cloud transport ([#210](https://github.com/DecapodLabs/dactyl/issues/210)) ([b13e4a4](https://github.com/DecapodLabs/dactyl/commit/b13e4a42549ff0a35d3f2923b1b3617c39059202))


### Bug Fixes

* **memoria:** emit schema-matched ref_ops keys without serde alias collision ([#210](https://github.com/DecapodLabs/dactyl/issues/210)) ([91b7a2e](https://github.com/DecapodLabs/dactyl/commit/91b7a2ea8e3f172b7094f0734db08363f6f739c5))

## [0.29.0](https://github.com/DecapodLabs/dactyl/compare/v0.28.0...v0.29.0) (2026-12-14)


### Features

* **cloud:** cut over default origin to api.decapodlabs.ai with enrollment diagnostics and MFA transport ([#165](https://github.com/DecapodLabs/dactyl/issues/165)) ([da53a5e](https://github.com/DecapodLabs/dactyl/commit/da53a5e5a9375b967fcb2c31b670c07ffaecd1dc))
* **cloud:** cut over default origin to api.decapodlabs.ai with enrollment diagnostics and MFA transport ([#165](https://github.com/DecapodLabs/dactyl/issues/165)) ([fc2b759](https://github.com/DecapodLabs/dactyl/commit/fc2b759b122a20504b679d5395fa15828e468bb6))
* **release:** add fail-closed Release Please qualification helper and contract tests ([#173](https://github.com/DecapodLabs/dactyl/issues/173)) ([4fe7e10](https://github.com/DecapodLabs/dactyl/commit/4fe7e1014d896a228ebc8fd5dca5bf3b53f0a1aa))
* **release:** add fail-closed Release Please qualification helper and contract tests ([#173](https://github.com/DecapodLabs/dactyl/issues/173)) ([4653112](https://github.com/DecapodLabs/dactyl/commit/46531127f1481ac884dc32ff3d1a28b8238e00ba))


### Bug Fixes

* **observation,forge,receipts:** harden cross-tenant readback, denominators, timeouts, whitespace preflight, and post-send uncertainty ([f4b2d72](https://github.com/DecapodLabs/dactyl/commit/f4b2d72a2e32899e6fd415b96a8a3628eb6bb4f0))
* **observation,forge,receipts:** harden cross-tenant readback, denominators, timeouts, whitespace preflight, and post-send uncertainty ([af94cdd](https://github.com/DecapodLabs/dactyl/commit/af94cdd38b7a2786f7af4a84cf686faddde41453))
* **test:** align observation receipt and unit query fields in [#168](https://github.com/DecapodLabs/dactyl/issues/168) conformance test ([977d2b7](https://github.com/DecapodLabs/dactyl/commit/977d2b7d443e0743e2979aa8c44ace00fa2db059))
* **test:** bind async request bodies and parse /cloud-control request envelope in [#168](https://github.com/DecapodLabs/dactyl/issues/168) test ([ace9d73](https://github.com/DecapodLabs/dactyl/commit/ace9d73a902544414eaf827003f34e23b07d7136))

## [0.28.0](https://github.com/DecapodLabs/dactyl/compare/v0.27.0...v0.28.0) (2026-12-13)


### Features

* **cloud:** add bounded revision-bound observation publication and readback transport ([#193](https://github.com/DecapodLabs/dactyl/issues/193)) ([e1b2e96](https://github.com/DecapodLabs/dactyl/commit/e1b2e96d7029dafe5cec293e0f0905958cf11cdf))
* **observation:** add revision-bound observation transport, idempotent replay, and independent readback ([#193](https://github.com/DecapodLabs/dactyl/issues/193)) ([59f4ba1](https://github.com/DecapodLabs/dactyl/commit/59f4ba159537543924b2ec0397b8ec0f8405ae63))

## [0.27.0](https://github.com/DecapodLabs/dactyl/compare/v0.26.0...v0.27.0) (2026-12-11)


### Features

* **auth:** detect FIRST_PARTY_CLOUD_ORIGIN and expose strict_request_proof on LogicalConnector ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([775c807](https://github.com/DecapodLabs/dactyl/commit/775c807e0f28551c87bdd7cb638a8ecfae12244f))
* **auth:** enforce fail-closed DPoP proof across first-party account, reconcile, and logout routes ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([8dd5be6](https://github.com/DecapodLabs/dactyl/commit/8dd5be6e8b1f9abf4a0dbc8b0196c133fc783c00))
* **auth:** enforce fail-closed payload-bound DPoP proof on protected first-party requests ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([0a345e9](https://github.com/DecapodLabs/dactyl/commit/0a345e9b4d2bc40c4091fdbdda0fe53934a9a7ea))
* **auth:** enforce strict_request_proof on SupabaseRpcConfig and auto-enable for first-party origin ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([ad58e7c](https://github.com/DecapodLabs/dactyl/commit/ad58e7c4a877e9f7e146a418a5dce0b14ab67e08))
* **auth:** fail closed at preflight on strict/first-party data and control RPC routes ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([9a6927d](https://github.com/DecapodLabs/dactyl/commit/9a6927df45fbd1efffe494ab2b04ee02d9f63108))
* **proof:** probe recovery storage semantics and classify executor incompatibility ([#189](https://github.com/DecapodLabs/dactyl/issues/189)) ([4dfb67e](https://github.com/DecapodLabs/dactyl/commit/4dfb67e5f6c82f04f89952418937e9f2da45e8e4))


### Bug Fixes

* **auth:** block Bearer downgrade on DPoP read retry and allowlist remote device_proof_required ([#167](https://github.com/DecapodLabs/dactyl/issues/167)) ([e9d76b7](https://github.com/DecapodLabs/dactyl/commit/e9d76b76f3f00d558e40c51de0eb9a66a24b71aa))

## [0.26.0](https://github.com/DecapodLabs/dactyl/compare/v0.25.0...v0.26.0) (2026-12-09)


### Features

* **error:** classify [#166](https://github.com/DecapodLabs/dactyl/issues/166)/[#168](https://github.com/DecapodLabs/dactyl/issues/168) capability_unsupported and stale cursor/snapshot dispositions ([b9a285f](https://github.com/DecapodLabs/dactyl/commit/b9a285f3a5af888a35f239779b48ce9c8b7c5a30))
* **transport:** allowlist and classify [#166](https://github.com/DecapodLabs/dactyl/issues/166)/[#168](https://github.com/DecapodLabs/dactyl/issues/168) portable capability, cursor, snapshot, and reference codes ([fd926b6](https://github.com/DecapodLabs/dactyl/commit/fd926b6cd78c44440094cd796cb84d530997a489))


### Bug Fixes

* **security:** update serde_json 1.0.154 -&gt; 1.0.157 in Cargo.lock (RUSTSEC-2026-0649, RUSTSEC-2026-0650) ([6b96c08](https://github.com/DecapodLabs/dactyl/commit/6b96c08fdda38fa996aabd774f66121637e3f334))
* **sqlite:** wrap read-only Connection::atomic batches in BEGIN DEFERRED snapshot ([#166](https://github.com/DecapodLabs/dactyl/issues/166)/[#168](https://github.com/DecapodLabs/dactyl/issues/168)) ([e163d48](https://github.com/DecapodLabs/dactyl/commit/e163d4873b308ceeb3cef59299d7c6ba11afffaa))
* **transport:** qualify [#166](https://github.com/DecapodLabs/dactyl/issues/166)/[#168](https://github.com/DecapodLabs/dactyl/issues/168) relation & reference transport with SQLite read-atomic snapshot coherence ([c80cf8a](https://github.com/DecapodLabs/dactyl/commit/c80cf8a6d42298fa2150a60fdd9868831ad43d4a))

## [0.25.0](https://github.com/DecapodLabs/dactyl/compare/v0.24.0...v0.25.0) (2026-12-04)


### Features

* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to .decapod/managed/specs/ARCHITECTURE.md ([7d058d8](https://github.com/DecapodLabs/dactyl/commit/7d058d8a10f9c2cc39a46b33646ba58cab4a1178))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to .decapod/managed/specs/INTENT.md ([5a37e12](https://github.com/DecapodLabs/dactyl/commit/5a37e12243e162a4ad469d67c9fa7b8527128fb9))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to .decapod/managed/specs/INTERFACES.md ([92a0df6](https://github.com/DecapodLabs/dactyl/commit/92a0df64fc2ef70ed6023ec61a3fa237aa342e0c))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/adapter/supabase.rs ([f942cc2](https://github.com/DecapodLabs/dactyl/commit/f942cc28e93f06d297326d0420f8d5af7f3aa94c))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/budget.rs ([7c13162](https://github.com/DecapodLabs/dactyl/commit/7c13162f496ef34ddb1371cab58a16b49c11dd5b))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/cloud.rs ([7317620](https://github.com/DecapodLabs/dactyl/commit/731762024d36fe0df2adabf87f2c179e134e6567))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/connector.rs ([fccdab2](https://github.com/DecapodLabs/dactyl/commit/fccdab239d28f860fb6ccd06979c209d50f1f5f9))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/error.rs ([cb3ef12](https://github.com/DecapodLabs/dactyl/commit/cb3ef124d17ecf1dfa38d88941cd77185d32aac3))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/http_pool.rs ([9cb210c](https://github.com/DecapodLabs/dactyl/commit/9cb210cd580814a59de073d62e4f30e9fe6a01bc))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to src/lib.rs ([a213c0c](https://github.com/DecapodLabs/dactyl/commit/a213c0cfa3b8b619bcdb8a8c88d3a1af3383ffe5))
* **transport:** apply [#183](https://github.com/DecapodLabs/dactyl/issues/183) change to tests/bounded_service_transitions_183.rs ([f10ba9f](https://github.com/DecapodLabs/dactyl/commit/f10ba9ffbcdeaf27427c9b9f4a0b064ccfee01ea))
* **transport:** bounded request and mutation outcomes across service transitions ([#183](https://github.com/DecapodLabs/dactyl/issues/183)) ([4c016dc](https://github.com/DecapodLabs/dactyl/commit/4c016dc031eacfef6039e970f40ae897b1d79911))

## [0.24.0](https://github.com/DecapodLabs/dactyl/compare/v0.23.0...v0.24.0) (2026-12-04)


### Features

* **receipts:** commit exact numeric receipt envelopes by version ([b9f7af7](https://github.com/DecapodLabs/dactyl/commit/b9f7af747b52174274af77c95c140d57cab2574f))
* **reconciliation:** authenticated PR merge observations, cleanup effect receipts, and owned runner retirement ([#164](https://github.com/DecapodLabs/dactyl/issues/164)) ([2443d25](https://github.com/DecapodLabs/dactyl/commit/2443d2519241b5af9a7bc5fc6a434f250776e318))


### Bug Fixes

* **cloud:** allowlist Propodus billing codes and mark ResourceLimits mutating ([6530837](https://github.com/DecapodLabs/dactyl/commit/65308370759f2f584733a44e8be94c228eb88566))
* **cloud:** allowlist Propodus billing codes and mark ResourceLimits mutating ([b897f34](https://github.com/DecapodLabs/dactyl/commit/b897f348f2cdefb6aa68852d335dffd633c36588))

## [0.23.0](https://github.com/DecapodLabs/dactyl/compare/v0.22.1...v0.23.0) (2026-12-03)


### Features

* **transport:** durable idempotent action receipts and bounded streaming ([#163](https://github.com/DecapodLabs/dactyl/issues/163)) ([a1ae048](https://github.com/DecapodLabs/dactyl/commit/a1ae04805447746ab41b93757f0311a7f5f46264))

## [0.22.1](https://github.com/DecapodLabs/dactyl/compare/v0.22.0...v0.22.1) (2026-12-02)


### Bug Fixes

* **cloud:** document the exact managed request proof contract ([51c325d](https://github.com/DecapodLabs/dactyl/commit/51c325d42217c92d2b2033a8abfd8eb73884949f))
* **cloud:** publish the managed request integrity contract ([3c5487c](https://github.com/DecapodLabs/dactyl/commit/3c5487cf8b65b6428a510bf75e40c373d4c8d39f))

## [0.22.0](https://github.com/DecapodLabs/dactyl/compare/v0.21.0...v0.22.0) (2026-11-28)


### Features

* **cloud:** forward an optional managed authentication purpose ([7f450b5](https://github.com/DecapodLabs/dactyl/commit/7f450b5caa333258ab1f4fcce87fdfcd39bd587c))


### Bug Fixes

* **ci:** use the release-bound Decapod proof controller ([2458edb](https://github.com/DecapodLabs/dactyl/commit/2458edb6970d735b6e2f9b5b191cf95eb7bdce77))

## [0.21.0](https://github.com/DecapodLabs/dactyl/compare/v0.20.0...v0.21.0) (2026-11-27)


### Features

* **error:** add typed OperationalDisposition with CloudRecoveryFacts integration ([#150](https://github.com/DecapodLabs/dactyl/issues/150)) ([65266f1](https://github.com/DecapodLabs/dactyl/commit/65266f13ccc524d2c599e97619dba88724be1a11))
* **error:** add typed OperationalDisposition with CloudRecoveryFacts integration ([#150](https://github.com/DecapodLabs/dactyl/issues/150)) ([04457cb](https://github.com/DecapodLabs/dactyl/commit/04457cb3209157b0cd7799e64ddb27a7a629bcf9))

## [0.20.0](https://github.com/DecapodLabs/dactyl/compare/v0.19.1...v0.20.0) (2026-11-27)


### Features

* **cloud:** extend allowlist codes and Propodus [#268](https://github.com/DecapodLabs/dactyl/issues/268) CloudRecoveryFacts ([#138](https://github.com/DecapodLabs/dactyl/issues/138)) ([e40fb67](https://github.com/DecapodLabs/dactyl/commit/e40fb67aa9f8669c6d78b9a7a5f41a6bc3bde06f))
* **cloud:** extend allowlist codes and Propodus [#268](https://github.com/DecapodLabs/dactyl/issues/268) CloudRecoveryFacts ([#138](https://github.com/DecapodLabs/dactyl/issues/138)) ([284275b](https://github.com/DecapodLabs/dactyl/commit/284275b48020ad2497f34dba516e308c323b2273))

## [0.19.1](https://github.com/DecapodLabs/dactyl/compare/v0.19.0...v0.19.1) (2026-11-25)


### Bug Fixes

* **security:** permanent trust & zero-egress gate ([#1944](https://github.com/DecapodLabs/dactyl/issues/1944)), advisory fixes, and Pages CI ([516c6a6](https://github.com/DecapodLabs/dactyl/commit/516c6a602aeeee0d9ee863b6ca66f270fce60922))
* **security:** permanent trust & zero-egress gate ([#1944](https://github.com/DecapodLabs/dactyl/issues/1944)), advisory fixes, and Pages CI ([bef7ba7](https://github.com/DecapodLabs/dactyl/commit/bef7ba7e737968695a361c9fe8d507cdc88ba22b))

## [0.19.0](https://github.com/DecapodLabs/dactyl/compare/v0.18.0...v0.19.0) (2026-11-22)


### Features

* **cloud:** add [#138](https://github.com/DecapodLabs/dactyl/issues/138) staged first-party custom origin helpers and cutover contract tests ([57a3c31](https://github.com/DecapodLabs/dactyl/commit/57a3c31b66ddd949a5cf70b9807ce2a43ca2c5ab))
* **cloud:** add 6 Propodus onboarding/admin AccountOperation variants with human-Bearer preflight ([ce0abe2](https://github.com/DecapodLabs/dactyl/commit/ce0abe21e56ca358113dcdf341780e2cc02ebddd))
* **cloud:** add runtime-aware http_pool budgets ([#134](https://github.com/DecapodLabs/dactyl/issues/134)) and effect provenance ([#140](https://github.com/DecapodLabs/dactyl/issues/140)) ([dd20a35](https://github.com/DecapodLabs/dactyl/commit/dd20a35023d5b9bc2d03ecaeca0eaf21deef4b95))
* **cloud:** unified Wave 2+3+4 cloud transport, http_pool budgets, effect provenance, admin ops, staged api.decapodlabs.ai cutover, and decapod 0.162.1 pin ([05c052e](https://github.com/DecapodLabs/dactyl/commit/05c052e8d0dc324685a2d60f21cea4b54cb80b78))
* **cloud:** Wave 2 gateway routing, DPoP nonce retry, overages, selector, and v0.160.0 pin ([1c2a719](https://github.com/DecapodLabs/dactyl/commit/1c2a7190ebb4e0bf844ad759b17f0713199a2e33))

## [0.18.0](https://github.com/DecapodLabs/dactyl/compare/v0.17.0...v0.18.0) (2026-11-18)


### Features

* caller-supplied DPoP proofs, Decapod Cloud routing, and extended Supabase conformance ([1779d80](https://github.com/DecapodLabs/dactyl/commit/1779d8089c325a62bc6a8e2a41193ea348dc6ed6))
* support caller-supplied DPoP proofs, Decapod Cloud routing, and extended conformance ([8da6b3a](https://github.com/DecapodLabs/dactyl/commit/8da6b3a5674d9d620d639b3c26a9e33351e14af8))


### Bug Fixes

* **http:** initialize blocking client off caller tokio runtime and bound burst concurrency ([d193677](https://github.com/DecapodLabs/dactyl/commit/d193677590d64a0766882761af143f9c0b9e478d))

## [0.17.0](https://github.com/DecapodLabs/dactyl/compare/v0.16.1...v0.17.0) (2026-11-14)


### Features

* expose opaque control calls on logical cloud connectors ([6d620ab](https://github.com/DecapodLabs/dactyl/commit/6d620ab303613a62c3ba1d546bf6ba2237221ded))
* reuse bounded native transport for opaque control RPC ([8923743](https://github.com/DecapodLabs/dactyl/commit/8923743a515dfc4851224eb161ac0daaa287e2d2))
* support authenticated native control requests on CloudConnector ([0cd254a](https://github.com/DecapodLabs/dactyl/commit/0cd254aea97a7accb2245ba4475153cddea5e415))


### Bug Fixes

* classify locally rejected managed bearers as not attempted ([2876e50](https://github.com/DecapodLabs/dactyl/commit/2876e5070f406fb137fca86ae356def94260dacb))
* preserve control uncertainty code if its transport worker fails ([765cd3c](https://github.com/DecapodLabs/dactyl/commit/765cd3c18de92da20fe14b601b7e096b51cd7431))
* preserve uncertainty for redirected control mutation acknowledgements ([495ec77](https://github.com/DecapodLabs/dactyl/commit/495ec77fd07a40bc5ce1a9118e7a73ecbeb705aa))

## [0.16.1](https://github.com/DecapodLabs/dactyl/compare/v0.16.0...v0.16.1) (2026-11-13)


### Bug Fixes

* **test:** use public Rows tuple and serialized array shape ([98812dc](https://github.com/DecapodLabs/dactyl/commit/98812dc48d2bab5de9fc6fec34df8609c9c46865))

## [0.16.0](https://github.com/DecapodLabs/dactyl/compare/v0.15.0...v0.16.0) (2026-11-13)


### Features

* **connector:** resolve logical local/cloud connectors and transport managed sessions ([#100](https://github.com/DecapodLabs/dactyl/issues/100)) ([05ba6a7](https://github.com/DecapodLabs/dactyl/commit/05ba6a702b2640e67f0909f8723715562c1f8c85))

## [0.15.0](https://github.com/DecapodLabs/dactyl/compare/v0.14.0...v0.15.0) (2026-11-13)


### Features

* **adapter:** add visit_rows and catalog predicate trait seams ([a95b42a](https://github.com/DecapodLabs/dactyl/commit/a95b42a2257716361bf44bafbec8447325ed1f88))
* **budget:** add versioned ResourceBudget and bounded wire/result trackers ([e9f4ff3](https://github.com/DecapodLabs/dactyl/commit/e9f4ff316b74a7797ba8bbccf2e3c65c72ce88fb))
* enforce versioned resource budgets, bounded row scans, and SQLite catalog predicates ([520ea10](https://github.com/DecapodLabs/dactyl/commit/520ea10d5ab1727ba67645d593eb0367ab945afe))
* **error:** classify FailureOrigin and MutationOutcome on DactylError ([0c2002f](https://github.com/DecapodLabs/dactyl/commit/0c2002f26a3e82f4136df2462785e411bcfa42fc))
* expose open_with_budget, visit_rows, has_table, and has_column ([f7138f3](https://github.com/DecapodLabs/dactyl/commit/f7138f3653befbfe10c0faa539535ec9982e887b))
* **neon:** enforce wire/result budgets, worker isolation, and uncertain outcomes ([eb16030](https://github.com/DecapodLabs/dactyl/commit/eb16030783dbf2dfeede91a56fdbdd2e8e52b546))
* **sqlite:** bind sqlite3_reset and sqlite3_clear_bindings symbols ([6b5c4e7](https://github.com/DecapodLabs/dactyl/commit/6b5c4e71d8da29e9c376f87a64e5bab10ba76705))
* **sqlite:** enforce resource budgets, streaming visits, and catalog predicates ([210588f](https://github.com/DecapodLabs/dactyl/commit/210588f703bd4919dd89b85e62259a4797f1a171))
* **supabase:** wire ResourceBudget, bounded visits, and uncertain outcomes ([147b4cb](https://github.com/DecapodLabs/dactyl/commit/147b4cb3d101a8ff65f6025ca456d3cb99b4eb41))


### Performance Improvements

* **sqlite:** reuse prepared inserts and single transaction during recovery ([c1783ef](https://github.com/DecapodLabs/dactyl/commit/c1783efae1b638ded19a028c87b0024c4feed4e0))

## [Unreleased]

### Added

- Add per-workspace `LogicalTarget` and `LogicalConnector` (`src/connector.rs`)
  plus feature-unconditional portable session/account types (`AccountOperation`,
  `ScmProvider`, `ScmCredential`, `AuthenticationSecrets`, `AuthenticationStart`,
  `UserSession`, `DEFAULT_CLOUD_ORIGIN`) so applications resolve local SQLite or
  cloud native Supabase RPC, managed authentication, and account readiness
  without ambient environment variables or feature-gate duplication ([#100](https://github.com/DecapodLabs/dactyl/issues/100)).
- Add `AccountOperation::Manage` (`billing-manage`) and
  `AccountOperation::Portal` (`billing-portal`), normalize allowlisted Propodus,
  Supabase GoTrue v2 (`error_code`), and OAuth2 (`error`) error codes plus HTTP
  `409` `Conflict` mapping, enforce bounded JSON nesting (`MAX_JSON_DEPTH = 64`),
  and surface `outcome_unknown` on post-send ambiguous mutating/one-time
  connector failures ([#100](https://github.com/DecapodLabs/dactyl/issues/100)).
- Additive `ResourceBudget` (`RESOURCE_BUDGET_VERSION = 1`) and
  `Connection::open_with_budget` / `Connection::budget` bounding SQL length,
  serialized `StorageContext` size, bound parameter cell/total bytes, atomic
  batch operation counts, HTTP wire request/response sizes, JSON nesting depth,
  decoded column/row counts, conservative decoded result bytes (including `32x`
  BLOB JSON-array expansion), and connect/request deadlines across SQLite,
  Neon, and Supabase without changing `OpenOptions` struct-literal or `Rows`
  compatibility (#101).
- Incremental `Connection::visit_rows` across SQLite, Neon, and Supabase,
  distinguishing deliberate early visitor stop (`ScanOutcome.complete = false`,
  with immediate SQLite statement finalization) from budget exhaustion errors.
- Targeted `Connection::has_table` and `Connection::has_column` predicates for
  single-statement local SQLite catalog checks, failing closed locally on
  remote adapters (`AdapterErrorKind::Capability` /
  `unsupported_schema_inspection`) without issuing network requests.
- `FailureOrigin` (`LocalBudget`, `RemotePolicy`, `MalformedResponse`, `Other`)
  and `MutationOutcome` (`NotAttempted`, `RolledBack`, `Uncertain`) classifiers
  on `DactylError`.
- SQLite `recover_from_dump_reload` now wraps staging table restoration in a
  single transaction and reuses one prepared `INSERT` per table via raw C-ABI
  column binding, avoiding per-row `serde_json::Value` BLOB amplification.

## [0.14.0](https://github.com/DecapodLabs/dactyl/compare/v0.13.1...v0.14.0) (2026-11-12)


### ⚠ BREAKING CHANGES

* **release:** document patched dependency compatibility

### Bug Fixes

* **release:** document patched dependency compatibility ([3efd39f](https://github.com/DecapodLabs/dactyl/commit/3efd39f751e837a6cf753838727ea4beafac63e8))

### Historical 0.14.0 compatibility notes

- Dactyl 0.14.0 requires Rust and Cargo 1.85 or newer. Upgrade the consumer
  toolchain before adopting it; the public Rust API, feature names and transport
  behavior are unchanged by this requirement.
- The dependency graph requires `quinn-proto >=0.11.19,<0.12` and removes the
  obsolete inactive `quinn-udp` upper bound. Cargo resolves these dependencies
  through reqwest even though Dactyl does not enable HTTP/3. The patched graph
  includes Edition 2024 metadata that Cargo 1.75 cannot parse.
- Consumers must regenerate their own lockfiles against the new release and
  verify the resolved dependency graph. The library lockfile does not constrain
  a downstream application's resolution. The checked-in and fresh-consumer
  Quinn-floor checks are regression guards, not a complete vulnerability audit.

These compatibility changes were accepted in [#108](https://github.com/DecapodLabs/dactyl/pull/108)
and shipped in [0.14.0](https://github.com/DecapodLabs/dactyl/releases/tag/v0.14.0).
This note does not enable HTTP/3 or change cloud authorization.

## [0.13.1](https://github.com/DecapodLabs/dactyl/compare/v0.13.0...v0.13.1) (2026-11-12)


### Bug Fixes

* **supabase:** select the native read-only batch endpoint ([afcdfdc](https://github.com/DecapodLabs/dactyl/commit/afcdfdc37f8f0e78b5240d132c2212b9e4b2accc))

## [0.13.0](https://github.com/DecapodLabs/dactyl/compare/v0.12.0...v0.13.0) (2026-11-12)


### Features

* add bounded read-only snapshot inspection ([87ed4ee](https://github.com/DecapodLabs/dactyl/commit/87ed4ee12261dfbc2618b71c98916bf10c4f9f3c))


### Bug Fixes

* align hosted proof controller with entrypoints ([4ce5926](https://github.com/DecapodLabs/dactyl/commit/4ce5926c4913404879c551680330618db67f6c50))

## [0.12.0](https://github.com/DecapodLabs/dactyl/compare/v0.11.1...v0.12.0) (2026-11-12)


### Features

* **cloud:** add scoped account transport and offline proof preparation ([c5f9e71](https://github.com/DecapodLabs/dactyl/commit/c5f9e719541ffa4959f758c2a2b952288a3a9be2))
* **cloud:** resolve connectors and managed auth through Dactyl ([835e556](https://github.com/DecapodLabs/dactyl/commit/835e5567d9657d3f0d0c842394b7778f35d063e9))
* **cloud:** resolve connectors and managed user sessions ([37a48fa](https://github.com/DecapodLabs/dactyl/commit/37a48fabb450b5ed416c42aa6cc53b1cf114115a))


### Bug Fixes

* **auth:** distinguish session handoff from backend readiness ([cc9550c](https://github.com/DecapodLabs/dactyl/commit/cc9550cda2f5060bd0bd6a886eedc079d856d5e3))
* **ci:** run proof as the checkout owner ([7c4f372](https://github.com/DecapodLabs/dactyl/commit/7c4f3727cc72d24e5fd1d4aab808475da5e5fd8d))
* **cloud:** preserve MSRV resolution and private proof filesystem ([605927c](https://github.com/DecapodLabs/dactyl/commit/605927c00f1dbfab6f028e818b2a42d7b5d58c5e))
* **proof:** preserve native temporary-path custody ([a85607e](https://github.com/DecapodLabs/dactyl/commit/a85607e8a8cbfce10cee1daca249efd58f8d58f3))

## [0.11.1](https://github.com/DecapodLabs/dactyl/compare/v0.11.0...v0.11.1) (2026-10-10)


### Bug Fixes

* **sqlite:** secure recovery staging for shared directories ([8043cbc](https://github.com/DecapodLabs/dactyl/commit/8043cbc3543be69dfee4f7cb49a9faef0129792c))

## [0.11.0](https://github.com/DecapodLabs/dactyl/compare/v0.10.0...v0.11.0) (2026-10-10)


### Features

* add opt-in Supabase service adapter preview ([62a616e](https://github.com/DecapodLabs/dactyl/commit/62a616e409cbc4c68ca63668c0132a8deffb555c))

## Historical Supabase preview notes

These notes were previously retained under `Unreleased`. They describe the
already shipped preview and are preserved here as historical context, rather
than additions in the upcoming compatibility release. Published version entries
above record the subsequent releases.

### Added

- Opt-in `supabase` provider behind the existing read/write/atomic facade and
  `DATASTORE=supabase`, with explicit provider/transport semantics.
- Authenticated bounded HTTPS service transport, opaque context forwarding,
  fail-closed configuration, strict portable result normalization, redacted
  errors, and synthetic HTTP regression tests.
- Documented PostgreSQL service proof requirements and unsupported native,
  catalog, maintenance, and live Supabase capabilities. Existing SQLite/Neon
  defaults and features remain unchanged.

## [0.10.0](https://github.com/DecapodLabs/dactyl/compare/v0.9.0...v0.10.0) (2026-09-10)


### Features

* **sqlite:** add explicit backup and recovery contract ([43546e6](https://github.com/DecapodLabs/dactyl/commit/43546e6deceac7063509d08a5c5c438265961ee6))
* **sqlite:** add explicit backup and recovery contract ([1424682](https://github.com/DecapodLabs/dactyl/commit/1424682f7fca9fc9f5d9f9406d05116ed769f702))

## [0.9.0](https://github.com/DecapodLabs/dactyl/compare/v0.8.2...v0.9.0) (2026-08-13)


### Features

* route datastore execution through ambient backend ([190c824](https://github.com/DecapodLabs/dactyl/commit/190c824327ee5d92ea5bd5c25ccb5c1837735d6e))

## [0.8.2](https://github.com/DecapodLabs/dactyl/compare/v0.8.1...v0.8.2) (2026-08-13)


### Bug Fixes

* keep release contract version agnostic ([fd7f2e4](https://github.com/DecapodLabs/dactyl/commit/fd7f2e4b03737be2f0fddff627b32f35586958e4))
* keep Rust Contract release proof version agnostic ([37282b5](https://github.com/DecapodLabs/dactyl/commit/37282b5f2603a688c4eb1512b26c82d6b804c230))
* keep Rust Contract release proof version agnostic ([000a729](https://github.com/DecapodLabs/dactyl/commit/000a7296f648a80192443ce81a1e1c85a9cbeba0))

## [0.8.1](https://github.com/DecapodLabs/dactyl/compare/v0.8.0...v0.8.1) (2026-08-13)


### Bug Fixes

* complete Dactyl Issue [#77](https://github.com/DecapodLabs/dactyl/issues/77) proof ([3fcbf03](https://github.com/DecapodLabs/dactyl/commit/3fcbf035f1b7bf847444a998d947757076947c78))
* complete Dactyl Issue [#77](https://github.com/DecapodLabs/dactyl/issues/77) proof ([e956608](https://github.com/DecapodLabs/dactyl/commit/e956608de31eaf60d9d165fdd3c1ecac9a151f2c))
* complete dactyl issue 77 proof ([de2899e](https://github.com/DecapodLabs/dactyl/commit/de2899e387c0a3cd83e4133582b28d662e6e52c2))

## [0.8.0](https://github.com/DecapodLabs/dactyl/compare/v0.7.0...v0.8.0) (2026-08-13)


### Features

* add explicit SQLite-to-Dactyl import for issue 77 ([0543cc5](https://github.com/DecapodLabs/dactyl/commit/0543cc5a1a6282232ec3a11029cc1847fd72cd01))
* inspect local schema and round-trip blobs ([e0ae7a0](https://github.com/DecapodLabs/dactyl/commit/e0ae7a0353b82931910daa0408026ff230da1236))
* make issue 77 import pure rust ([3f2d92c](https://github.com/DecapodLabs/dactyl/commit/3f2d92c42405a5e0d9f9293e28b8bef9f399279b))
* make SQLite import pure Rust for [#77](https://github.com/DecapodLabs/dactyl/issues/77) ([642829d](https://github.com/DecapodLabs/dactyl/commit/642829d198365696f59456ae1559981b13745875))
* **sqlite:** load host SQLite through Dactyl FFI ([479a856](https://github.com/DecapodLabs/dactyl/commit/479a856449be8980dded0ae2eb4bf03e257a8740))
* **sqlite:** use a real SQLite local connector ([3965ca1](https://github.com/DecapodLabs/dactyl/commit/3965ca1b2beb5ad0df2bf43fa800d69a0f4ec353))


### Bug Fixes

* **sqlite:** reject malformed existing files ([3874af3](https://github.com/DecapodLabs/dactyl/commit/3874af31aa2f9da58ddb6315a88384786febc549))

## [0.7.0](https://github.com/DecapodLabs/dactyl/compare/v0.6.5...v0.7.0) (2026-08-12)


### Bug Fixes

* bump to v0.7.0 and update release notes ([fc4a6a5](https://github.com/DecapodLabs/dactyl/commit/fc4a6a5fb40fb2c49a6ac34ca86156fdbd59e439))

### Features

* add lightweight pure-Rust datastore primitives ([#51](https://github.com/DecapodLabs/dactyl/issues/51)-[#57](https://github.com/DecapodLabs/dactyl/issues/57)) ([#58](https://github.com/DecapodLabs/dactyl/issues/58)) ([7aedc77](https://github.com/DecapodLabs/dactyl/commit/7aedc77694cbdc4332b32d5d80c47017486e2a7c))
* complete local SQLite fixtures for [#57](https://github.com/DecapodLabs/dactyl/issues/57) and [#64](https://github.com/DecapodLabs/dactyl/issues/64) ([#69](https://github.com/DecapodLabs/dactyl/issues/69)) ([d966d49](https://github.com/DecapodLabs/dactyl/commit/d966d493ae6d9313bf06936e2824feabd63b8cca))
* complete pure-rust storage parity for Decapod ([#61](https://github.com/DecapodLabs/dactyl/issues/61)) ([e7941cf](https://github.com/DecapodLabs/dactyl/commit/e7941cff4fe652dd12963862dbb7b7b61670cac6))
* **dactyl:** complete atomic transaction/batch contract ([#24](https://github.com/DecapodLabs/dactyl/issues/24)) ([#43](https://github.com/DecapodLabs/dactyl/issues/43)) ([b7c9866](https://github.com/DecapodLabs/dactyl/commit/b7c986601a7ffdf40b69bcf881a9974966cc9194))
* **dactyl:** complete typed/NULL-safe named row projections ([#25](https://github.com/DecapodLabs/dactyl/issues/25)) ([#41](https://github.com/DecapodLabs/dactyl/issues/41)) ([d069fd8](https://github.com/DecapodLabs/dactyl/commit/d069fd8c98e9e088842879bd398fba42fe2fe4ff))
* forward opaque storage context for Issue [#64](https://github.com/DecapodLabs/dactyl/issues/64) ([#65](https://github.com/DecapodLabs/dactyl/issues/65)) ([4647ff3](https://github.com/DecapodLabs/dactyl/commit/4647ff3556749f6728eeff4392f77d6cf811d3f0))
* make dactyl a thin application read write driver ([#48](https://github.com/DecapodLabs/dactyl/issues/48)) ([7a6d825](https://github.com/DecapodLabs/dactyl/commit/7a6d82594e76e92e34dbfe6c4464d44444b4ba2e))
* prepare dactyl as Decapod datastore boundary ([#45](https://github.com/DecapodLabs/dactyl/issues/45)) ([6292f28](https://github.com/DecapodLabs/dactyl/commit/6292f28dd8170afb6b575d8a20889b8ebb9811af))


### Bug Fixes

* pin decapod version to 0.98.2 ([e9b4664](https://github.com/DecapodLabs/dactyl/commit/e9b4664e6dd295751e3a6e6803905958caffad6e))
* **release:** prevent recursive releases and tag collisions ([#36](https://github.com/DecapodLabs/dactyl/issues/36)) ([d3eb33f](https://github.com/DecapodLabs/dactyl/commit/d3eb33f6463ebe5e83713ae293812f34a95c08d6))
* **release:** synchronize facade and macros versions ([#38](https://github.com/DecapodLabs/dactyl/issues/38)) ([96e5126](https://github.com/DecapodLabs/dactyl/commit/96e5126750140e717f848ab574a8224e3d90fb71))

## [Unreleased]

### Changed

- Harden ambient SQLite/Neon route resolution: `DATASTORE` remains the sole
  selector, empty routes fail closed, blank Neon tokens are ignored, and Neon
  atomic responses are classified by the requested operation kind so empty
  reads cannot be mistaken for writes.
- Issue #77 now describes the direct SQLite connector boundary: the `sqlite`
  feature dynamically loads a host SQLite shared library through Dactyl's
  private C ABI, and existing SQLite files open without conversion.
- The local route is an ordinary SQLite database. Dactyl does not ship a
  snapshot format, legacy importer, SQLite wrapper, bundled SQLite, or native
  SQLite dependency; missing host runtimes fail with a typed outcome.
- Add explicit local SQLite integrity verification, online-backup snapshots,
  and validated logical dump/reload recovery with atomic activation, original
  file/sidecar preservation, typed corruption/lock outcomes, and DELETE
  journal-mode activation after recovery ([#88](https://github.com/DecapodLabs/dactyl/issues/88)).

### Documentation

- The Dactyl SQLite connector report and GitHub Pages documentation describe
  the backend-neutral API, host-runtime loading, schema projection, and local
  compatibility proof, backup/recovery guarantees, WAL/SHM boundaries, and
  explicit repair policy. Import and migration policy remain caller-owned.

## [0.7.0] (2026-08-12)

### Features
- add lightweight pure-Rust datastore primitives (#51-#57) (#58) (7aedc77)
- complete local SQLite fixtures for #57 and #64 (#69) (d966d49)
- complete pure-rust storage parity for Decapod (#61) (e7941cf)
- dactyl: complete atomic transaction/batch contract (#24) (#43) (b7c9866)
- dactyl: complete typed/NULL-safe named row projections (#25) (#41) (d069fd8)
- forward opaque storage context for Issue #64 (#65) (4647ff3)
- make dactyl a thin application read write driver (#48) (7a6d825)
- prepare dactyl as Decapod datastore boundary (#45) (6292f28)

### Bug Fixes
- pin decapod version to 0.98.2 (e9b4664)
- release: prevent recursive releases and tag collisions (#36) (d3eb33f)
- release: synchronize facade and macros versions (#38) (96e5126)

### Added

- complete the local SQLite half of the backend-neutral storage fixture
  matrix: conditional CAS/zero-row writes, state-plus-event atomic
  commit/rollback, concurrent scoped writes with deterministic cleanup,
  storage-context no-op including unused tenancy fields, and an executing
  Neon mock that runs the same cases without claiming live Propodus/Vercel
  Neon parity ([#57](https://github.com/DecapodLabs/dactyl/issues/57),
  [#64](https://github.com/DecapodLabs/dactyl/issues/64)).

### Fixed

- deserialize JSON blob parameters as byte arrays so Neon writes bind the
  same `Blob` values as local SQLite, and map remote constraint/contention
  codes into typed adapter errors.

- extend the pure-Rust local schema surface with caller-owned multi-statement
  DDL, defaults, composite constraints, foreign keys, structural indexes, and
  rollback/reopen upgrade proofs; map stable remote error codes into typed
  adapter outcomes without adding retries or Propodus policy
  ([#52](https://github.com/DecapodLabs/dactyl/issues/52),
  [#54](https://github.com/DecapodLabs/dactyl/issues/54),
  [#55](https://github.com/DecapodLabs/dactyl/issues/55),
  [#56](https://github.com/DecapodLabs/dactyl/issues/56),
  [#57](https://github.com/DecapodLabs/dactyl/issues/57)).
- implement the lightweight local datastore in Rust with no SQLite C binding,
  rusqlite dependency, SQLite subprocess, or Turso runtime dependency
  ([#51](https://github.com/DecapodLabs/dactyl/issues/51)).
- add caller-supplied atomic schema/data batches, explicit generated-key
  results, typed contention/read-only errors, and local durable reopen tests
  ([#52](https://github.com/DecapodLabs/dactyl/issues/52),
  [#53](https://github.com/DecapodLabs/dactyl/issues/53),
  [#54](https://github.com/DecapodLabs/dactyl/issues/54),
  [#55](https://github.com/DecapodLabs/dactyl/issues/55),
  [#56](https://github.com/DecapodLabs/dactyl/issues/56)).
- add the backend-neutral contract and deterministic local conformance
  fixtures used to validate the Neon-shaped boundary ([#57](https://github.com/DecapodLabs/dactyl/issues/57)).

## [0.3.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-macros-v0.2.5...dactyl-db-macros-v0.3.0) - 2026-08-06

### Added

- prepare dactyl as Decapod datastore boundary ([#45](https://github.com/DecapodLabs/dactyl/pull/45))

### Added

- *(dactyl)* add the backend-neutral `Connection` and `StorageOp`/`StorageResult` integration boundary, including caller-owned SQL scripts, connection policy, last-insert-id support, blob parameters, and read-only SQLite configuration.
- *(dactyl)* enforce runtime dialect analysis and inline datastore directives; unsafe constructs fail closed and only explicitly bounded rewrites are available through `ConnectionOptions` or `DATASTORE_REWRITE`.

### Changed

- *(dactyl)* keep SQLite and Neon adapter implementations private so the public contract no longer exposes `rusqlite` or transport-specific types.

## [0.2.5](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-macros-v0.2.4...dactyl-db-macros-v0.2.5) - 2026-08-02

### Added

- *(dactyl)* complete atomic transaction/batch contract ([#24](https://github.com/DecapodLabs/dactyl/pull/24)) ([#43](https://github.com/DecapodLabs/dactyl/pull/43))
- *(dactyl)* complete typed/NULL-safe named row projections ([#25](https://github.com/DecapodLabs/dactyl/pull/25)) ([#41](https://github.com/DecapodLabs/dactyl/pull/41))

### Other

- release v0.2.4 ([#42](https://github.com/DecapodLabs/dactyl/pull/42))

## [0.2.4](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-macros-v0.2.3...dactyl-db-macros-v0.2.4) - 2026-08-02

### Added

- *(dactyl)* complete typed/NULL-safe named row projections ([#25](https://github.com/DecapodLabs/dactyl/pull/25)) ([#41](https://github.com/DecapodLabs/dactyl/pull/41))

### Added

- *(dactyl)* complete typed/NULL-safe named row projections for [#25](https://github.com/DecapodLabs/dactyl/issues/25): `try_get`, `is_null`, borrowed `get_str_ref` / `get_json_ref`, explicit first-match duplicate-alias semantics, NULL conversion messages, unit + SQLite/Neon matrix conformance (also DecapodLabs/decapod#1111, dactyl #2).
- *(dactyl)* complete atomic batch contract for [#24](https://github.com/DecapodLabs/dactyl/issues/24): Neon-mock failure-injection, event-plus-state fixture on both adapters, nesting/retry/timeout/idempotency docs; neon adapter surfaces non-2xx batch bodies without requiring a success-shaped decode.

### Documentation

- *(dactyl)* document the full `Row` projection contract (scalars, NULL, missing columns, aliases, ownership/lifetime) in the README and crate docs.
- *(dactyl)* document `transaction` atomicity, nesting, retry, timeout, and idempotency semantics in README and crate docs.

## [0.2.3](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-macros-v0.2.1...dactyl-db-macros-v0.2.3) - 2026-08-01

### Fixed

- *(release)* synchronize facade and macros versions ([#38](https://github.com/DecapodLabs/dactyl/pull/38))

### Other

- *(release)* keep alignment check version agnostic ([#40](https://github.com/DecapodLabs/dactyl/pull/40))

## [0.2.2](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.2.1...dactyl-db-v0.2.2) - 2026-08-01

### Fixed

- *(release)* prevent recursive releases and tag collisions ([#36](https://github.com/DecapodLabs/dactyl/pull/36))

### Other

- release v0.2.1

## [0.2.1](https://github.com/DecapodLabs/dactyl/compare/v0.1.6...v0.2.1) - 2026-08-01

### Added

- *(dactyl)* slim ambient-env query/execute/transaction API, caller-owned schema, typed rows, conformance + injection regression tests

### Added

- *(dactyl)* safe parameterized execution: `Parameter` (Null/Bool/Integer/Real/Text), `query(sql, params)`, `execute(sql, params)`, and `transaction(&[Statement])`. References DecapodLabs/dactyl#23, #24.
- *(dactyl)* typed named-column projection: strict `Row::get<T>` plus lenient `get_bool`/`get_int`/`get_real`/`get_str`/`get_json` with explicit NULL, missing-column, and conversion-error semantics. References DecapodLabs/dactyl#25.
- *(dactyl)* caller-owned schema: dactyl never bootstraps tables; `execute` is the DDL/migration surface. References DecapodLabs/dactyl#27.
- *(dactyl)* ambient-env routing contract: `DATASTORE`, `DATASTORE_ROUTE`, `DATASTORE_TOKEN`; no `init()`, no `read`/`write` split, no `optimize` flag, no legacy `DACTYL_*` vars. References DecapodLabs/dactyl#26.

### Changed

- *(dactyl)* BREAKING: `read(query, params, optimize)` / `write(query, params, optimize)` replaced by a single `query(sql, params)` entry point plus `execute` and `transaction`. The process-global connection cache is removed; each call builds a short-lived adapter. Records the routing-contract decision from DecapodLabs/dactyl#26.

## [0.2.0](https://github.com/DecapodLabs/dactyl/compare/v0.1.6...v0.2.0) - 2026-08-01

### Added

- *(dactyl)* implement Parameter, transaction/batch, raw DDL execution, and named column row extraction

### Other

- release v0.1.6
- *(dactyl)* refresh specs footprint

## [0.1.4](https://github.com/DecapodLabs/dactyl/compare/v0.1.3...v0.1.4) - 2026-08-01

### Added

- *(dactyl)* simplify adapter selection to DATASTORE and DATASTORE_ROUTE. Reference DecapodLabs/dactyl#1.
- *(dactyl)* bootstrap crate with read/write facade, both adapters, query! macro, conformance harness

### Other

- release v0.1.3
- release v0.1.1
- *(dactyl)* bump dactyl_macros and dactyl package versions to 0.1.1 to fix crates.io bootstrap dependency
- *(dactyl)* configure release-plz for GitOps release management
- *(dactyl)* add crates.io publishing configuration and release scripts
- *(dactyl)* refresh specs fingerprint and update documentation for simplified adapter selection
- automated container updates
- *(dactyl)* read/write are the only public API; first call auto-bootstraps the adapter
- ignore .decapod runtime artifacts in .gitignore
- Initial commit

## [0.1.3](https://github.com/DecapodLabs/dactyl/compare/v0.1.2...v0.1.3) - 2026-08-01

### Other

- *(dactyl)* merge origin/main into chore/rename-to-dactyl-db and resolve version conflict to 0.1.3
- *(dactyl)* merge origin/main into chore/rename-to-dactyl-db and resolve conflicts
- *(dactyl)* rename package to dactyl-db and macros to dactyl-db-macros

## [0.1.2](https://github.com/DecapodLabs/dactyl/compare/v0.1.1...v0.1.2) - 2026-07-31

### Added

- *(dactyl)* simplify adapter selection to DATASTORE and DATASTORE_ROUTE. Reference DecapodLabs/dactyl#1.
- *(dactyl)* bootstrap crate with read/write facade, both adapters, query! macro, conformance harness

### Other

- *(dactyl)* bump dactyl_macros and dactyl package versions to 0.1.1 to fix crates.io bootstrap dependency
- *(dactyl)* configure release-plz for GitOps release management
- *(dactyl)* add crates.io publishing configuration and release scripts
- *(dactyl)* refresh specs fingerprint and update documentation for simplified adapter selection
- automated container updates
- *(dactyl)* read/write are the only public API; first call auto-bootstraps the adapter
- ignore .decapod runtime artifacts in .gitignore
- Initial commit
## Unreleased

## [0.6.2](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.6.1...dactyl-db-v0.6.2) - 2026-08-12

### Added

- complete local SQLite fixtures for #57 and #64 ([#69](https://github.com/DecapodLabs/dactyl/pull/69))

### Other

- release v0.6.2 ([#71](https://github.com/DecapodLabs/dactyl/pull/71))
- reconcile Decapod state with latest origin/main ([#68](https://github.com/DecapodLabs/dactyl/pull/68))
- release v0.6.1 ([#67](https://github.com/DecapodLabs/dactyl/pull/67))

## [0.6.2](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.6.1...dactyl-db-v0.6.2) - 2026-08-12

### Added

- complete local SQLite fixtures for #57 and #64 ([#69](https://github.com/DecapodLabs/dactyl/pull/69))

### Other

- reconcile Decapod state with latest origin/main ([#68](https://github.com/DecapodLabs/dactyl/pull/68))
- release v0.6.1 ([#67](https://github.com/DecapodLabs/dactyl/pull/67))

## [0.6.1](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.6.0...dactyl-db-v0.6.1) - 2026-08-12

### Added

- forward opaque storage context for Issue #64 ([#65](https://github.com/DecapodLabs/dactyl/pull/65))

### Other

- release v0.6.1 ([#66](https://github.com/DecapodLabs/dactyl/pull/66))
- release v0.6.0 ([#63](https://github.com/DecapodLabs/dactyl/pull/63))

## [0.6.1](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.6.0...dactyl-db-v0.6.1) - 2026-08-12

### Added

- forward opaque storage context for Issue #64 ([#65](https://github.com/DecapodLabs/dactyl/pull/65))

### Other

- release v0.6.0 ([#63](https://github.com/DecapodLabs/dactyl/pull/63))

## [0.6.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.5.0...dactyl-db-v0.6.0) - 2026-08-12

### Added

- complete pure-rust storage parity for Decapod ([#61](https://github.com/DecapodLabs/dactyl/pull/61))

### Other

- release v0.6.0 ([#62](https://github.com/DecapodLabs/dactyl/pull/62))
- release v0.5.0 ([#60](https://github.com/DecapodLabs/dactyl/pull/60))

## [0.6.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.5.0...dactyl-db-v0.6.0) - 2026-08-12

### Added

- complete pure-rust storage parity for Decapod ([#61](https://github.com/DecapodLabs/dactyl/pull/61))

### Other

- release v0.5.0 ([#60](https://github.com/DecapodLabs/dactyl/pull/60))

## [0.5.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.4.0...dactyl-db-v0.5.0) - 2026-08-11

### Added

- add lightweight pure-Rust datastore primitives (#51-#57) ([#58](https://github.com/DecapodLabs/dactyl/pull/58))

### Other

- release v0.5.0 ([#59](https://github.com/DecapodLabs/dactyl/pull/59))
- release v0.4.0 ([#50](https://github.com/DecapodLabs/dactyl/pull/50))

## [0.5.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.4.0...dactyl-db-v0.5.0) - 2026-08-11

### Added

- add lightweight pure-Rust datastore primitives (#51-#57) ([#58](https://github.com/DecapodLabs/dactyl/pull/58))

### Other

- release v0.4.0 ([#50](https://github.com/DecapodLabs/dactyl/pull/50))

## [0.4.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.3.0...dactyl-db-v0.4.0) - 2026-08-06

### Added

- make dactyl a thin application read write driver ([#48](https://github.com/DecapodLabs/dactyl/pull/48))

### Other

- release v0.4.0 ([#49](https://github.com/DecapodLabs/dactyl/pull/49))
- Update Decapod version in README

## [0.4.0](https://github.com/DecapodLabs/dactyl/compare/dactyl-db-v0.3.0...dactyl-db-v0.4.0) - 2026-08-06

### Added

- make dactyl a thin application read write driver ([#48](https://github.com/DecapodLabs/dactyl/pull/48))

### Other

- Update Decapod version in README

- *(dactyl-db)* reduce the public contract to congruent application `read` /
  `write` operations for SQLite and Neon, remove the proc-macro/query-analysis
  layer, and replace the rusqlite facade with a private SQLite C-API driver
  ([#47](https://github.com/DecapodLabs/dactyl/issues/47)).
