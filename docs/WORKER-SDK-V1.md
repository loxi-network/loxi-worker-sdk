# Worker SDK — LOXI-75 contract integration

The filename is historical. This candidate implements the single current Core
contract, replacing the obsolete autonomous Worker store and execution gate.
It does not migrate, open, reset or delete prior Worker journals. Node/Execution
Server is the only physical custody authority. Grid is the logical reservation
and control authority. The SDK is a generic Rust facade, not an executor,
process supervisor, sandbox, data provider, scheduler or network service.

## Exact composition

| Dependency | Git revision | Tree | Scope |
|---|---|---|---|
| Core | `2a3c70f922e6e23b1352fc591cf28d41969c605f` | `149b3088908c91c746115c21d6c8be3bf450462c` | runtime |
| Grid | `00f00bfe0cbb725fec0e3dab828e91db81671eb6` | `1be11dabc7e1195e84e15ec8ae3b32977af19fef` | dev only |
| Architect SDK | `203eda4ef5296dda256ef11615372fccdef357cd` | `5119940de93cee0e47ffd002fa0df5b91d596562` | dev only |

One Core; no new dependency. fs2/serde/serde_json are now only test dependencies.
The fixture support is adapted from the pinned Architect integration and adds
synthetic Node custody/effect adapters under tests only. No production code
from another repository is duplicated.

## Authority and lifecycle

- `Worker` borrows one `NodeIntegration`, which implements the approved Core
  `NodeCustody` and `InvocationGate` with the very same opaque permit type.
  Associated verified types belong to that integration. No default signer,
  boolean authorization, serialized permit or SDK-owned physical journal.
  Authentication must verify complete canonical signatures, current policy,
  issuer/key/role/scope/host/connection, actual original journal and independently
  authenticated current authority. The physical authority must serialize its
  own checks and durable writes with the actual effect, including the post-flush
  check. Structural Core validation is additional, not authority.
- `RegistrationChannel` returns the exact authenticated atomic Grid observation
  via `observe_node` in the local adapter. The SDK binds original challenge,
  report, inventory, announcement and snapshot to the Grid observation; it does
  not infer availability or authenticate identities by itself. Node performs
  registration, snapshot/report production and signing.
- `ConfirmationAssignment` binds original role5, owner grant, admission, hold,
  placement preimages and signed evidence to Core. Node confirms atomically
  against actual physical custody N, not a second logical Grid journal. Its
  role6 wrapper must be exact; failures after a potentially durable commit are
  uncertain. Original confirmation can be recovered; a lost positive ACK is
  never proof of rejection. A fresh exact role13 fence with original role5 may
  yield the original positive ACK or durable `NeverConfirmed`; no retry of
  dispatch. A missing local row by itself proves nothing.
- `InvocationHistory` holds the original signed role5/6/7/14, grant, admission,
  task, hold, intent, optional original fence and recovery settlement binding.
  Original relationships and original event times are checked; historical
  validation does not revive expired credentials. Node authenticates history
  and current start authority before `claim_invocation`. `New` means exact
  durable role14 before an opaque one-use permit exists. The SDK checks the
  role14 binding before passing the permit directly to that same Node's
  `invoke_once`. A known barrier is only a status read, not a new claim.
  `Existing` and `Conflict` never start. Invalid returned barrier or ambiguous
  claim/effect leads to quarantine request and `Uncertain`, retaining N. A
  successful `Accepted` means first effect accepted by Node; not a process
  state, terminal result or physical stop evidence.
- The dispatch deadline remains an exclusive bound on first effect, not a
  universal runtime TTL. `max_execution_ms = None` means no negotiated runtime
  cap; `Some` is an independent bound from the original role14 barrier. Node
  computes and enforces both wall and monotonic edges, never renews the cap or
  recreates a permit after restart. Continuation policy determines what happens
  upon loss of fresh authority; authenticated revocation/cancellation is a
  separate cause for stop. The SDK does not implement a watchdog or assert
  physical stop. A runtime cap or deadline cannot release either hold.
- Signed role8 cancel is authenticated and applied by the Node. The actual
  supervisor must identify and stop the original execution and descendants
  under its own authority; before-claim cancel closes first-effect authority.
  No status/timeout/disconnect/cancel request is positive evidence of stop.
- `recover_barrier` checks exact fresh recovery scope and delegates to Node's
  original durable role14 read. `None` is not no-effect proof. `record_stop`
  binds and authenticates the exact positive `ReleaseProof` and delegates
  durable recording, retaining N. `SettlementChannel` reads the original
  proof+receipt pair atomically under independent current worker/lease scope
  (`Grid::read_worker_settlement` in tests). Neither an owner grant nor the
  recovery binding grants that read scope. Node verifies the pair against
  its original durable proof/history, applies the receipt atomically, and
  returns the exact receipt. Repeated authenticated identical application is
  a no-op; no repeated Grid settlement, signing, receipt fabrication or
  release based on absence. A missing/denied/contradictory read is uncertain.
  Old proof signature/scope and recovery preimages must be authenticated as
  historical evidence, with current independent read authority.

## Data and publication

`NodeDataGate` extends the same `NodeIntegration` for complete issue/read/
stage/publish operations. No detachable permit or provider callback exposed
by the SDK. `DataRequest` carries exact original history and typed target;
the facade validates canonical shape, direction, purpose, audience, all
correlation/digest links, payload reference, phase/window and cap bounds.
Buffered reads/staging verify byte length and SHA-256; limit 16 MiB. The actual
Node integration must authenticate current phase, current authority, local
monotonic cap, target/descriptor, original/current consent, signature, quota
and replay, mediate effects under its sole gate, and maintain private staging.
For local Grid data it uses `EffectAuthority` and exact `LiveEffectRequest`;
no bypass from an Architect-supplied ticket or status observation.

`PreBarrierRead` is not execution. `FirstEffectRead` is internal to
`InvocationGate::invoke_once`: the exact fresh read is mediated under the
same original permit, after durable role14. The public Worker data methods
reject direct first-effect issue/read; a client cannot reconstruct first-effect
permission. Acceptance is persisted separately from the barrier. `Active`
requires that accepted evidence and current authorized effect scope, not a
fresh start token or old owner TTL. A new active ticket may work after the old
start window if continuation and the independent cap/current consent allow.
`StageWrite` only stages private content; `ResultCommit` and its distinct
publication scope are mandatory for publication. Neither publication nor
module output grants stop authority. No automatic retries after uncertain
provider entry, no reset or replay on reopen. A concrete deployment must
preserve these properties across actual process/storage failures.

## Reproduction and evidence

Exact Rust 1.100.1, pinned in `rust-toolchain.toml`, installed without changing
the global default. Existing shared offline Cargo home under
`../loxi-orchestrator-contract/target/c2-contract/cargo-home`; exact Git
objects must be available in the existing cache from the verified local
repositories. No path dependency or network; missing cache is a blocker,
not permission to download. Target separate; debug info and incremental
builds disabled for available disk space.

```sh
rustup run 1.100.1 rustc --version
rustup run 1.100.1 cargo --version
export CARGO_HOME="$(cd ../loxi-orchestrator-contract/target/c2-contract/cargo-home && pwd)"
export CARGO_TARGET_DIR="$PWD/target/worker-duration-node"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
rustup run 1.100.1 cargo fmt --all -- --check
rustup run 1.100.1 cargo check --all-targets --offline --locked
rustup run 1.100.1 cargo test --all-targets --offline --locked -- --test-threads=1
rustup run 1.100.1 cargo doc --no-deps --offline --locked
rustup run 1.100.1 cargo test --doc --offline --locked -- --test-threads=1
rustup run 1.100.1 cargo tree --offline --locked -i loxi-core
git diff --check
```

Tests use real pinned Grid and Architect interfaces; identities/signatures,
Node time/authority/custody/supervisor and provider are controlled fixtures.
The fixture's fsync/rename journal is only test evidence, not a proposed
production store. Test-created temporary directories are isolated under
`target/test-state`. The crash helper exits an actual subprocess after durable
barrier and a marker; another case waits for a known `/usr/bin/true` child.
Those cases do not establish physical isolation, resource quotas, descendant
stop or production durability for arbitrary workloads.

| Historical or new objective | Integration case |
|---|---|
| Exact registration, domains, original claim, physical vs logical charge, quotas, receipt replay | `real_grid_two_domains_durable_barrier_receipt_and_quota` |
| Auth, exact signed binding, post-flush UTC/mono/revocation/outage, no re-execution | `adversarial_preinvoke_and_post_barrier_edges` |
| No universal TTL, Some/None cap, both continuation policies, no release by timeout | `duration_optional_cap_and_continuation_are_not_start_ttl` |
| Before-claim cancel, unknown retention, stale receipt cannot release new fence | `authenticated_cancel_before_claim_and_late_receipt_never_release_new_fence` |
| Lost role14, owner revoked, fresh recovery, positive stop/no-effect, original receipt read, denied or contradictory scopes, repeat | `lost_barrier_and_receipt_recovery_after_revocation_and_reopen` |
| Lost positive role6 vs role13 NeverConfirmed, positive NeverEnqueued proof | `lost_role6_and_positive_never_confirmed_fence` |
| Lock, pending corruption, before/after effect failures, recovery-only | `persistence_failure_before_and_after_effect_and_recovery_only` |
| Real abrupt exit after durable barrier and effect marker, no replay | `abrupt_process_exit_after_durable_barrier_never_replays` + `crash_helper` |
| Known child exit and positive proof, never TTL release | `actual_child_exit_positive_evidence_not_timeout` |
| Actual Grid F2 issue/read/stage/publish, same permit, binding/authority, cumulative quota/replay | `actual_grid_data_gate_first_effect_and_separate_publication` |
| Fresh active data after old TTL, mono cap and revocation | `current_data_after_old_ttl_optional_cap_and_revocation` |
| Expiry and corrupt content before disclosure, no retry | `pre_effect_expired_ticket_and_corrupt_payload_never_disclosed` |
| No publication without staged object, uncertain entry not retried | `result_without_private_stage_is_uncertain_and_not_replayed` |

Pending independent review and QA on exact candidate. Production integration
requires the real Node/Execution Server implementation of the approved custody,
verification, live gate and stop seams, transport identity and independently
authenticated current authority/time, durable effect accounting and private
provider. This SDK does not claim these physical or distributed guarantees.
