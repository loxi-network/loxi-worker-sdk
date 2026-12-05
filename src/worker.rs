pub use crate::journal::InvocationState;
use crate::{
    journal::{Row, Store},
    Error, Result,
};
use loxi_core::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Borrowed exact Grid envelope. Recovery secret is deliberately excluded:
/// transport/supervisor owns custody, never pass it to executor or journal.
pub struct Assignment<'a> {
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub intent: &'a DispatchIntent,
}
/// Operator's trusted custody boundary. A single canonical directory/lock
/// covers all aliases of this physical host and Grid. Provision only a
/// genuinely virgin, drained host; never replace lost journals or change IDs
/// to bypass holds. No SDK can infer hardware ownership from a path.
pub trait Custody {
    fn provision_virgin(&mut self, dir: &Path, host: HostId, grid: ServiceId) -> Result<()>;
    fn attach_existing(&mut self, dir: &Path, host: HostId, grid: ServiceId) -> Result<()>;
}
/// Authenticated registration response from a trusted transport adapter.
/// Uses the Grid's challenge/registration signature protocol, not a new wire.
#[derive(Clone)]
pub struct Registration {
    pub inventory: ResourceInventory,
    pub announcement: WorkerAnnouncement,
    pub observation: GridObservation,
}
impl Registration {
    fn check(&self, host: HostId, grid: ServiceId, now: u64) -> Result<()> {
        self.inventory.validate()?;
        self.announcement.validate()?;
        self.observation.validate()?;
        self.inventory.validity.live(now, 0)?;
        let a = &self.announcement;
        let o = &self.observation;
        if self.inventory.host != host
            || self.inventory.worker != a.worker
            || o.grid != grid
            || o.worker != a.worker
            || o.epoch != a.epoch
            || o.report != a.report
            || o.announcement_digest != digest(a)?
            || o.inventory_digest != digest(&self.inventory)?
            || o.observed_ms > now
            || o.authenticated_until_ms <= now
            || a.declared_resources
                .0
                .iter()
                .any(|s| !self.inventory.slices.0.contains(s))
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
}
pub trait RegistrationChannel {
    /// Verify trusted inventory and membership, authenticate Grid endpoint
    /// and challenge, sign exact announcement with the worker's own key.
    /// Return Grid-authenticated observation and trusted UTC, not local guesses.
    /// Must not replace an unresolved session or advertise aliases as free.
    fn register(
        &mut self,
        inventory: &ResourceInventory,
        announcement: &WorkerAnnouncement,
    ) -> Result<(Registration, u64)>;
}
/// Same trusted UTC and non-regressive monotonic basis as the live view.
/// Fresh sampling at the invocation edge; not a cross-restart clock.
pub trait EdgeClock {
    fn sample(&self) -> Result<(u64, u64)>;
}
/// Trusted current authority view, delivered ONLY by LiveGate under its
/// serialized authorization boundary. The original Idle snapshot is used
/// for Core::bind; current availability must be Held for this exact hold.
pub struct LiveView<'a> {
    pub owner: &'a Owner,
    pub owner_session: Digest,
    pub owner_expires_ms: u64,
    pub policy: &'a DomainPolicy,
    pub profile: &'a ProfileIdentity,
    pub offer: &'a Offer,
    pub registration: &'a Registration,
    pub original_observation: &'a GridObservation,
    pub active_hold: &'a Hold,
    pub recorded_intent: &'a DispatchIntent,
    pub now_ms: u64,
    pub monotonic_ms: u64,
    pub edge_clock: &'a dyn EdgeClock,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
    /// Trusted Grid's actual runtime deadline, not recomputed at worker receive.
    pub runtime_deadline_ms: u64,
}
/// Mandatory trusted host integration. Verify both real signatures, scopes,
/// owner/session and membership, exact current inventory/profile/observation,
/// Grid/connection, durable hold AND intent, absence of cancel/settlement,
/// fresh complete revocation evidence, trusted UTC and physical custody.
/// Hold the serialization boundary throughout callback, revalidate immediately
/// before executor invocation/data effect. No cached permits, no caller supplied
/// views. The SDK checks structural correlations independently.
/// The gate must not invoke callback on unavailable or ambiguous evidence,
/// and must return callback result faithfully, never mask an error.
/// No implementation based solely on Grid's received Assignment is safe.
pub trait LiveGate {
    fn with_live<T>(
        &mut self,
        a: &Assignment<'_>,
        op: impl FnOnce(LiveView<'_>) -> Result<T>,
    ) -> Result<T>;
}
pub struct UnavailableLiveGate;
impl LiveGate for UnavailableLiveGate {
    fn with_live<T>(
        &mut self,
        _: &Assignment<'_>,
        _: impl FnOnce(LiveView<'_>) -> Result<T>,
    ) -> Result<T> {
        Err(Error::Unsupported)
    }
}
/// Opaque native/WASM adapter input, no owner grant, signature, secret or
/// data-provider capability. Adapter must use exact profile artifact and
/// enforce resource custody/sandbox; must not spawn untracked descendants.
/// Start is bounded, nonblocking, at most one attempt. An Err is uncertain.
pub struct Execution<'a> {
    pub task: &'a TaskRequest,
    pub correlation: &'a LeaseCorrelation,
    pub resources: &'a ResourceClaim,
    pub profile: &'a ProfileIdentity,
    pub deadline_ms: u64,
    pub monotonic_deadline_ms: u64,
}
pub trait Executor {
    fn start(&mut self, execution: Execution<'_>) -> Result<()>;
    /// Cooperative signal only. Exact durable process/lease/fence mapping,
    /// no PID reuse or generic process-name kill. Never proves stop.
    fn cancel(&mut self, correlation: &LeaseCorrelation) -> Result<()>;
}
pub trait ControlGate {
    /// Verify authenticated Grid cancellation command for exact live/historical
    /// correlation. Expired execution grant is not cancellation authority.
    fn authorize_cancel(&mut self, correlation: &LeaseCorrelation) -> Result<()>;
}
/// Independent positive evidence, not an executor's self-reported success.
/// The implementation must verify physical cessation of all relevant activity
/// and outputs, bind original process/connection, and sign only this exact
/// canonical ACK using the registered worker key and Grid WorkerAck envelope.
/// No signature based on timeout, exit request or silence.
pub trait OriginalStopAuthority {
    fn stopped(&mut self, correlation: &LeaseCorrelation) -> Result<TerminalAck>;
    fn sign_ack(&mut self, ack: &TerminalAck) -> Result<[u8; 64]>;
}
/// Trusted authenticated settlement channel. It verifies receipt originates
/// from the configured Grid's durable settlement, authenticates supervisor
/// stop/no-enqueue evidence, current scoped recovery authorization, and
/// verifies exact proof against the historical hold. Never a caller assertion.
/// For recovery this includes signed RecoveryBinding and secret custody at
/// the transport; neither secret nor credentials are persisted by Worker.
/// No-enqueue evidence belongs to transport supervisor before worker receives
/// assignment; this SDK cannot establish it from absence of its own journal.
pub trait SettlementAuthority {
    fn authenticate_receipt(
        &mut self,
        hold: &Hold,
        proof: &ReleaseProof,
        receipt: &SettlementReceipt,
    ) -> Result<()>;
}
/// Independent authenticated transport supervisor, not a worker's inference
/// from a missing local row. Must prove that no enqueue could have escaped
/// and submit the exact proof to the configured Grid with the required
/// supervisor signature and fresh authorization.
pub trait NoEnqueueChannel {
    fn positive_proof(
        &mut self,
        hold: &Hold,
        intent: Option<&DispatchIntent>,
    ) -> Result<NoDispatchProof>;
    fn settle_never_enqueued(&mut self, proof: &NoDispatchProof) -> Result<SettlementReceipt>;
}
/// Transport-side settlement only. Never updates any worker invocation
/// journal or frees a worker row. Absence of an intent is not evidence.
pub fn settle_never_enqueued(
    hold: &Hold,
    intent: Option<&DispatchIntent>,
    channel: &mut impl NoEnqueueChannel,
) -> Result<SettlementReceipt> {
    hold.validate()?;
    let proof = channel.positive_proof(hold, intent)?;
    proof.bind(hold, intent)?;
    let receipt = channel
        .settle_never_enqueued(&proof)
        .map_err(|_| Error::Uncertain)?;
    receipt
        .matches_proof(&ReleaseProof::NeverDispatched(proof))
        .map_err(|_| Error::Uncertain)?;
    Ok(receipt)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    Started(LeaseCorrelation),
    Existing,
    Conflict,
    Uncertain(LeaseCorrelation),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationStatus {
    pub correlation: LeaseCorrelation,
    pub state: InvocationState,
    pub receipt: Option<SettlementReceipt>,
}
pub struct SignedAck {
    pub ack: TerminalAck,
    pub signature: [u8; 64],
}
pub struct Worker {
    store: Store,
    registrations: BTreeMap<WorkerId, Registration>,
    // Reopened stores are recovery-only until a separately reviewed source
    // of cross-restart trustworthy time/physical custody exists.
    recovery_only: bool,
    last_now: Option<u64>,
    last_mono: Option<u64>,
    watermark: Option<u64>,
    blocked: bool,
    deadlines: BTreeMap<LeaseId, u64>,
    attempted: BTreeSet<LeaseId>,
}
impl Worker {
    pub fn create(
        dir: &Path,
        host: HostId,
        grid: ServiceId,
        custody: &mut impl Custody,
    ) -> Result<Self> {
        if host.0 == [0; 16] || grid.0 == [0; 16] {
            return Err(Error::Invalid);
        }
        custody.provision_virgin(dir, host, grid)?;
        Ok(Self::new(Store::create(dir, host, grid)?, false))
    }
    pub fn open_recovery(
        dir: &Path,
        host: HostId,
        grid: ServiceId,
        custody: &mut impl Custody,
    ) -> Result<Self> {
        custody.attach_existing(dir, host, grid)?;
        Ok(Self::new(Store::open(dir, host, grid)?, true))
    }
    fn new(store: Store, recovery_only: bool) -> Self {
        Self {
            store,
            registrations: BTreeMap::new(),
            recovery_only,
            last_now: None,
            last_mono: None,
            watermark: None,
            blocked: false,
            deadlines: BTreeMap::new(),
            attempted: BTreeSet::new(),
        }
    }
    pub fn register(
        &mut self,
        inventory: &ResourceInventory,
        announcement: &WorkerAnnouncement,
        channel: &mut impl RegistrationChannel,
    ) -> Result<()> {
        self.store.check()?;
        if self.recovery_only {
            return Err(Error::RecoveryOnly);
        }
        if self.blocked {
            return Err(Error::Stale);
        }
        inventory.validate()?;
        announcement.validate()?;
        if inventory.host != self.store.state.host
            || inventory.worker != announcement.worker
            || announcement
                .declared_resources
                .0
                .iter()
                .any(|s| !inventory.slices.0.contains(s))
        {
            return Err(Error::Correlation);
        }
        if self.registrations.contains_key(&announcement.worker) || self.registrations.len() >= 1024
        {
            return Err(Error::Busy);
        }
        if self
            .store
            .state
            .rows
            .iter()
            .filter(|r| r.active())
            .any(|r| {
                r.hold.worker == announcement.worker
                    || r.hold.resources.slices.0.iter().any(|s| {
                        announcement
                            .declared_resources
                            .0
                            .iter()
                            .any(|a| a.overlaps(s))
                    })
            })
        {
            return Err(Error::Busy);
        }
        let (registration, now) = channel.register(inventory, announcement)?;
        registration.check(self.store.state.host, self.store.state.grid, now)?;
        if registration.inventory != *inventory
            || registration.announcement != *announcement
            || registration.observation.availability != Availability::Idle
        {
            return Err(Error::Correlation);
        }
        if self.last_now.is_some_and(|t| now < t) {
            self.blocked = true;
            return Err(Error::Stale);
        }
        self.last_now = Some(now);
        self.registrations.insert(announcement.worker, registration);
        Ok(())
    }
    fn shape(&self, a: &Assignment<'_>) -> Result<WorkerInvocationKey> {
        a.task.validate()?;
        a.grant.validate()?;
        a.admission.validate()?;
        a.hold.validate()?;
        a.intent.validate()?;
        let b = &a.admission.body;
        if a.task.key != a.hold.key
            || a.task.semantic_digest()? != a.hold.semantic_digest
            || a.grant.body.key != a.task.key
            || a.grant.body.requirement_digest != a.hold.semantic_digest
            || b.grant != a.grant.body.grant
            || b.grant_digest != digest(&a.grant.body)?
            || b.profile != a.task.requirement.profile
            || a.hold.grid != self.store.state.grid
            || a.hold
                .resources
                .slices
                .0
                .iter()
                .any(|s| s.host != self.store.state.host)
            || a.task.requirement.policy.payment != PaymentPolicy::FreeOnly
        {
            return Err(Error::Correlation);
        }
        a.hold.bind(b)?;
        // Structural intent binding without using attacker-supplied UTC.
        a.intent.bind(a.hold, b, 0)?;
        Ok(WorkerInvocationKey::from_hold(a.hold)?)
    }
    fn live(&mut self, a: &Assignment<'_>, v: &LiveView<'_>) -> Result<()> {
        if self.blocked {
            return Err(Error::Stale);
        }
        if self.last_now.is_some_and(|t| v.now_ms < t)
            || self.last_mono.is_some_and(|t| v.monotonic_ms < t)
            || self.watermark.is_some_and(|t| v.confirmed_through_ms < t)
        {
            self.blocked = true;
            return Err(Error::Stale);
        }
        self.last_now = Some(v.now_ms);
        self.last_mono = Some(v.monotonic_ms);
        self.watermark = Some(v.confirmed_through_ms);
        let b = &a.admission.body;
        let g = &a.grant.body;
        let r = v.registration;
        let o = &r.observation;
        let old = v.original_observation;
        let registered = self
            .registrations
            .get(&b.worker)
            .ok_or(Error::Unauthorized)?;
        r.check(self.store.state.host, self.store.state.grid, v.now_ms)?;
        let revocation = v.revocation.deadline(v.confirmed_through_ms, v.now_ms)?;
        let max_runtime = v
            .now_ms
            .checked_add(a.task.requirement.policy.max_runtime_ms)
            .ok_or(Error::Limit)?;
        if v.owner != &a.task.key.owner
            || v.owner_session != g.session
            || v.owner_expires_ms <= v.now_ms
            || b.dispatch_deadline_ms > v.owner_expires_ms
            || b.dispatch_deadline_ms > revocation
            || v.runtime_deadline_ms <= v.now_ms
            || v.runtime_deadline_ms > b.dispatch_deadline_ms
            || v.runtime_deadline_ms > max_runtime
            || v.active_hold != a.hold
            || v.recorded_intent != a.intent
            || o.availability != Availability::Held
            || r.inventory != registered.inventory
            || r.announcement != registered.announcement
            || o.connection != registered.observation.connection
            || o.reported_ms != registered.observation.reported_ms
            || o.authenticated_until_ms != registered.observation.authenticated_until_ms
            || o.worker != old.worker
            || o.epoch != old.epoch
            || o.report != old.report
            || o.connection != old.connection
            || o.grid != old.grid
            || o.announcement_digest != old.announcement_digest
            || o.inventory_digest != old.inventory_digest
            || o.reported_ms != old.reported_ms
            || o.authenticated_until_ms != old.authenticated_until_ms
            || o.heartbeat_ms < old.heartbeat_ms
            || o.observed_ms < old.observed_ms
        {
            return Err(Error::Unauthorized);
        }
        o.live(
            v.now_ms,
            v.policy.freshness.report_ttl_ms,
            v.policy.freshness.heartbeat_ttl_ms,
        )?;
        b.bind(
            a.task,
            g,
            v.profile,
            &r.announcement,
            old,
            &r.inventory,
            v.offer,
            v.policy,
            v.now_ms,
        )?;
        a.intent.bind(a.hold, b, v.now_ms)?;
        Ok(())
    }
    fn existing(&self, k: &WorkerInvocationKey, a: &Assignment<'_>) -> Result<Option<Invocation>> {
        for row in &self.store.state.rows {
            if row.hold.key == k.key || row.hold.lease == k.lease {
                return Ok(Some(
                    if row.key()? == *k && row.hold == *a.hold && row.intent == *a.intent {
                        Invocation::Existing
                    } else {
                        Invocation::Conflict
                    },
                ));
            }
        }
        Ok(None)
    }
    fn quarantine(&mut self, index: usize) -> Result<()> {
        let mut next = self.store.state.clone();
        next.rows[index].state = InvocationState::Unknown;
        self.store.commit(next)
    }
    /// No permit escapes. Claim before any invocation, flush, then obtain a
    /// second independently live view and invoke once under the gate.
    pub fn invoke(
        &mut self,
        a: &Assignment<'_>,
        gate: &mut impl LiveGate,
        executor: &mut impl Executor,
    ) -> Result<Invocation> {
        self.store.check()?;
        let k = self.shape(a)?;
        // Recovery-only stores never authorize new execution. Historical
        // dedup outcomes are read-only internal to trusted transport.
        if self.recovery_only {
            return self.existing(&k, a)?.ok_or(Error::RecoveryOnly);
        }
        let c = LeaseCorrelation::from_hold(a.hold)?;
        let mut claimed = None;
        let first = gate.with_live(a, |v| {
            self.live(a, &v)?;
            if let Some(o) = self.existing(&k, a)? {
                return Ok(Some(o));
            }
            if a.hold.fence <= self.store.state.high_fence {
                return Err(Error::Conflict);
            }
            if self.store.state.rows.iter().any(|r| {
                r.active()
                    && (r.hold.worker == a.hold.worker
                        || r.hold.resources.overlaps(&a.hold.resources))
            }) {
                return Err(Error::Busy);
            }
            let first_mono_deadline = v
                .monotonic_ms
                .checked_add(
                    v.runtime_deadline_ms
                        .checked_sub(v.now_ms)
                        .ok_or(Error::Stale)?,
                )
                .ok_or(Error::Limit)?;
            let mut next = self.store.state.clone();
            next.high_fence = a.hold.fence;
            let index = next.rows.len();
            next.rows.push(Row {
                hold: a.hold.clone(),
                intent: a.intent.clone(),
                state: InvocationState::Claimed,
                deadline: v.runtime_deadline_ms,
                ack: None,
                receipt: None,
            });
            self.store.commit(next)?;
            claimed = Some((index, first_mono_deadline));
            Ok(None)
        });
        let (index, first_mono_deadline) = match (first, claimed) {
            (Ok(Some(o)), None) => return Ok(o),
            (Ok(None), Some(claim)) => claim,
            (Err(e), None) => {
                if !matches!(e, Error::Conflict) {
                    self.blocked = true;
                }
                if self.store.check().is_err() {
                    // Commit may have reached rename/fsync even without a
                    // successful return. No replay and no claim of absence.
                    return Ok(Invocation::Uncertain(c));
                }
                return Err(e);
            }
            (_, Some((i, _))) => {
                self.blocked = true;
                let _ = self.quarantine(i);
                return Ok(Invocation::Uncertain(c));
            }
            _ => {
                self.blocked = true;
                return Err(Error::Uncertain);
            }
        };
        let deadline = self.store.state.rows[index].deadline;
        let mut started = false;
        let second = gate.with_live(a, |v| {
            self.live(a, &v)?;
            if v.runtime_deadline_ms != deadline {
                return Err(Error::Correlation);
            }
            let mono = v
                .monotonic_ms
                .checked_add(deadline.checked_sub(v.now_ms).ok_or(Error::Stale)?)
                .ok_or(Error::Limit)?
                .min(first_mono_deadline);
            if mono <= v.monotonic_ms {
                return Err(Error::Stale);
            }
            self.deadlines.insert(c.lease, mono);
            // Last clock sample after the expensive structural validation.
            // The gate still holds the live authorization boundary here.
            let (edge_utc, edge_mono) = v.edge_clock.sample()?;
            if edge_utc < v.now_ms
                || edge_mono < v.monotonic_ms
                || edge_utc >= deadline
                || edge_mono >= mono
            {
                return Err(Error::Stale);
            }
            self.last_now = Some(edge_utc);
            self.last_mono = Some(edge_mono);
            self.attempted.insert(c.lease);
            started = true;
            executor.start(Execution {
                task: a.task,
                correlation: &c,
                resources: &a.hold.resources,
                profile: v.profile,
                deadline_ms: deadline,
                monotonic_deadline_ms: mono,
            })
        });
        if second.is_err() || !started {
            self.blocked = true;
            let _ = self.quarantine(index);
            // A call may have escaped. Ask for cancellation only, never release.
            if started {
                let _ = executor.cancel(&c);
            }
            return Ok(Invocation::Uncertain(c));
        }
        let mut next = self.store.state.clone();
        next.rows[index].state = InvocationState::Running;
        if self.store.commit(next).is_err() {
            self.blocked = true;
            let _ = executor.cancel(&c);
            return Ok(Invocation::Uncertain(c));
        }
        Ok(Invocation::Started(c))
    }
    pub fn status(&self, c: &LeaseCorrelation) -> Result<InvocationStatus> {
        self.store.check()?;
        let r = &self.store.state.rows[self.store.state.index(c)?];
        Ok(InvocationStatus {
            correlation: c.clone(),
            state: r.state,
            receipt: r.receipt.clone(),
        })
    }
    fn cancel_local(&mut self, c: &LeaseCorrelation, executor: &mut impl Executor) -> Result<()> {
        let i = self.store.state.index(c)?;
        let r = &self.store.state.rows[i];
        if !r.active() || r.state == InvocationState::AckReady {
            return Ok(());
        }
        if self.store.check().is_err() {
            // The exact historical correlation is still known in RAM.
            // Cancellation is safe to request even if persistence is lost.
            let _ = executor.cancel(c);
            return Err(Error::Uncertain);
        }
        if r.state == InvocationState::CancelRequested {
            return Ok(());
        }
        let mut next = self.store.state.clone();
        next.rows[i].state = InvocationState::CancelRequested;
        // Even if the journal is unavailable, request cooperative stop.
        if self.store.commit(next).is_err() {
            let _ = executor.cancel(c);
            return Err(Error::Uncertain);
        }
        if executor.cancel(c).is_err() {
            let _ = self.quarantine(i);
            return Err(Error::Uncertain);
        }
        Ok(())
    }
    pub fn cancel(
        &mut self,
        c: &LeaseCorrelation,
        gate: &mut impl ControlGate,
        executor: &mut impl Executor,
    ) -> Result<()> {
        gate.authorize_cancel(c)?;
        // A cancellation can arrive before an assignment. Without an exact
        // durable row we cannot resolve that race, so close new invocation
        // authority rather than accept a later copy of the enqueue.
        if self.store.state.index(c).is_err() {
            self.blocked = true;
        }
        self.cancel_local(c, executor)
    }
    /// Trusted host tick, not remote time input. Caller must drive watchdog
    /// and provide non-regressive trusted UTC/monotonic samples; on source
    /// outage call invalidate. Neither path is a release proof.
    pub fn watchdog(
        &mut self,
        now_ms: u64,
        monotonic_ms: u64,
        executor: &mut impl Executor,
    ) -> Result<usize> {
        if self.last_now.is_some_and(|t| now_ms < t)
            || self.last_mono.is_some_and(|t| monotonic_ms < t)
        {
            return self.invalidate(executor);
        }
        self.last_now = Some(now_ms);
        self.last_mono = Some(monotonic_ms);
        let pending = self
            .store
            .state
            .rows
            .iter()
            .filter(|r| {
                r.active()
                    && r.state != InvocationState::AckReady
                    && r.state != InvocationState::CancelRequested
                    && (self.blocked
                        || self.recovery_only
                        || now_ms >= r.deadline
                        || self
                            .deadlines
                            .get(&r.hold.lease)
                            .is_none_or(|d| monotonic_ms >= *d))
            })
            .map(|r| LeaseCorrelation::from_hold(&r.hold))
            .collect::<loxi_core_result::Result<Vec<_>>>()?;
        self.stop_all(pending, executor)
    }
    fn stop_all(
        &mut self,
        pending: Vec<LeaseCorrelation>,
        executor: &mut impl Executor,
    ) -> Result<usize> {
        let mut failed = false;
        for c in &pending {
            if self.cancel_local(c, executor).is_err() {
                failed = true;
            }
        }
        if failed {
            Err(Error::Uncertain)
        } else {
            Ok(pending.len())
        }
    }
    pub fn invalidate(&mut self, executor: &mut impl Executor) -> Result<usize> {
        self.blocked = true;
        let pending = self
            .store
            .state
            .rows
            .iter()
            .filter(|r| {
                r.active()
                    && r.state != InvocationState::AckReady
                    && r.state != InvocationState::CancelRequested
            })
            .map(|r| LeaseCorrelation::from_hold(&r.hold))
            .collect::<loxi_core_result::Result<Vec<_>>>()?;
        self.stop_all(pending, executor)
    }
    /// Persist exact positive original-process evidence before signing. No ACK
    /// across restart; recovery must use its own fresh authorization/proof.
    pub fn terminal_ack(
        &mut self,
        c: &LeaseCorrelation,
        authority: &mut impl OriginalStopAuthority,
    ) -> Result<SignedAck> {
        self.store.check()?;
        if self.recovery_only {
            return Err(Error::RecoveryOnly);
        }
        if !self.attempted.contains(&c.lease) {
            return Err(Error::Unauthorized);
        }
        let i = self.store.state.index(c)?;
        let r = &self.store.state.rows[i];
        let ack = authority.stopped(c)?;
        ReleaseProof::Ack(ack.clone()).matches_hold(&r.hold)?;
        if r.ack.as_ref().is_some_and(|old| old != &ack) {
            return Err(Error::Conflict);
        }
        if let Some(receipt) = &r.receipt {
            receipt.matches_proof(&ReleaseProof::Ack(ack.clone()))?;
        }
        if r.ack.is_none() {
            let mut next = self.store.state.clone();
            next.rows[i].ack = Some(ack.clone());
            next.rows[i].state = InvocationState::AckReady;
            self.store.commit(next)?;
        }
        let signature = authority.sign_ack(&ack)?;
        Ok(SignedAck { ack, signature })
    }
    /// Receipt CAS; no release on local terminal/TTL/cancel. Only actual
    /// authenticated Grid receipt plus exact independent positive proof.
    pub fn settle(
        &mut self,
        proof: &ReleaseProof,
        receipt: &SettlementReceipt,
        authority: &mut impl SettlementAuthority,
    ) -> Result<SettlementReceipt> {
        self.store.check()?;
        let i = self.store.state.index(proof.correlation())?;
        let r = &self.store.state.rows[i];
        proof.matches_hold(&r.hold)?;
        receipt.matches_proof(proof)?;
        match proof {
            ReleaseProof::Ack(a) if r.ack.as_ref() != Some(a) => return Err(Error::Correlation),
            ReleaseProof::NeverDispatched(_) => return Err(Error::Unsupported),
            _ => {}
        }
        authority.authenticate_receipt(&r.hold, proof, receipt)?;
        if let Some(old) = &r.receipt {
            return if old == receipt {
                Ok(old.clone())
            } else {
                Err(Error::Conflict)
            };
        }
        let mut next = self.store.state.clone();
        next.rows[i].receipt = Some(receipt.clone());
        next.rows[i].state = InvocationState::Settled;
        self.store.commit(next)?;
        self.deadlines.remove(&receipt.correlation.lease);
        Ok(receipt.clone())
    }
    /// Structural data-ticket checks only. There is no approved live data
    /// gate or provider bridge, therefore all data effects stay unavailable.
    pub fn data_access(
        &self,
        a: &Assignment<'_>,
        ticket: &SignedDataTicket,
        audience: ServiceId,
        direction: DataAccess,
    ) -> Result<()> {
        self.store.check()?;
        self.shape(a)?;
        ticket.validate()?;
        let t = &ticket.body;
        if t.context.audience_id != audience
            || t.access != direction
            || t.key != a.task.key
            || t.grant != a.grant.body.grant
            || t.lease != a.hold.lease
            || t.admission_digest != a.hold.admission_digest
            || t.profile != a.admission.body.profile
            || t.worker != a.hold.worker
            || t.epoch != a.hold.epoch
            || t.report != a.hold.report
            || t.connection != a.hold.connection
            || t.fence != a.hold.fence
            || t.resources_digest != digest(&a.hold.resources)?
            || t.context.validity.expires_ms > a.intent.dispatch_deadline_ms
            || (direction == DataAccess::Read
                && !a.task.requirement.inputs.0.contains(&t.payload)
                && a.task.requirement.parameters.as_ref() != Some(&t.payload))
        {
            return Err(Error::Correlation);
        }
        Err(Error::Unsupported)
    }
}
mod loxi_core_result {
    pub type Result<T> = std::result::Result<T, loxi_core::Error>;
}
