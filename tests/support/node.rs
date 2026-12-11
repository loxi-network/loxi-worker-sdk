//! Synthetic Node authority for contract integration only. Its filesystem,
//! clock and effect markers are test fixtures, not a production supervisor.
use super::{add_charge, barrier_for, control, d, Fixture, ManualClock};
use fs2::FileExt;
use loxi_core::*;
use loxi_orchestrator as grid;
use loxi_worker_sdk::*;
use loxi_worker_sdk::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    cell::RefCell,
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    rc::Rc,
};

pub fn map(e: grid::Error) -> Error {
    match e {
        grid::Error::Unauthorized => Error::Unauthorized,
        grid::Error::Conflict => Error::Conflict,
        grid::Error::Stale => Error::Stale,
        grid::Error::Core(e) => Error::Core(e),
        grid::Error::Limit => Error::Limit,
        grid::Error::Busy => Error::Busy,
        grid::Error::Missing => Error::Missing,
        _ => Error::Uncertain,
    }
}
pub fn grid_error(e: Error) -> grid::Error {
    match e {
        Error::Unauthorized => grid::Error::Unauthorized,
        Error::Stale => grid::Error::Stale,
        Error::Conflict => grid::Error::Conflict,
        Error::Busy => grid::Error::Busy,
        Error::Core(e) => grid::Error::Core(e),
        _ => grid::Error::TransportUnknown,
    }
}
pub fn sha(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Confirmed,
    Rejected,
    Barrier,
    Running,
    CancelRequested,
    Unknown,
    Stopped,
    Settled,
}
#[derive(Clone)]
pub struct Row {
    pub history: InvocationHistory,
    pub state: State,
    pub proof: Option<ReleaseProof>,
    pub receipt: Option<SignedControl>,
    pub accepted: Option<u64>,
    pub cap_mono: Option<u64>,
}
impl Row {
    fn charged(&self) -> bool {
        self.state != State::Settled
            && matches!(self.history.confirmation.as_ref().map(|c| &c.response.message.body),
                Some(ControlBody::NodeConfirmation(c)) if c.outcome == ConfirmationOutcomeKind::Confirmed)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRow {
    task: Vec<u8>,
    grant: Vec<u8>,
    admission: Vec<u8>,
    hold: Vec<u8>,
    request: Vec<u8>,
    confirmation: Option<Vec<u8>>,
    fence: Option<(Vec<u8>, Vec<u8>)>,
    intent: Option<Vec<u8>>,
    start: Option<Vec<u8>>,
    barrier: Option<Vec<u8>>,
    recovery: Option<Vec<u8>>,
    proof: Option<Vec<u8>>,
    receipt: Option<Vec<u8>>,
    state: State,
    accepted: Option<u64>,
    cap_mono: Option<u64>,
}
impl DiskRow {
    fn from_row(r: &Row) -> Result<Self> {
        let h = &r.history;
        h.validate()?;
        if let Some(p) = &r.proof {
            h.validate_proof(p)?;
        }
        if let Some(s) = &r.receipt {
            h.validate_settlement(r.proof.as_ref().ok_or(Error::Corrupt)?, s)?;
        }
        Ok(Self {
            task: encode(&h.task)?,
            grant: encode(&h.grant)?,
            admission: encode(&h.admission)?,
            hold: encode(&h.hold)?,
            request: encode(&h.confirm_request)?,
            confirmation: h
                .confirmation
                .as_ref()
                .map(|c| encode(&c.response))
                .transpose()?,
            fence: h
                .confirmation
                .as_ref()
                .and_then(|c| c.fence.as_ref())
                .map(|(f, b)| Ok::<_, Error>((encode(f)?, encode(b)?)))
                .transpose()?,
            intent: h.intent.as_ref().map(encode).transpose()?,
            start: h.start.as_ref().map(encode).transpose()?,
            barrier: h.barrier.as_ref().map(encode).transpose()?,
            recovery: h.settlement_binding.as_ref().map(encode).transpose()?,
            proof: r.proof.as_ref().map(|p| encode(p.signed())).transpose()?,
            receipt: r.receipt.as_ref().map(encode).transpose()?,
            state: r.state,
            accepted: r.accepted,
            cap_mono: r.cap_mono,
        })
    }
    fn row(self) -> Result<Row> {
        let confirmation = match (self.confirmation, self.fence) {
            (Some(c), f) => Some(HistoricalConfirmation {
                response: decode(&c)?,
                fence: f
                    .map(|(f, b)| Ok::<_, Error>((decode(&f)?, decode(&b)?)))
                    .transpose()?,
            }),
            (None, None) => None,
            _ => return Err(Error::Corrupt),
        };
        let proof = self
            .proof
            .as_deref()
            .map(|p| -> Result<ReleaseProof> {
                let s: SignedControl = decode(p)?;
                Ok(match s.message.body {
                    ControlBody::TerminalAck(_) => ReleaseProof::Ack(s),
                    ControlBody::Reconciliation(_) => ReleaseProof::Recovery(s),
                    ControlBody::NoDispatchProof(_) => ReleaseProof::NeverDispatched(s),
                    _ => return Err(Error::Corrupt),
                })
            })
            .transpose()?;
        let row = Row {
            history: InvocationHistory {
                task: decode(&self.task)?,
                grant: decode(&self.grant)?,
                admission: decode(&self.admission)?,
                hold: decode(&self.hold)?,
                confirm_request: decode(&self.request)?,
                confirmation,
                intent: self.intent.as_deref().map(decode).transpose()?,
                start: self.start.as_deref().map(decode).transpose()?,
                barrier: self.barrier.as_deref().map(decode).transpose()?,
                settlement_binding: self.recovery.as_deref().map(decode).transpose()?,
            },
            state: self.state,
            proof,
            receipt: self.receipt.as_deref().map(decode).transpose()?,
            accepted: self.accepted,
            cap_mono: self.cap_mono,
        };
        Self::from_row(&row)?;
        if (row.state == State::Settled) != row.receipt.is_some() {
            return Err(Error::Corrupt);
        }
        Ok(row)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    revision: u64,
    rows: Vec<DiskRow>,
}

pub struct Store {
    dir: PathBuf,
    _lock: File,
    pub rows: Vec<Row>,
    pub revision: u64,
    pub poisoned: bool,
}
impl Store {
    pub fn create(dir: &Path, rev: u64) -> Result<Self> {
        std::fs::create_dir(dir)?;
        let lock = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(dir.join("lock"))?;
        lock.try_lock_exclusive().map_err(|_| Error::Busy)?;
        let mut s = Self {
            dir: dir.into(),
            _lock: lock,
            rows: vec![],
            revision: rev,
            poisoned: false,
        };
        s.commit(vec![], rev)?;
        Ok(s)
    }
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("lock"))?;
        lock.try_lock_exclusive().map_err(|_| Error::Busy)?;
        if dir.join("pending").exists() {
            return Err(Error::Corrupt);
        }
        let bytes = std::fs::read(dir.join("state"))?;
        if bytes.len() < 32 || sha(&bytes[32..]).0 != bytes[..32] {
            return Err(Error::Corrupt);
        }
        let d: Disk = serde_json::from_slice(&bytes[32..]).map_err(|_| Error::Corrupt)?;
        let rows = d
            .rows
            .into_iter()
            .map(DiskRow::row)
            .collect::<Result<Vec<_>>>()?;
        let mut s = Self {
            dir: dir.into(),
            _lock: lock,
            rows,
            revision: d.revision,
            poisoned: false,
        };
        let mut rows = s.rows.clone();
        for r in &mut rows {
            if matches!(
                r.state,
                State::Confirmed | State::Barrier | State::Running | State::CancelRequested
            ) {
                r.state = State::Unknown;
            }
        }
        s.commit(rows, d.revision)?;
        Ok(s)
    }
    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("state")).unwrap()
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn check(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }
    pub fn commit(&mut self, rows: Vec<Row>, revision: u64) -> Result<()> {
        self.check()?;
        let result = (|| {
            let d = Disk {
                revision,
                rows: rows.iter().map(DiskRow::from_row).collect::<Result<_>>()?,
            };
            let data = serde_json::to_vec(&d).map_err(|_| Error::Corrupt)?;
            let mut bytes = sha(&data).0.to_vec();
            bytes.extend(data);
            let pending = self.dir.join("pending");
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&pending)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(pending, self.dir.join("state"))?;
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
            return result;
        }
        self.rows = rows;
        self.revision = revision;
        Ok(())
    }
    pub fn update(&mut self, row: Row) -> Result<()> {
        self.check()?;
        let mut rows = self.rows.clone();
        if let Some(i) = rows
            .iter()
            .position(|r| r.history.hold.key == row.history.hold.key)
        {
            let old = &rows[i].history;
            let new = &row.history;
            if old.correlation()? != new.correlation()?
                || !Node::same_original(old, new)
                || old
                    .intent
                    .as_ref()
                    .is_some_and(|v| new.intent.as_ref() != Some(v))
                || old
                    .start
                    .as_ref()
                    .is_some_and(|v| new.start.as_ref() != Some(v))
                || old
                    .barrier
                    .as_ref()
                    .is_some_and(|v| new.barrier.as_ref() != Some(v))
                || old
                    .settlement_binding
                    .as_ref()
                    .is_some_and(|v| new.settlement_binding.as_ref() != Some(v))
                || rows[i]
                    .proof
                    .as_ref()
                    .is_some_and(|v| row.proof.as_ref() != Some(v))
                || rows[i]
                    .receipt
                    .as_ref()
                    .is_some_and(|v| row.receipt.as_ref() != Some(v))
            {
                return Err(Error::Conflict);
            }
            rows[i] = row;
        } else {
            self.check_new(&row.history.hold)?;
            rows.push(row);
        }
        self.commit(rows, self.revision.checked_add(1).ok_or(Error::Limit)?)
    }
    fn check_new(&self, hold: &Hold) -> Result<()> {
        self.check()?;
        if self.rows.iter().any(|r| {
            let old = &r.history.hold;
            old.key == hold.key
                || old.invocation == hold.invocation
                || old.lease == hold.lease
                || old.fence >= hold.fence
        }) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn row(&self, c: &LeaseCorrelation) -> Result<&Row> {
        self.check()?;
        let r = self
            .rows
            .iter()
            .find(|r| r.history.hold.key == c.key)
            .ok_or(Error::Missing)?;
        if r.history.correlation()? != *c {
            return Err(Error::Correlation);
        }
        Ok(r)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    Deny,
    WrongReport,
    RevokedAfterBarrier,
    OwnerChangedAfterBarrier,
    HoldChangedAfterBarrier,
    UtcAfterBarrier,
    MonoAfterBarrier,
    ClockRollback,
    UnavailableAfterBarrier,
    WrongBarrier,
    LostEffectResponse,
    FailAfterEffect,
    CrashAfterEffect,
    LostConfirmation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Current,
    Offline,
    Revoked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadState {
    Authorized,
    Denied,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopEvidence {
    Missing,
    Stopped,
    NeverEffected,
    NeverEnqueued,
}
#[derive(Clone)]
pub struct VControl {
    signed: SignedControl,
    history: Option<InvocationHistory>,
}
#[derive(Clone)]
pub struct VOwner(SignedOwnerGrant);
#[derive(Clone)]
pub struct VAdmission(SignedAdmission);
#[derive(Clone)]
pub struct VRecovery(SignedRecoveryBinding);
#[derive(Clone)]
pub struct VRelease {
    history: InvocationHistory,
    proof: ReleaseProof,
}
pub struct Permit {
    correlation: LeaseCorrelation,
    barrier: SignedControl,
    utc: u64,
    mono: u64,
    utc_end: u64,
    mono_end: u64,
}
#[path = "data.rs"]
mod data;
pub use data::DataBridge;

pub struct Node {
    pub store: Store,
    pub registry: Rc<RefCell<grid::Registry>>,
    pub clock: ManualClock,
    pub fixture: Fixture,
    pub fault: Fault,
    pub authority: AuthorityState,
    pub read_state: ReadState,
    pub recovery_only: bool,
    pub effects: usize,
    pub claims: usize,
    pub cancellations: usize,
    pub settlements: usize,
    pub stop_evidence: StopEvidence,
    pub child: Option<std::process::Child>,
    pub launch_child: bool,
    pub data: Option<DataBridge>,
}
impl Node {
    pub fn new(
        store: Store,
        registry: Rc<RefCell<grid::Registry>>,
        clock: ManualClock,
        fixture: Fixture,
    ) -> Self {
        Self {
            store,
            registry,
            clock,
            fixture,
            fault: Fault::None,
            authority: AuthorityState::Current,
            read_state: ReadState::Authorized,
            recovery_only: false,
            effects: 0,
            claims: 0,
            cancellations: 0,
            settlements: 0,
            stop_evidence: StopEvidence::Missing,
            child: None,
            launch_child: false,
            data: None,
        }
    }
    fn now(&self) -> u64 {
        self.clock.0.get()
    }
    fn mono(&self) -> u64 {
        self.clock.1.get()
    }
    fn check_read(&self) -> Result<()> {
        self.store.check()?;
        if self.read_state != ReadState::Authorized {
            return Err(Error::Unauthorized);
        }
        self.registry.borrow().live(self.now()).map_err(map)?;
        Ok(())
    }
    fn check_current(&self) -> Result<()> {
        self.store.check()?;
        if self.recovery_only {
            return Err(Error::RecoveryOnly);
        }
        if self.authority != AuthorityState::Current || self.fault == Fault::Deny {
            return Err(Error::Unauthorized);
        }
        self.registry.borrow().live(self.now()).map_err(map)?;
        Ok(())
    }
    fn verify_control(&self, s: &SignedControl, fresh: bool) -> Result<()> {
        s.validate()?;
        let c = &s.message.context;
        let r = self.registry.borrow();
        let w = r
            .workers
            .get(&self.fixture.inventory.worker)
            .ok_or(Error::Unauthorized)?;
        if c.host != self.fixture.inventory.host
            || c.grid != r.grid
            || c.authority_epoch != r.authority_epoch
            || !w
                .scopes
                .0
                .iter()
                .any(|scope| scope.matches(c).unwrap_or(false))
        {
            return Err(Error::Unauthorized);
        }
        r.control_keys
            .get(&(c.issuer, c.key))
            .ok_or(Error::Unauthorized)?
            .verify(
                c.algorithm,
                &control_signing_bytes(&s.message)?,
                &s.signature.0 .0,
            )
            .map_err(map)?;
        if fresh {
            c.validity.live(self.now(), 0)?;
        }
        Ok(())
    }
    fn verify_pair(&self, h: &InvocationHistory) -> Result<()> {
        self.registry
            .borrow()
            .pair(&h.task, &h.grant, &h.admission, self.now())
            .map_err(map)?;
        Ok(())
    }
    fn check_provider(&self, h: &Hold) -> Result<()> {
        let r = self.registry.borrow();
        let w = r
            .workers
            .get(&h.placement.worker)
            .ok_or(Error::Unauthorized)?;
        if h.placement.host != self.fixture.inventory.host
            || h.placement.worker != self.fixture.inventory.worker
            || digest(&w.provider_policy)? != h.placement.node_policy_digest
            || w.provider_policy.generation != h.placement.node_policy_rev
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn same_original(a: &InvocationHistory, b: &InvocationHistory) -> bool {
        a.task == b.task
            && a.grant == b.grant
            && a.admission == b.admission
            && a.hold == b.hold
            && a.confirm_request == b.confirm_request
            && a.confirmation == b.confirmation
    }
    fn check_confirmation_original(
        stored: &InvocationHistory,
        incoming: &InvocationHistory,
    ) -> Result<()> {
        if stored.task != incoming.task
            || stored.grant != incoming.grant
            || stored.admission != incoming.admission
            || stored.hold != incoming.hold
            || stored.confirm_request != incoming.confirm_request
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn snapshot(&self) -> NodeSnapshot {
        let mut s = self.fixture.snapshot.clone();
        s.custody_rev = self.store.revision;
        for row in self.store.rows.iter().filter(|r| r.charged()) {
            add_charge(
                &mut s,
                &row.history.hold,
                match row.state {
                    State::Confirmed => ChargeState::Confirmed,
                    State::Barrier => ChargeState::Intent,
                    State::Running => ChargeState::Running,
                    State::CancelRequested => ChargeState::CancelRequested,
                    State::Stopped => ChargeState::StoppedAwaitReceipt,
                    _ => ChargeState::Unknown,
                },
            );
        }
        s.charges_digest = digest(&s.charges).unwrap();
        s.remaining = remaining(&self.fixture.inventory.topology, &s.budget, &s.charges)
            .unwrap()
            .pools;
        s
    }
    fn check_start(&self, h: &InvocationHistory) -> Result<()> {
        h.validate()?;
        let r = self.store.row(&h.correlation()?)?;
        if !Self::same_original(&r.history, h) {
            return Err(Error::Correlation);
        }
        if r.history.intent.is_some()
            && (r.history.intent != h.intent || r.history.start != h.start)
        {
            return Err(Error::Conflict);
        }
        self.verify_control(&h.confirm_request, false)?;
        self.verify_control(
            &h.confirmation.as_ref().ok_or(Error::Missing)?.response,
            false,
        )?;
        self.verify_control(h.start.as_ref().ok_or(Error::Missing)?, false)?;
        if r.history.barrier.is_some() {
            // Independent historical status in this synthetic enrolled Node.
            self.check_read()?;
            return Ok(());
        }
        self.check_current()?;
        self.verify_pair(h)?;
        self.check_provider(&h.hold)?;
        if r.state != State::Confirmed || self.fault == Fault::WrongReport {
            return Err(Error::Unauthorized);
        }
        let original = h.start_records()?;
        original.intent.live_start(self.now())?;
        self.verify_control(original.start_command, true)?;
        Ok(())
    }
    fn verify_recovery(&self, h: &InvocationHistory, b: &SignedRecoveryBinding) -> Result<()> {
        self.check_read()?;
        b.validate()?;
        let r = self.registry.borrow();
        let p = r.policy(&h.hold.key.domain).map_err(map)?;
        let c = &b.body.context;
        r.keys
            .get(&(c.issuer, c.key))
            .ok_or(Error::Unauthorized)?
            .verify(c.algorithm, &encode(&b.body)?, &b.signature.0 .0)
            .map_err(map)?;
        let conf = h
            .confirmation
            .as_ref()
            .and_then(|c| match &c.response.message.body {
                ControlBody::NodeConfirmation(c)
                    if c.outcome == ConfirmationOutcomeKind::Confirmed =>
                {
                    Some(c)
                }
                _ => None,
            });
        let start = h.intent.as_ref().map(|_| h.start_records()).transpose()?;
        b.body.bind(
            &h.hold,
            conf,
            h.intent.as_ref(),
            h.barrier.as_ref(),
            start.as_ref(),
            p,
            self.now(),
        )?;
        if c.validity.expires_ms > r.live(self.now()).map_err(map)? {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn prove(
        &self,
        h: &InvocationHistory,
        recovery: Option<&SignedRecoveryBinding>,
    ) -> Result<ReleaseProof> {
        let r = self.store.row(&h.correlation()?)?;
        if !Self::same_original(&r.history, h)
            || r.history.intent != h.intent
            || r.history.barrier != h.barrier
        {
            return Err(Error::Correlation);
        }
        let c = h.confirmation.as_ref().ok_or(Error::Missing)?;
        let ControlBody::NodeConfirmation(c) = &c.response.message.body else {
            return Err(Error::Correlation);
        };
        let positive = c.outcome == ConfirmationOutcomeKind::Confirmed;
        let cd = positive.then(|| digest(c)).transpose()?;
        let id = h.intent.as_ref().map(digest).transpose()?;
        let bd = h.barrier.as_ref().map(digest).transpose()?;
        let now = self.now();
        let rev = self.store.revision + 1;
        let corr = h.correlation()?;
        let body = match self.stop_evidence {
            StopEvidence::Missing => return Err(Error::Uncertain),
            StopEvidence::Stopped if r.accepted.is_some() && recovery.is_some() => {
                ControlBody::Reconciliation(Reconciliation {
                    correlation: corr,
                    confirmation_digest: cd.ok_or(Error::Correlation)?,
                    intent_digest: id,
                    start_evidence_digest: bd,
                    recovery_binding_digest: digest(recovery.unwrap())?,
                    recovery_commitment: h.hold.recovery_commitment,
                    evidence: EvidenceKind::RecoveredStopped,
                    evidence_digest: d(94),
                    stopped_custody_rev: rev,
                    stopped_ms: now,
                })
            }
            StopEvidence::Stopped if r.accepted.is_some() => {
                ControlBody::TerminalAck(TerminalAck {
                    correlation: corr,
                    confirmation_digest: cd.ok_or(Error::Correlation)?,
                    intent_digest: id.ok_or(Error::Correlation)?,
                    start_evidence_digest: bd,
                    terminal: TerminalState::Completed,
                    evidence: EvidenceKind::OriginalProcessStopped,
                    evidence_digest: d(94),
                    result: Some(d(96)),
                    stopped_custody_rev: rev,
                    stopped_ms: now,
                })
            }
            StopEvidence::NeverEffected if r.accepted.is_none() && bd.is_some() => {
                ControlBody::NoDispatchProof(NoDispatchProof {
                    correlation: corr,
                    confirmation_digest: cd,
                    rejection_digest: None,
                    intent_digest: id,
                    start_evidence_digest: bd,
                    evidence: EvidenceKind::NeverEffected,
                    evidence_digest: d(94),
                    stopped_custody_rev: rev,
                    stopped_ms: now,
                })
            }
            StopEvidence::NeverEnqueued if r.accepted.is_none() && bd.is_none() => {
                ControlBody::NoDispatchProof(NoDispatchProof {
                    correlation: corr,
                    confirmation_digest: cd,
                    rejection_digest: (!positive).then(|| digest(c)).transpose()?,
                    intent_digest: id,
                    start_evidence_digest: None,
                    evidence: EvidenceKind::NeverEnqueued,
                    evidence_digest: d(94),
                    stopped_custody_rev: rev,
                    stopped_ms: now,
                })
            }
            _ => return Err(Error::Uncertain),
        };
        let s = control(body, h.hold.placement.host, now, now + 200);
        Ok(match s.message.body {
            ControlBody::TerminalAck(_) => ReleaseProof::Ack(s),
            ControlBody::Reconciliation(_) => ReleaseProof::Recovery(s),
            _ => ReleaseProof::NeverDispatched(s),
        })
    }
    // Synthetic watchdog only; production cap/continuity belongs to Node.
    pub fn tick(&mut self, c: &LeaseCorrelation) -> Result<()> {
        let mut row = self.store.row(c)?.clone();
        if row.state != State::Running {
            return Ok(());
        }
        let b = row.history.barrier.as_ref().ok_or(Error::Corrupt)?;
        let ControlBody::ExecutionBarrier(b) = &b.message.body else {
            return Err(Error::Corrupt);
        };
        let lost = self.authority == AuthorityState::Offline
            && row.history.task.requirement.policy.continuation
                == ContinuationMode::StopOnAuthorityLoss;
        if self.authority == AuthorityState::Revoked
            || lost
            || b.runtime_deadline_ms.is_some_and(|x| self.now() >= x)
            || row.cap_mono.is_some_and(|x| self.mono() >= x)
        {
            row.state = State::CancelRequested;
            self.store.update(row)?;
            self.cancellations += 1;
        }
        Ok(())
    }
}
impl NodeCustody for Node {
    type Error = Error;
    type VerifiedOwner = VOwner;
    type VerifiedAdmission = VAdmission;
    type VerifiedControl = VControl;
    type VerifiedRecovery = VRecovery;
    type VerifiedRelease = VRelease;
    type InvocationPermit = Permit;

    fn confirm(
        &mut self,
        hold: &Hold,
        request: &VControl,
        owner: &VOwner,
        admission: &VAdmission,
        inputs: &BindingInputs<'_>,
        evidence: &PlacementEvidence<'_>,
    ) -> Result<SignedControl> {
        self.check_current()?;
        let h = InvocationHistory {
            task: inputs.request.clone(),
            grant: owner.0.clone(),
            admission: admission.0.clone(),
            hold: hold.clone(),
            confirm_request: request.signed.clone(),
            confirmation: None,
            intent: None,
            start: None,
            barrier: None,
            settlement_binding: None,
        };
        h.validate()?;
        self.verify_pair(&h)?;
        self.verify_control(&request.signed, true)?;
        self.check_provider(hold)?;
        admission.0.body.bind(inputs, self.now())?;
        evidence.bind(inputs)?;
        let c = h.correlation()?;
        match self.store.row(&c) {
            Ok(r) => {
                Self::check_confirmation_original(&r.history, &h)?;
                return Ok(r
                    .history
                    .confirmation
                    .as_ref()
                    .ok_or(Error::Uncertain)?
                    .response
                    .clone());
            }
            Err(Error::Missing) => {}
            Err(e) => return Err(e),
        }
        self.store.check_new(hold)?;
        let s = self.snapshot();
        if s.custody_rev != hold.placement.expected_custody_rev
            || s.charges != inputs.snapshot.charges
            || s.topology_digest != hold.placement.topology_digest
        {
            return Err(Error::Stale);
        }
        let mut with_new = s.clone();
        add_charge(&mut with_new, hold, ChargeState::Confirmed);
        let rem = remaining(
            &self.fixture.inventory.topology,
            &with_new.budget,
            &with_new.charges,
        )?;
        if rem
            .pools
            .0
            .iter()
            .flat_map(|p| &p.axes.0)
            .any(|a| !matches!(a.status, RemainingStatus::Known { .. }))
        {
            return Err(Error::Busy);
        }
        let ControlBody::ConfirmRequest(req) = &request.signed.message.body else {
            return Err(Error::Correlation);
        };
        req.live(self.now())?;
        let response = control(
            ControlBody::NodeConfirmation(NodeConfirmation {
                correlation: c,
                request_digest: digest(req)?,
                previous_custody_rev: self.store.revision,
                committed_custody_rev: self.store.revision + 1,
                outcome: ConfirmationOutcomeKind::Confirmed,
                committed_ms: self.now(),
                evidence_digest: d(67),
                recovery_fence_digest: None,
            }),
            hold.placement.host,
            self.now(),
            self.now() + 500,
        );
        let mut history = h;
        history.confirmation = Some(HistoricalConfirmation {
            response: response.clone(),
            fence: None,
        });
        self.store.update(Row {
            history,
            state: State::Confirmed,
            proof: None,
            receipt: None,
            accepted: None,
            cap_mono: None,
        })?;
        if self.fault == Fault::LostConfirmation {
            return Err(Error::Uncertain);
        }
        Ok(response)
    }
    fn fence_never_confirmed(
        &mut self,
        hold: &Hold,
        original_request: &VControl,
        recovery: &VRecovery,
        fence: &VControl,
    ) -> Result<SignedControl> {
        self.check_read()?;
        let mut h = original_request.history.clone().ok_or(Error::Correlation)?;
        if h.hold != *hold || h.confirm_request != original_request.signed {
            return Err(Error::Correlation);
        }
        if hold.placement.worker != self.fixture.inventory.worker
            || hold.placement.host != self.fixture.inventory.host
            || hold.placement.grid != self.registry.borrow().grid
            || hold.placement.authority_epoch != self.registry.borrow().authority_epoch
        {
            return Err(Error::Correlation);
        }
        self.verify_recovery(&h, &recovery.0)?;
        self.verify_control(&fence.signed, true)?;
        match self.store.row(&h.correlation()?) {
            Ok(row) => {
                Self::check_confirmation_original(&row.history, &h)?;
                return Ok(row
                    .history
                    .confirmation
                    .as_ref()
                    .ok_or(Error::Uncertain)?
                    .response
                    .clone());
            }
            Err(Error::Missing) => {}
            Err(e) => return Err(e),
        }
        self.store.check_new(hold)?;
        let ControlBody::ConfirmRequest(req) = &original_request.signed.message.body else {
            return Err(Error::Correlation);
        };
        let ControlBody::RecoveryFenceRequest(f) = &fence.signed.message.body else {
            return Err(Error::Correlation);
        };
        let response = control(
            ControlBody::NodeConfirmation(NodeConfirmation {
                correlation: h.correlation()?,
                request_digest: digest(req)?,
                previous_custody_rev: self.store.revision,
                committed_custody_rev: self.store.revision + 1,
                outcome: ConfirmationOutcomeKind::NeverConfirmed,
                committed_ms: self.now(),
                evidence_digest: d(81),
                recovery_fence_digest: Some(digest(f)?),
            }),
            hold.placement.host,
            self.now(),
            self.now() + 200,
        );
        h.confirmation = Some(HistoricalConfirmation {
            response: response.clone(),
            fence: Some((fence.signed.clone(), recovery.0.clone())),
        });
        self.store.update(Row {
            history: h,
            state: State::Rejected,
            proof: None,
            receipt: None,
            accepted: None,
            cap_mono: None,
        })?;
        Ok(response)
    }
    fn claim_invocation(
        &mut self,
        k: &WorkerInvocationKey,
        hold: &Hold,
        confirmation: &VControl,
        intent: &DispatchIntent,
        start: &VControl,
        owner: &VOwner,
        admission: &VAdmission,
    ) -> Result<InvocationOutcome<Permit>> {
        self.claims += 1;
        let mut row = self.store.row(&LeaseCorrelation::from_hold(hold)?)?.clone();
        if WorkerInvocationKey::from_hold(hold)? != *k
            || row.history.grant != owner.0
            || row.history.admission != admission.0
            || row.history.confirmation.as_ref().map(|x| &x.response) != Some(&confirmation.signed)
        {
            return Ok(InvocationOutcome::Conflict);
        }
        if row.history.intent.is_some()
            && (row.history.intent.as_ref() != Some(intent)
                || row.history.start.as_ref() != Some(&start.signed))
        {
            return Ok(InvocationOutcome::Conflict);
        }
        let mut h = row.history.clone();
        h.intent = Some(intent.clone());
        h.start = Some(start.signed.clone());
        self.check_start(&h)?;
        if row.history.barrier.is_some() {
            return Ok(InvocationOutcome::Existing);
        }
        self.check_current()?;
        let utc = self.now();
        let mono = self.mono();
        let utc_end = intent
            .dispatch_deadline_ms
            .min(start.signed.message.context.validity.expires_ms);
        let mono_end = mono
            .checked_add(utc_end.checked_sub(utc).ok_or(Error::Stale)?)
            .ok_or(Error::Limit)?;
        let mut b = barrier_for(&h.task, intent, &start.signed, utc);
        if let ControlBody::ExecutionBarrier(body) = &mut b.message.body {
            body.barrier_custody_rev = self.store.revision + 1;
        }
        b = super::signed(b.message, 25);
        h.barrier = Some(b.clone());
        row.history = h;
        row.state = State::Barrier;
        row.cap_mono = intent
            .max_execution_ms
            .map(|cap| mono.checked_add(cap).ok_or(Error::Limit))
            .transpose()?;
        self.store.update(row)?;
        let mut returned = b.clone();
        if self.fault == Fault::WrongBarrier {
            if let ControlBody::ExecutionBarrier(body) = &mut returned.message.body {
                body.start_command_digest = d(99);
            }
            returned = super::signed(returned.message, 25);
        }
        Ok(InvocationOutcome::New {
            barrier: returned,
            permit: Permit {
                correlation: intent.correlation.clone(),
                barrier: b,
                utc,
                mono,
                utc_end,
                mono_end,
            },
        })
    }
    fn recover_barrier(&self, hold: &Hold, _: &VRecovery) -> Result<Option<SignedControl>> {
        self.check_read()?;
        Ok(self
            .store
            .row(&LeaseCorrelation::from_hold(hold)?)?
            .history
            .barrier
            .clone())
    }
    fn cancel(&mut self, command: &VControl) -> Result<()> {
        self.verify_control(&command.signed, true)?;
        let ControlBody::CancelCommand(c) = &command.signed.message.body else {
            return Err(Error::Correlation);
        };
        let mut row = self.store.row(&c.correlation)?.clone();
        if matches!(
            row.state,
            State::Settled | State::Stopped | State::Rejected | State::CancelRequested
        ) {
            return Ok(());
        }
        let conf = row
            .history
            .confirmation
            .as_ref()
            .and_then(|c| match &c.response.message.body {
                ControlBody::NodeConfirmation(c)
                    if c.outcome == ConfirmationOutcomeKind::Confirmed =>
                {
                    Some(c)
                }
                _ => None,
            });
        if let Some(intent) = &row.history.intent {
            c.bind(&row.history.hold, conf, Some(intent))?;
        } else if c.confirmation_digest != conf.map(digest).transpose()? {
            return Err(Error::Correlation);
        }
        row.state = State::CancelRequested;
        self.store.update(row)?;
        self.cancellations += 1;
        Ok(())
    }
    fn quarantine(&mut self, c: &LeaseCorrelation) -> Result<()> {
        let mut row = self.store.row(c)?.clone();
        if matches!(row.state, State::Settled | State::Stopped | State::Rejected) {
            return Ok(());
        }
        row.state = State::Unknown;
        self.store.update(row)
    }
    fn record_stop(&mut self, p: &VRelease) -> Result<()> {
        let mut row = self.store.row(&p.history.correlation()?)?.clone();
        if row.proof.as_ref().is_some_and(|x| x != &p.proof) {
            return Err(Error::Conflict);
        }
        if row.proof.as_ref() == Some(&p.proof) {
            return Ok(());
        }
        row.history.settlement_binding = p.history.settlement_binding.clone();
        row.proof = Some(p.proof.clone());
        row.state = State::Stopped;
        self.store.update(row)
    }
    fn settle(&mut self, p: &VRelease, s: &VControl) -> Result<()> {
        let mut row = self.store.row(&p.history.correlation()?)?.clone();
        if row.proof.as_ref() != Some(&p.proof) {
            return Err(Error::Correlation);
        }
        row.history.validate_settlement(&p.proof, &s.signed)?;
        if let Some(old) = &row.receipt {
            return if old == &s.signed {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        row.receipt = Some(s.signed.clone());
        row.state = State::Settled;
        self.store.update(row)?;
        self.settlements += 1;
        Ok(())
    }
}
impl InvocationGate for Node {
    type Permit = Permit;
    type Error = Error;
    fn invoke_once(&mut self, p: Permit) -> Result<()> {
        let mut row = self.store.row(&p.correlation)?.clone();
        assert_eq!(row.state, State::Barrier);
        assert_eq!(row.history.barrier.as_ref(), Some(&p.barrier));
        // The serialized test fixture's durable bytes contain role14 before
        // any marker/child. This is not evidence of general physical custody.
        let disk: Disk = serde_json::from_slice(&self.store.bytes()[32..]).unwrap();
        assert!(disk
            .rows
            .iter()
            .any(|r| r.barrier.as_ref() == Some(&encode(&p.barrier).unwrap())));
        // Independent synthetic current-hold observation, not an edit to the
        // durable original. Inject a different hold after the barrier fsync.
        let mut observed_hold = row.history.hold.clone();
        match self.fault {
            Fault::RevokedAfterBarrier => self.authority = AuthorityState::Revoked,
            Fault::OwnerChangedAfterBarrier => {
                self.registry.borrow_mut().owners[0].session = d(99);
            }
            Fault::HoldChangedAfterBarrier => observed_hold.recovery_commitment = d(99),
            Fault::UnavailableAfterBarrier => self.authority = AuthorityState::Offline,
            Fault::UtcAfterBarrier => self.clock.0.set(p.utc_end),
            Fault::MonoAfterBarrier => self.clock.1.set(p.mono_end),
            Fault::ClockRollback => self.clock.0.set(p.utc - 1),
            _ => {}
        }
        self.check_current()?;
        self.verify_pair(&row.history)?;
        if LeaseCorrelation::from_hold(&observed_hold)? != p.correlation {
            return Err(Error::Correlation);
        }
        self.check_provider(&row.history.hold)?;
        let ControlBody::ExecutionBarrier(b) = &p.barrier.message.body else {
            return Err(Error::Correlation);
        };
        if self.now() < p.utc
            || self.mono() < p.mono
            || self.now() >= p.utc_end
            || self.mono() >= p.mono_end
            || b.runtime_deadline_ms.is_some_and(|d| self.now() >= d)
            || row.cap_mono.is_some_and(|d| self.mono() >= d)
        {
            return Err(Error::Stale);
        }
        if self.data.is_some() {
            return self.first_effect_read(p, &row.history);
        }
        self.effects += 1;
        if self.launch_child {
            self.child = Some(std::process::Command::new("/usr/bin/true").spawn()?);
        }
        if self.fault == Fault::CrashAfterEffect {
            let mut f = File::create(self.store.dir().join("effect-marker"))?;
            f.write_all(b"one")?;
            f.sync_all()?;
            std::process::exit(73);
        }
        if self.fault == Fault::FailAfterEffect {
            self.store.poisoned = true;
            return Err(Error::Uncertain);
        }
        row.state = State::Running;
        row.accepted = Some(self.now());
        self.store.update(row)?;
        if self.fault == Fault::LostEffectResponse {
            return Err(Error::Uncertain);
        }
        Ok(())
    }
}
impl NodeIntegration for Node {
    fn authenticate_confirmation(
        &mut self,
        a: &ConfirmationAssignment<'_>,
    ) -> Result<VerifiedConfirmation<Self>> {
        self.check_current()?;
        self.registry
            .borrow()
            .pair(a.inputs.request, a.grant, a.admission, self.now())
            .map_err(map)?;
        self.verify_control(a.request, true)?;
        for s in [
            a.evidence.challenge,
            a.evidence.report,
            a.evidence.authorization,
            a.evidence.observation,
        ] {
            self.verify_control(s, false)?;
        }
        Ok(VerifiedConfirmation {
            owner: VOwner(a.grant.clone()),
            admission: VAdmission(a.admission.clone()),
            request: VControl {
                signed: a.request.clone(),
                history: None,
            },
        })
    }
    fn authenticate_start(&mut self, h: &InvocationHistory) -> Result<VerifiedStart<Self>> {
        self.check_start(h)?;
        Ok(VerifiedStart {
            owner: VOwner(h.grant.clone()),
            admission: VAdmission(h.admission.clone()),
            confirmation: VControl {
                signed: h
                    .confirmation
                    .as_ref()
                    .ok_or(Error::Missing)?
                    .response
                    .clone(),
                history: None,
            },
            start: VControl {
                signed: h.start.as_ref().ok_or(Error::Missing)?.clone(),
                history: None,
            },
        })
    }
    fn authenticate_fence(
        &mut self,
        h: &InvocationHistory,
        b: &SignedRecoveryBinding,
        f: &SignedControl,
    ) -> Result<VerifiedFence<Self>> {
        self.verify_recovery(h, b)?;
        self.verify_control(&h.confirm_request, false)?;
        self.verify_control(f, true)?;
        let ControlBody::ConfirmRequest(req) = &h.confirm_request.message.body else {
            return Err(Error::Correlation);
        };
        let ControlBody::RecoveryFenceRequest(fb) = &f.message.body else {
            return Err(Error::Correlation);
        };
        fb.bind(
            &h.hold,
            &h.admission.body,
            req,
            b,
            self.registry
                .borrow()
                .policy(&h.hold.key.domain)
                .map_err(map)?,
            self.now(),
        )?;
        Ok(VerifiedFence {
            original: VControl {
                signed: h.confirm_request.clone(),
                history: Some(h.clone()),
            },
            recovery: VRecovery(b.clone()),
            fence: VControl {
                signed: f.clone(),
                history: None,
            },
        })
    }
    fn authenticate_recovery(
        &mut self,
        h: &InvocationHistory,
        b: &SignedRecoveryBinding,
    ) -> Result<VRecovery> {
        self.verify_recovery(h, b)?;
        let actual = self.store.row(&h.correlation()?)?;
        if !Self::same_original(&actual.history, h)
            || actual.history.intent != h.intent
            || actual.history.start != h.start
        {
            return Err(Error::Correlation);
        }
        Ok(VRecovery(b.clone()))
    }
    fn authenticate_cancel(&mut self, c: &SignedControl) -> Result<VControl> {
        self.check_read()?;
        self.verify_control(c, true)?;
        Ok(VControl {
            signed: c.clone(),
            history: None,
        })
    }
    fn authenticate_stop(&mut self, h: &InvocationHistory, p: &ReleaseProof) -> Result<VRelease> {
        self.check_read()?;
        h.validate_proof(p)?;
        self.verify_control(p.signed(), true)?;
        let actual = self.store.row(&h.correlation()?)?;
        if !Self::same_original(&actual.history, h)
            || actual.history.intent != h.intent
            || actual.history.barrier != h.barrier
        {
            return Err(Error::Correlation);
        }
        let (kind, _) = p.evidence()?;
        match (self.stop_evidence, kind) {
            (
                StopEvidence::Stopped,
                EvidenceKind::OriginalProcessStopped | EvidenceKind::RecoveredStopped,
            ) if actual.accepted.is_some() => {}
            (StopEvidence::NeverEffected, EvidenceKind::NeverEffected)
                if actual.accepted.is_none() => {}
            (StopEvidence::NeverEnqueued, EvidenceKind::NeverEnqueued)
                if actual.accepted.is_none() => {}
            _ => return Err(Error::Uncertain),
        }
        if let Some(b) = &h.settlement_binding {
            self.verify_recovery(h, b)?;
        }
        Ok(VRelease {
            history: h.clone(),
            proof: p.clone(),
        })
    }
    fn read_history(&mut self, c: &LeaseCorrelation) -> Result<InvocationHistory> {
        self.check_read()?;
        Ok(self.store.row(c)?.history.clone())
    }
    fn authenticate_settlement(
        &mut self,
        h: &InvocationHistory,
        e: &SettlementEvidence,
    ) -> Result<VerifiedSettlement<Self>> {
        self.check_read()?;
        let actual = self.store.row(&h.correlation()?)?;
        if actual.history != *h || actual.proof.as_ref() != Some(&e.proof) {
            return Err(Error::Correlation);
        }
        h.validate_settlement(&e.proof, &e.receipt)?;
        self.verify_control(e.proof.signed(), false)?;
        self.verify_control(&e.receipt, false)?;
        Ok(VerifiedSettlement {
            proof: VRelease {
                history: h.clone(),
                proof: e.proof.clone(),
            },
            receipt: VControl {
                signed: e.receipt.clone(),
                history: None,
            },
        })
    }
}
