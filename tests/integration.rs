//! Real pinned Grid, synthetic domains, keys, trusted host view and transport.
//! No claim of remote authorization, physical attestation or production gate.
use ed25519_dalek::{Signer, SigningKey};
use loxi_orchestrator as grid;
use loxi_worker_sdk::{core::*, *};
use loxi_worker_sdk::{Error, Result};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command},
    rc::Rc,
};
const NOW: u64 = 10_000;
const GRID: ServiceId = ServiceId([91; 16]);
const HOST: HostId = HostId([92; 16]);
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn name(n: u8) -> Name {
    Name::new(if n == 1 { "domain-one" } else { "domain-two" }).unwrap()
}
fn q(n: u8, s: &str) -> QualifiedId {
    QualifiedId {
        domain: name(n),
        name: Name::new(s).unwrap(),
        version: 1,
    }
}
fn wid(n: u8) -> WorkerId {
    WorkerId([n + 10; 16])
}
fn owner(n: u8) -> Owner {
    Owner {
        authority: AuthorityId([n; 16]),
        kind: OwnerKind::Client,
        subject: OwnerId([n + 20; 16]),
    }
}
fn window() -> Validity {
    Validity {
        issued_ms: 9_000,
        expires_ms: 40_000,
    }
}
fn context(n: u8, purpose: Purpose) -> CredentialContext {
    CredentialContext {
        domain: name(n),
        issuer: owner(n).authority,
        key: KeyId([n; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        audience: Audience::Grid,
        audience_id: GRID,
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
fn sign<T: Canonical>(n: u8, body: &T) -> Signature {
    Signature(List(
        key(n).sign(&encode(body).unwrap()).to_bytes().to_vec(),
    ))
}
fn execution() -> ExecutionPolicy {
    ExecutionPolicy {
        retry: RetryPolicy::Never,
        payment: PaymentPolicy::FreeOnly,
        max_runtime_ms: 500,
    }
}
fn policy(n: u8) -> DomainPolicy {
    let scopes = [Purpose::OwnerGrant, Purpose::Admission, Purpose::Recovery]
        .into_iter()
        .map(|purpose| {
            let c = context(n, purpose);
            KeyScope {
                issuer: c.issuer,
                key: c.key,
                algorithm: c.algorithm,
                audience: c.audience,
                audience_id: c.audience_id,
                purpose,
            }
        })
        .collect();
    DomainPolicy {
        domain: name(n),
        authority: owner(n).authority,
        generation: 1,
        operations: List(vec![q(n, "run")]),
        profile_schemas: List(vec![q(n, "profile")]),
        capabilities: List(vec![q(n, "run")]),
        payload_schemas: List(vec![q(n, "payload")]),
        keys: List(scopes),
        execution: execution(),
        freshness: FreshnessPolicy {
            report_ttl_ms: 5000,
            heartbeat_ttl_ms: 1000,
            issuance_skew_ms: 0,
        },
    }
}
fn profile(n: u8) -> ProfileIdentity {
    ProfileIdentity {
        schema: q(n, "profile"),
        artifact: d(n + 30),
        descriptor: d(n + 40),
        capabilities: List(vec![q(n, "run")]),
    }
}
fn amount() -> ResourceAmount {
    ResourceAmount {
        kind: ResourceKind::Cpu,
        unit: Unit::Millicores,
        amount: 1000,
    }
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        minimum: List(vec![amount()]),
    }
}
fn task(n: u8, id: u8) -> TaskRequest {
    TaskRequest {
        key: IdempotencyKey {
            domain: name(n),
            owner: owner(n),
            request: RequestId([id; 16]),
        },
        requirement: Requirement {
            operation: q(n, "run"),
            profile: profile(n).reference().unwrap(),
            required: List(vec![q(n, "run")]),
            affinities: List(vec![]),
            resources: bounds(),
            inputs: List(vec![]),
            parameters: None,
            window: window(),
            policy: execution(),
        },
    }
}
fn worker(n: u8) -> grid::WorkerPolicy {
    let slice = ResourceSlice {
        host: HOST,
        resource: ResourceId([n + 50; 16]),
        quantity: amount(),
        atoms: List(vec![ResourceId([93; 16])]),
    };
    let claim = ResourceClaim {
        slices: List(vec![slice]),
    };
    grid::WorkerPolicy {
        inventory: ResourceInventory {
            issuer: AuthorityId([94; 16]),
            worker: wid(n),
            host: HOST,
            generation: 1,
            validity: window(),
            slices: List(claim.slices.0.clone()),
        },
        claims: vec![claim],
        domains: BTreeSet::from([name(n)]),
        profiles: BTreeSet::from([profile(n).reference().unwrap().identity]),
        worker_key: key(n + 10).verifying_key(),
    }
}
fn registry() -> grid::Registry {
    let mut r = grid::Registry {
        grid: GRID,
        revision: 1,
        confirmed_through_ms: NOW,
        revocation: RevocationFreshness {
            max_staleness_ms: 10000,
        },
        policies: BTreeMap::new(),
        keys: BTreeMap::new(),
        owners: vec![],
        profiles: BTreeMap::new(),
        workers: BTreeMap::new(),
        supervisors: BTreeMap::new(),
    };
    for n in [1, 2] {
        let p = profile(n);
        let reference = p.reference().unwrap();
        r.policies.insert(name(n), policy(n));
        r.keys.insert(
            (owner(n).authority, KeyId([n; 16])),
            grid::PublicKey::Ed25519(key(n).verifying_key()),
        );
        r.owners.push(grid::OwnerSession {
            owner: owner(n),
            session: d(n + 60),
            expires_ms: 50_000,
        });
        r.profiles.insert(
            reference.identity,
            grid::ProfileOffer {
                profile: p.clone(),
                offer: Offer {
                    profile: reference,
                    capabilities: p.capabilities,
                    resources: bounds(),
                    validity: window(),
                    policy_generation: 1,
                },
            },
        );
        r.workers.insert(wid(n), worker(n));
        r.supervisors.insert(wid(n), key(n + 40).verifying_key());
    }
    r
}
#[derive(Clone)]
struct Clock;
impl grid::Clock for Clock {
    fn now_ms(&self) -> grid::Result<u64> {
        Ok(NOW)
    }
    fn monotonic_ms(&self) -> grid::Result<u64> {
        Ok(0)
    }
}
type SharedGrid = Rc<RefCell<grid::Grid<Clock>>>;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state");
        std::fs::create_dir_all(&root).unwrap();
        let mut r = [0; 16];
        getrandom::getrandom(&mut r).unwrap();
        let p = root.join(r.iter().map(|x| format!("{x:02x}")).collect::<String>());
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct FixtureCustody;
impl Custody for FixtureCustody {
    fn provision_virgin(&mut self, _: &Path, h: HostId, g: ServiceId) -> Result<()> {
        if h != HOST || g != GRID {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn attach_existing(&mut self, p: &Path, h: HostId, g: ServiceId) -> Result<()> {
        self.provision_virgin(p, h, g)
    }
}
struct Channel {
    grid: SharedGrid,
    registrations: BTreeMap<WorkerId, Registration>,
    handles: BTreeMap<WorkerId, grid::SessionHandle>,
}
impl RegistrationChannel for Channel {
    fn register(
        &mut self,
        i: &ResourceInventory,
        a: &WorkerAnnouncement,
    ) -> Result<(Registration, u64)> {
        let n = if a.worker == wid(1) { 1 } else { 2 };
        assert_eq!(*i, worker(n).inventory);
        let mut g = self.grid.borrow_mut();
        let challenge = g.challenge(a.worker).map_err(|_| Error::Unauthorized)?;
        let sig = key(n + 10)
            .sign(&grid::registration_message(&challenge, a).unwrap())
            .to_bytes();
        let handle = g
            .register(&challenge, a.clone(), &sig)
            .map_err(|_| Error::Unauthorized)?;
        // Grid has no observation query. This is the known controlled clock
        // and exact registration fixture, never a production reconstruction.
        let observation = GridObservation {
            worker: a.worker,
            epoch: a.epoch,
            report: a.report,
            connection: handle.connection(),
            grid: GRID,
            announcement_digest: digest(a)?,
            inventory_digest: digest(i)?,
            authenticated_until_ms: i.validity.expires_ms.min(NOW + MAX_HEARTBEAT_TTL_MS),
            reported_ms: NOW,
            heartbeat_ms: NOW,
            observed_ms: NOW,
            availability: Availability::Idle,
        };
        let r = Registration {
            inventory: i.clone(),
            announcement: a.clone(),
            observation,
        };
        self.registrations.insert(a.worker, r.clone());
        self.handles.insert(a.worker, handle);
        Ok((r, NOW))
    }
}
fn announce(n: u8) -> WorkerAnnouncement {
    let w = worker(n);
    WorkerAnnouncement {
        worker: wid(n),
        epoch: EpochId([n + 15; 16]),
        report: ReportId([n + 16; 16]),
        declared_capabilities: profile(n).capabilities,
        declared_profiles: List(w.profiles.iter().copied().collect()),
        declared_affinities: List(vec![]),
        declared_resources: w.inventory.slices,
    }
}
#[derive(Clone)]
struct Envelope {
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    hold: Hold,
    intent: DispatchIntent,
    secret: [u8; 32],
}
impl Envelope {
    fn as_assignment(&self) -> Assignment<'_> {
        Assignment {
            task: &self.task,
            grant: &self.grant,
            admission: &self.admission,
            hold: &self.hold,
            intent: &self.intent,
        }
    }
    fn correlation(&self) -> LeaseCorrelation {
        LeaseCorrelation::from_hold(&self.hold).unwrap()
    }
    fn persist_fixture(&self, dir: &Path) {
        for (n, b) in [
            ("task", encode(&self.task).unwrap()),
            ("grant", encode(&self.grant).unwrap()),
            ("admission", encode(&self.admission).unwrap()),
            ("hold", encode(&self.hold).unwrap()),
            ("intent", encode(&self.intent).unwrap()),
        ] {
            std::fs::write(dir.join(n), b).unwrap()
        }
    }
    fn from_fixture(dir: &Path) -> Self {
        let bytes = |n: &str| std::fs::read(dir.join(n)).unwrap();
        Self {
            task: decode(&bytes("task")).unwrap(),
            grant: decode(&bytes("grant")).unwrap(),
            admission: decode(&bytes("admission")).unwrap(),
            hold: decode(&bytes("hold")).unwrap(),
            intent: decode(&bytes("intent")).unwrap(),
            secret: [0; 32],
        }
    }
}
#[derive(Default)]
struct Capture(Option<Envelope>);
impl grid::Transport for Capture {
    fn enqueue(&mut self, a: grid::Assignment<'_>) -> std::result::Result<(), ()> {
        assert!(self.0.is_none());
        self.0 = Some(Envelope {
            task: a.task.clone(),
            grant: a.grant.clone(),
            admission: a.admission.clone(),
            hold: a.hold.clone(),
            intent: a.intent.clone(),
            secret: *a.recovery_secret,
        });
        Ok(())
    }
}
struct Harness {
    worker: Worker,
    channel: Channel,
    root: PathBuf,
}
impl Harness {
    fn new(root: &Path) -> Self {
        let grid = Rc::new(RefCell::new(
            grid::Grid::create(&root.join("grid"), registry(), Clock).unwrap(),
        ));
        let mut channel = Channel {
            grid,
            registrations: BTreeMap::new(),
            handles: BTreeMap::new(),
        };
        let mut worker_sdk =
            Worker::create(&root.join("worker"), HOST, GRID, &mut FixtureCustody).unwrap();
        for n in [1, 2] {
            worker_sdk
                .register(&worker(n).inventory, &announce(n), &mut channel)
                .unwrap();
        }
        Self {
            worker: worker_sdk,
            channel,
            root: root.into(),
        }
    }
    fn dispatch(&self, n: u8, id: u8) -> Envelope {
        let t = task(n, id);
        let body = OwnerGrant {
            context: context(n, Purpose::OwnerGrant),
            grant: GrantId([id; 16]),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest().unwrap(),
            session: d(n + 60),
        };
        let grant = SignedOwnerGrant {
            signature: sign(n, &body),
            body,
        };
        let mut g = self.channel.grid.borrow_mut();
        let body = g
            .propose(&t, &grant, context(n, Purpose::Admission))
            .unwrap();
        let admission = SignedAdmission {
            signature: sign(n, &body),
            body,
        };
        let outcome = g.admit(&t, &grant, &admission).unwrap();
        assert!(matches!(outcome, AdmissionOutcome::Held(_)));
        let mut capture = Capture::default();
        g.dispatch_once(&t, &grant, &mut capture).unwrap();
        let e = capture.0.unwrap();
        assert_eq!(
            g.entry(&t, &grant).unwrap().unwrap().state,
            TaskState::Dispatched
        );
        e
    }
    fn gate(&self, e: &Envelope) -> Gate {
        let r = self.channel.registrations[&e.hold.worker].clone();
        let n = if e.hold.worker == wid(1) { 1 } else { 2 };
        Gate {
            registry: registry(),
            n,
            registration: r,
            hold: e.hold.clone(),
            intent: e.intent.clone(),
            calls: 0,
            fault: Fault::None,
            now: NOW,
        }
    }
    fn state(&self) -> Vec<u8> {
        std::fs::read(self.root.join("worker/state.v1")).unwrap()
    }
    fn ack_grid(&self, e: &Envelope, ack: &SignedAck) -> SettlementReceipt {
        let n = if e.hold.worker == wid(1) { 1 } else { 2 };
        let sig = key(n + 40)
            .sign(&grid::control_message(grid::ControlRole::SupervisorAck, GRID, &ack.ack).unwrap())
            .to_bytes();
        self.channel
            .grid
            .borrow_mut()
            .ack(
                &self.channel.handles[&e.hold.worker],
                &ack.ack,
                &ack.signature,
                &sig,
            )
            .unwrap()
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    OwnerChanged,
    RevokedAfterFlush,
    ExpiryAfterFlush,
    MonoElapsedAfterFlush,
    ExpiryAtEdge,
    HoldChangedAfterFlush,
    ClockRollbackAfterFlush,
    UnavailableAfterFlush,
    WrongReport,
}
struct Gate {
    registry: grid::Registry,
    n: u8,
    registration: Registration,
    hold: Hold,
    intent: DispatchIntent,
    calls: usize,
    fault: Fault,
    now: u64,
}
struct FixtureEdgeClock(u64, u64);
impl EdgeClock for FixtureEdgeClock {
    fn sample(&self) -> Result<(u64, u64)> {
        Ok((self.0, self.1))
    }
}
impl LiveGate for Gate {
    fn with_live<T>(
        &mut self,
        a: &Assignment<'_>,
        op: impl FnOnce(LiveView<'_>) -> Result<T>,
    ) -> Result<T> {
        self.calls += 1;
        // Real canonical signatures and exact registry scope. The live hold,
        // intent and source serialization are controlled fixtures: no Grid API
        // yet exists to query them atomically at the worker invocation edge.
        let now = if self.calls >= 2 && self.fault == Fault::ExpiryAfterFlush {
            NOW + 500
        } else if self.calls >= 2 && self.fault == Fault::ClockRollbackAfterFlush {
            NOW - 1
        } else {
            self.now
        };
        if self.calls >= 2
            && matches!(
                self.fault,
                Fault::RevokedAfterFlush | Fault::UnavailableAfterFlush
            )
        {
            return Err(Error::Stale);
        }
        let owner_exp = self
            .registry
            .owner(a.task, a.grant, now)
            .map_err(|_| Error::Unauthorized)?;
        let p = self
            .registry
            .policies
            .get(&a.task.key.domain)
            .ok_or(Error::Unauthorized)?;
        p.permits_credential(&a.admission.body.context)?;
        self.registry
            .keys
            .get(&(
                a.admission.body.context.issuer,
                a.admission.body.context.key,
            ))
            .ok_or(Error::Unauthorized)?
            .verify(
                a.admission.body.context.algorithm,
                &encode(&a.admission.body)?,
                &a.admission.signature.0 .0,
            )
            .map_err(|_| Error::Unauthorized)?;
        let f = &self.registry.profiles[&a.task.requirement.profile.identity];
        let mut current = self.registration.clone();
        current.observation.availability = Availability::Held;
        if self.fault == Fault::WrongReport {
            current.observation.report = ReportId([99; 16])
        }
        let mut hold = self.hold.clone();
        if self.calls >= 2 && self.fault == Fault::HoldChangedAfterFlush {
            hold.slot_state = SlotState::Quarantined
        }
        let mut who = owner(self.n);
        if self.fault == Fault::OwnerChanged {
            who.subject = OwnerId([99; 16])
        }
        let mono = if self.calls >= 2 && self.fault == Fault::MonoElapsedAfterFlush {
            500
        } else {
            now.saturating_sub(NOW)
        };
        let edge = if self.calls >= 2 && self.fault == Fault::ExpiryAtEdge {
            FixtureEdgeClock(NOW + 500, 500)
        } else {
            FixtureEdgeClock(now, mono)
        };
        op(LiveView {
            owner: &who,
            owner_session: d(self.n + 60),
            owner_expires_ms: owner_exp,
            policy: p,
            profile: &f.profile,
            offer: &f.offer,
            registration: &current,
            original_observation: &self.registration.observation,
            active_hold: &hold,
            recorded_intent: &self.intent,
            now_ms: now,
            monotonic_ms: mono,
            edge_clock: &edge,
            confirmed_through_ms: self.registry.confirmed_through_ms,
            revocation: self.registry.revocation,
            runtime_deadline_ms: NOW + 500,
        })
    }
}
#[derive(Default)]
struct Exec {
    starts: usize,
    cancels: usize,
    fail: bool,
    journal: Option<PathBuf>,
}
impl Executor for Exec {
    fn start(&mut self, e: Execution<'_>) -> Result<()> {
        self.starts += 1;
        assert!(e.deadline_ms > NOW);
        assert_eq!(e.task.key, e.correlation.key);
        assert_eq!(e.profile.reference().unwrap(), e.task.requirement.profile);
        if let Some(p) = &self.journal {
            // At the invocation boundary the fsynced claim is already visible.
            let b = std::fs::read(p).unwrap();
            assert!(std::str::from_utf8(&b[32..]).unwrap().contains("Claimed"));
        }
        if self.fail {
            Err(Error::Uncertain)
        } else {
            Ok(())
        }
    }
    fn cancel(&mut self, _: &LeaseCorrelation) -> Result<()> {
        self.cancels += 1;
        Ok(())
    }
}
struct Control(bool);
impl ControlGate for Control {
    fn authorize_cancel(&mut self, _: &LeaseCorrelation) -> Result<()> {
        if self.0 {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
struct Stop {
    n: u8,
    positive: bool,
    c: LeaseCorrelation,
    terminal: TerminalState,
}
impl OriginalStopAuthority for Stop {
    fn stopped(&mut self, c: &LeaseCorrelation) -> Result<TerminalAck> {
        if !self.positive || *c != self.c {
            return Err(Error::Uncertain);
        }
        Ok(TerminalAck {
            correlation: c.clone(),
            terminal: self.terminal,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(95),
            result: if matches!(
                self.terminal,
                TerminalState::Completed | TerminalState::Partial
            ) {
                Some(d(96))
            } else {
                None
            },
        })
    }
    fn sign_ack(&mut self, a: &TerminalAck) -> Result<[u8; 64]> {
        if !self.positive || a.correlation != self.c {
            return Err(Error::Unauthorized);
        }
        Ok(key(self.n + 10)
            .sign(&grid::control_message(grid::ControlRole::WorkerAck, GRID, a).unwrap())
            .to_bytes())
    }
}
struct ReceiptGate {
    proof: ReleaseProof,
    receipt: SettlementReceipt,
    allow: bool,
}
impl SettlementAuthority for ReceiptGate {
    fn authenticate_receipt(
        &mut self,
        h: &Hold,
        p: &ReleaseProof,
        r: &SettlementReceipt,
    ) -> Result<()> {
        if !self.allow || p != &self.proof || r != &self.receipt {
            return Err(Error::Unauthorized);
        }
        p.matches_hold(h)?;
        r.matches_proof(p)?;
        Ok(())
    }
}
#[test]
fn real_grid_two_domains_durable_claim_ack_receipt_and_overlap() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let mut exec = Exec {
        journal: Some(temp.0.join("worker/state.v1")),
        ..Exec::default()
    };
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Started(c.clone())
    );
    assert_eq!(gate.calls, 2);
    assert_eq!(exec.starts, 1);
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Existing
    );
    assert_eq!(exec.starts, 1);
    let mut stop = Stop {
        n: 1,
        positive: false,
        c: c.clone(),
        terminal: TerminalState::Completed,
    };
    assert!(matches!(
        h.worker.terminal_ack(&c, &mut stop),
        Err(Error::Uncertain)
    ));
    assert_eq!(h.worker.status(&c).unwrap().state, InvocationState::Running);
    stop.positive = true;
    let ack = h.worker.terminal_ack(&c, &mut stop).unwrap();
    assert_eq!(
        h.worker.status(&c).unwrap().state,
        InvocationState::AckReady
    );
    assert!(h.worker.status(&c).unwrap().receipt.is_none());
    let receipt = h.ack_grid(&e, &ack);
    assert_eq!(
        loxi_architect_sdk::validate_terminal(&e.hold, &ack.ack, &receipt).unwrap(),
        Some(d(96))
    );
    let proof = ReleaseProof::Ack(ack.ack.clone());
    let mut rg = ReceiptGate {
        proof: proof.clone(),
        receipt: receipt.clone(),
        allow: false,
    };
    assert_eq!(
        h.worker.settle(&proof, &receipt, &mut rg),
        Err(Error::Unauthorized)
    );
    // Grid released after authenticated synthetic stop; worker still lacks
    // its receipt. A new overlapping enqueue is rejected, not queued to retry.
    let second = h.dispatch(2, 1);
    let c2 = second.correlation();
    let mut gate2 = h.gate(&second);
    assert_eq!(
        h.worker
            .invoke(&second.as_assignment(), &mut gate2, &mut exec),
        Err(Error::Busy)
    );
    assert_eq!(exec.starts, 1);
    rg.allow = true;
    assert_eq!(h.worker.settle(&proof, &receipt, &mut rg).unwrap(), receipt);
    assert!(h
        .worker
        .invoke(&second.as_assignment(), &mut gate2, &mut exec)
        .is_err());
    assert_eq!(exec.starts, 1);
    assert_eq!(h.worker.status(&c2), Err(Error::Missing));
    assert_eq!(h.worker.settle(&proof, &receipt, &mut rg).unwrap(), receipt);
}
#[test]
fn two_domains_sequential_after_exact_receipt_late_ack_cannot_release_new_fence() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let mut exec = Exec::default();
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Started(c.clone())
    );
    let mut stop = Stop {
        n: 1,
        positive: true,
        c: c.clone(),
        terminal: TerminalState::Completed,
    };
    let ack = h.worker.terminal_ack(&c, &mut stop).unwrap();
    let receipt = h.ack_grid(&e, &ack);
    let proof = ReleaseProof::Ack(ack.ack.clone());
    let mut rg = ReceiptGate {
        proof: proof.clone(),
        receipt: receipt.clone(),
        allow: true,
    };
    h.worker.settle(&proof, &receipt, &mut rg).unwrap();
    let second = h.dispatch(2, 1);
    let c2 = second.correlation();
    let mut gate2 = h.gate(&second);
    assert_eq!(
        h.worker
            .invoke(&second.as_assignment(), &mut gate2, &mut exec)
            .unwrap(),
        Invocation::Started(c2.clone())
    );
    assert_eq!(exec.starts, 2);
    let late = h.worker.terminal_ack(&c, &mut stop).unwrap();
    assert_eq!(late.ack, ack.ack);
    assert_eq!(h.ack_grid(&e, &late), receipt);
    assert_eq!(h.worker.settle(&proof, &receipt, &mut rg).unwrap(), receipt);
    let mut bad = receipt.clone();
    bad.correlation.fence = c2.fence;
    assert!(h.worker.settle(&proof, &bad, &mut rg).is_err());
    assert_eq!(
        h.worker.status(&c2).unwrap().state,
        InvocationState::Running
    );
}
#[test]
fn adversarial_preinvoke_auth_and_post_flush_revalidation() {
    for fault in [
        Fault::OwnerChanged,
        Fault::WrongReport,
        Fault::RevokedAfterFlush,
        Fault::ExpiryAfterFlush,
        Fault::MonoElapsedAfterFlush,
        Fault::ExpiryAtEdge,
        Fault::HoldChangedAfterFlush,
        Fault::ClockRollbackAfterFlush,
        Fault::UnavailableAfterFlush,
    ] {
        let temp = Temp::new();
        let mut h = Harness::new(&temp.0);
        let e = h.dispatch(1, 1);
        let c = e.correlation();
        let before = h.state();
        let mut gate = h.gate(&e);
        gate.fault = fault;
        let mut exec = Exec::default();
        let outcome = h.worker.invoke(&e.as_assignment(), &mut gate, &mut exec);
        assert_eq!(exec.starts, 0);
        if matches!(fault, Fault::OwnerChanged | Fault::WrongReport) {
            assert!(outcome.is_err());
            assert_eq!(h.state(), before);
        } else {
            assert_eq!(outcome.unwrap(), Invocation::Uncertain(c.clone()));
            assert_eq!(h.worker.status(&c).unwrap().state, InvocationState::Unknown);
            assert!(h.worker.status(&c).unwrap().receipt.is_none());
        }
        gate.fault = Fault::None;
        assert!(h
            .worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .is_err());
        assert_eq!(exec.starts, 0);
    }
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let before = h.state();
    let mut bad = e.clone();
    bad.admission.signature = sign(99, &bad.admission.body);
    let mut gate = h.gate(&bad);
    let mut exec = Exec::default();
    assert_eq!(
        h.worker.invoke(&bad.as_assignment(), &mut gate, &mut exec),
        Err(Error::Unauthorized)
    );
    assert_eq!(h.state(), before);
    assert_eq!(exec.starts, 0);
}
#[test]
fn no_live_gate_or_mismatched_correlation_no_effect() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let before = h.state();
    let mut exec = Exec::default();
    let mut bad = e.clone();
    bad.intent.fence += 1;
    assert!(h
        .worker
        .invoke(&bad.as_assignment(), &mut UnavailableLiveGate, &mut exec)
        .is_err());
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut UnavailableLiveGate, &mut exec),
        Err(Error::Unsupported)
    );
    assert_eq!(h.state(), before);
    assert_eq!(exec.starts, 0);
}
#[test]
fn cancel_timeout_unknown_restart_and_recovery() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let mut exec = Exec {
        fail: true,
        ..Exec::default()
    };
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Uncertain(c.clone())
    );
    assert_eq!(exec.starts, 1);
    assert_eq!(exec.cancels, 1);
    assert_eq!(h.worker.status(&c).unwrap().state, InvocationState::Unknown);
    assert_eq!(
        h.worker.cancel(&c, &mut Control(false), &mut exec),
        Err(Error::Unauthorized)
    );
    h.worker.cancel(&c, &mut Control(true), &mut exec).unwrap();
    assert_eq!(
        h.worker.status(&c).unwrap().state,
        InvocationState::CancelRequested
    );
    let mut new_epoch = announce(1);
    new_epoch.epoch = EpochId([99; 16]);
    assert!(h
        .worker
        .register(&worker(1).inventory, &new_epoch, &mut h.channel)
        .is_err());
    assert!(matches!(
        Worker::open_recovery(&temp.0.join("worker"), HOST, GRID, &mut FixtureCustody),
        Err(Error::Busy)
    ));
    let Harness {
        worker: old,
        mut channel,
        ..
    } = h;
    drop(old);
    let mut reopened =
        Worker::open_recovery(&temp.0.join("worker"), HOST, GRID, &mut FixtureCustody).unwrap();
    assert_eq!(reopened.status(&c).unwrap().state, InvocationState::Unknown);
    assert_eq!(
        reopened
            .invoke(&e.as_assignment(), &mut UnavailableLiveGate, &mut exec)
            .unwrap(),
        Invocation::Existing
    );
    // New epoch and lease cannot bypass the stable key tombstone; mutate all
    // correlated digests using synthetic authority to keep structural shape.
    let mut changed = e.clone();
    changed.admission.body.epoch = EpochId([99; 16]);
    changed.admission.body.lease = LeaseId([99; 16]);
    changed.admission.signature = sign(1, &changed.admission.body);
    changed.hold.epoch = changed.admission.body.epoch;
    changed.hold.lease = changed.admission.body.lease;
    changed.hold.admission_digest = digest(&changed.admission.body).unwrap();
    changed.hold.fence += 1;
    changed.intent.lease = changed.hold.lease;
    changed.intent.fence = changed.hold.fence;
    changed.intent.admission_digest = changed.hold.admission_digest;
    changed.intent.hold_digest = digest(&changed.hold).unwrap();
    assert_eq!(
        reopened
            .invoke(
                &changed.as_assignment(),
                &mut UnavailableLiveGate,
                &mut exec
            )
            .unwrap(),
        Invocation::Conflict
    );
    assert_eq!(
        reopened.register(&worker(1).inventory, &new_epoch, &mut channel),
        Err(Error::RecoveryOnly)
    );
    let mut stop = Stop {
        n: 1,
        positive: true,
        c: c.clone(),
        terminal: TerminalState::Completed,
    };
    assert!(matches!(
        reopened.terminal_ack(&c, &mut stop),
        Err(Error::RecoveryOnly)
    ));
    // Recovery uses Grid's independent positive proof path; secret never
    // entered Worker. Evidence here is a synthetic supervisor fixture.
    channel.grid.borrow_mut().cancel(&e.task, &e.grant).unwrap();
    let body = RecoveryBinding {
        context: context(1, Purpose::Recovery),
        key: c.key.clone(),
        lease: c.lease,
        worker: c.worker,
        epoch: c.epoch,
        report: c.report,
        connection: c.connection,
        admission_digest: c.admission_digest,
        resources_digest: c.resources_digest,
        fence: c.fence,
        proof_digest: e.hold.recovery_commitment,
    };
    let binding = SignedRecoveryBinding {
        signature: sign(1, &body),
        body,
    };
    let proof = Reconciliation {
        correlation: c.clone(),
        recovery_binding_digest: digest(&binding.body).unwrap(),
        recovery_commitment: e.hold.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(97),
    };
    let sig = key(41)
        .sign(&grid::control_message(grid::ControlRole::SupervisorRecovery, GRID, &proof).unwrap())
        .to_bytes();
    let receipt = channel
        .grid
        .borrow_mut()
        .reconcile(&binding, &proof, &e.secret, &sig)
        .unwrap();
    let release = ReleaseProof::Recovery(proof);
    let mut rg = ReceiptGate {
        proof: release.clone(),
        receipt: receipt.clone(),
        allow: true,
    };
    assert_eq!(
        reopened.settle(&release, &receipt, &mut rg).unwrap(),
        receipt
    );
    assert_eq!(reopened.status(&c).unwrap().state, InvocationState::Settled);
    assert_eq!(
        reopened
            .invoke(&e.as_assignment(), &mut UnavailableLiveGate, &mut exec)
            .unwrap(),
        Invocation::Existing
    );
    assert_eq!(exec.starts, 1);
}
#[test]
fn persistence_failure_before_pending_and_recovery_only() {
    use std::os::unix::fs::PermissionsExt;
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let mut gate = h.gate(&e);
    let before = h.state();
    let p = temp.0.join("worker");
    let old = std::fs::metadata(&p).unwrap().permissions();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o500)).unwrap();
    let mut exec = Exec::default();
    let result = h.worker.invoke(&e.as_assignment(), &mut gate, &mut exec);
    std::fs::set_permissions(&p, old).unwrap();
    assert_eq!(result, Ok(Invocation::Uncertain(e.correlation())));
    assert_eq!(exec.starts, 0);
    assert_eq!(h.state(), before);
    assert!(!p.join("pending.v1").exists());
    assert_eq!(
        h.worker.invoke(&e.as_assignment(), &mut gate, &mut exec),
        Err(Error::Poisoned)
    );
    drop(h);
    let mut reopened = Worker::open_recovery(&p, HOST, GRID, &mut FixtureCustody).unwrap();
    assert_eq!(
        reopened.invoke(&e.as_assignment(), &mut gate, &mut exec),
        Err(Error::RecoveryOnly)
    );
    assert_eq!(exec.starts, 0);
    drop(reopened);
    std::fs::write(p.join("pending.v1"), b"incomplete").unwrap();
    assert!(matches!(
        Worker::open_recovery(&p, HOST, GRID, &mut FixtureCustody),
        Err(Error::Corrupt)
    ));
}
#[test]
fn watchdog_monotonic_timeout_is_cancel_only_and_data_unavailable() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let mut exec = Exec::default();
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Started(c.clone())
    );
    let before = h.state();
    let mut ctx = context(1, Purpose::DataAccess);
    ctx.audience = Audience::DataPlane;
    ctx.audience_id = ServiceId([98; 16]);
    ctx.validity.expires_ms = e.intent.dispatch_deadline_ms;
    let body = DataTicket {
        context: ctx,
        ticket: TicketId([77; 16]),
        key: c.key.clone(),
        grant: e.grant.body.grant,
        admission_digest: c.admission_digest,
        lease: c.lease,
        worker: c.worker,
        epoch: c.epoch,
        report: c.report,
        connection: c.connection,
        profile: e.admission.body.profile.clone(),
        resources_digest: c.resources_digest,
        fence: c.fence,
        access: DataAccess::StageWrite,
        payload: PayloadRef {
            id: d(44),
            content: d(45),
            schema: q(1, "payload"),
            bytes: 1,
        },
    };
    let t = SignedDataTicket {
        signature: sign(1, &body),
        body,
    };
    assert_eq!(
        h.worker.data_access(
            &e.as_assignment(),
            &t,
            t.body.context.audience_id,
            DataAccess::StageWrite
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        h.worker
            .data_access(&e.as_assignment(), &t, GRID, DataAccess::StageWrite),
        Err(Error::Correlation)
    );
    assert_eq!(
        h.worker.data_access(
            &e.as_assignment(),
            &t,
            t.body.context.audience_id,
            DataAccess::Read
        ),
        Err(Error::Correlation)
    );
    assert_eq!(h.state(), before);
    assert_eq!(h.worker.watchdog(NOW, 500, &mut exec).unwrap(), 1);
    assert_eq!(exec.cancels, 1);
    assert_eq!(
        h.worker.status(&c).unwrap().state,
        InvocationState::CancelRequested
    );
    assert!(h.worker.status(&c).unwrap().receipt.is_none());
    assert_eq!(h.worker.watchdog(NOW, 501, &mut exec).unwrap(), 0);
    assert_eq!(exec.starts, 1);
    // Revoke source independently of the logical timeout: no release.
    assert_eq!(h.worker.invalidate(&mut exec).unwrap(), 0);
    assert!(h
        .worker
        .invoke(&e.as_assignment(), &mut gate, &mut exec)
        .is_err());
    assert_eq!(exec.starts, 1);
}
struct NoEnqueueFixture {
    grid: SharedGrid,
    allow: bool,
}
impl NoEnqueueChannel for NoEnqueueFixture {
    fn positive_proof(&mut self, h: &Hold, i: Option<&DispatchIntent>) -> Result<NoDispatchProof> {
        if !self.allow {
            return Err(Error::Uncertain);
        }
        // In this fixture the supervisor witnessed a successful admission
        // and that dispatch was never attempted. No inference from absence.
        Ok(NoDispatchProof {
            correlation: LeaseCorrelation::from_hold(h)?,
            intent_digest: i.map(digest).transpose()?,
            evidence: EvidenceKind::NeverEnqueued,
            evidence_digest: d(97),
        })
    }
    fn settle_never_enqueued(&mut self, p: &NoDispatchProof) -> Result<SettlementReceipt> {
        let sig = key(41)
            .sign(
                &grid::control_message(grid::ControlRole::SupervisorNeverEnqueued, GRID, p)
                    .unwrap(),
            )
            .to_bytes();
        self.grid
            .borrow_mut()
            .never_enqueued(p, &sig)
            .map_err(|_| Error::Uncertain)
    }
}
#[test]
fn no_enqueue_requires_independent_positive_transport_proof() {
    let temp = Temp::new();
    let h = Harness::new(&temp.0);
    let t = task(1, 1);
    let body = OwnerGrant {
        context: context(1, Purpose::OwnerGrant),
        grant: GrantId([1; 16]),
        key: t.key.clone(),
        requirement_digest: t.semantic_digest().unwrap(),
        session: d(61),
    };
    let g = SignedOwnerGrant {
        signature: sign(1, &body),
        body,
    };
    let hold = {
        let mut grid = h.channel.grid.borrow_mut();
        let body = grid
            .propose(&t, &g, context(1, Purpose::Admission))
            .unwrap();
        let a = SignedAdmission {
            signature: sign(1, &body),
            body,
        };
        match grid.admit(&t, &g, &a).unwrap() {
            AdmissionOutcome::Held(h) => h,
            _ => panic!("expected hold"),
        }
    };
    let baseline = h.state();
    let mut supervisor = NoEnqueueFixture {
        grid: h.channel.grid.clone(),
        allow: false,
    };
    assert_eq!(
        settle_never_enqueued(&hold, None, &mut supervisor),
        Err(Error::Uncertain)
    );
    assert_eq!(
        h.channel
            .grid
            .borrow_mut()
            .entry(&t, &g)
            .unwrap()
            .unwrap()
            .state,
        TaskState::Held
    );
    supervisor.allow = true;
    let receipt = settle_never_enqueued(&hold, None, &mut supervisor).unwrap();
    assert_eq!(receipt.evidence, EvidenceKind::NeverEnqueued);
    assert_eq!(
        h.channel
            .grid
            .borrow_mut()
            .entry(&t, &g)
            .unwrap()
            .unwrap()
            .state,
        TaskState::Cancelled
    );
    assert_eq!(h.state(), baseline); // No worker invocation row was ever created.
    let e = h.dispatch(1, 2);
    assert_eq!(
        settle_never_enqueued(&e.hold, Some(&e.intent), &mut supervisor),
        Err(Error::Uncertain)
    );
    assert_eq!(
        h.channel
            .grid
            .borrow_mut()
            .entry(&e.task, &e.grant)
            .unwrap()
            .unwrap()
            .state,
        TaskState::Dispatched
    );
    assert_eq!(h.state(), baseline);
}
#[test]
fn authenticated_cancel_before_claim_closes_invocation() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut exec = Exec::default();
    let before = h.state();
    assert_eq!(
        h.worker.cancel(&c, &mut Control(true), &mut exec),
        Err(Error::Missing)
    );
    let mut gate = h.gate(&e);
    assert!(h
        .worker
        .invoke(&e.as_assignment(), &mut gate, &mut exec)
        .is_err());
    assert_eq!(exec.starts, 0);
    assert_eq!(h.state(), before);
}
struct BreakAfterStart {
    dir: PathBuf,
    starts: usize,
    cancels: usize,
}
impl Executor for BreakAfterStart {
    fn start(&mut self, _: Execution<'_>) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.starts += 1;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        Ok(())
    }
    fn cancel(&mut self, _: &LeaseCorrelation) -> Result<()> {
        self.cancels += 1;
        Ok(())
    }
}
#[test]
fn persistence_failure_after_start_quarantines_and_never_replays() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let dir = temp.0.join("worker");
    let old = std::fs::metadata(&dir).unwrap().permissions();
    let mut exec = BreakAfterStart {
        dir: dir.clone(),
        starts: 0,
        cancels: 0,
    };
    let outcome = h.worker.invoke(&e.as_assignment(), &mut gate, &mut exec);
    std::fs::set_permissions(&dir, old).unwrap();
    assert_eq!(outcome.unwrap(), Invocation::Uncertain(c.clone()));
    assert_eq!(exec.starts, 1);
    assert_eq!(exec.cancels, 1);
    assert_eq!(h.worker.status(&c), Err(Error::Poisoned));
    drop(h);
    let mut reopened = Worker::open_recovery(&dir, HOST, GRID, &mut FixtureCustody).unwrap();
    assert_eq!(reopened.status(&c).unwrap().state, InvocationState::Unknown);
    assert_eq!(
        reopened
            .invoke(&e.as_assignment(), &mut UnavailableLiveGate, &mut exec)
            .unwrap(),
        Invocation::Existing
    );
    assert_eq!(exec.starts, 1);
}
struct CrashExec {
    root: PathBuf,
}
impl Executor for CrashExec {
    fn start(&mut self, _: Execution<'_>) -> Result<()> {
        let bytes = std::fs::read(self.root.join("worker/state.v1")).unwrap();
        assert!(std::str::from_utf8(&bytes[32..])
            .unwrap()
            .contains("Claimed"));
        let mut marker = std::fs::File::create(self.root.join("invoked")).unwrap();
        marker.write_all(b"one").unwrap();
        marker.sync_all().unwrap();
        std::process::exit(73)
    }
    fn cancel(&mut self, _: &LeaseCorrelation) -> Result<()> {
        panic!("abrupt exit")
    }
}
#[test]
fn crash_helper() {
    let Some(root) = std::env::var_os("LOXI_WORKER_TEST_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut h = Harness::new(&root);
    let e = h.dispatch(1, 1);
    e.persist_fixture(&root);
    let mut gate = h.gate(&e);
    let _ = h
        .worker
        .invoke(&e.as_assignment(), &mut gate, &mut CrashExec { root });
    panic!("crash helper did not exit")
}
#[test]
fn abrupt_process_exit_after_durable_claim_never_replays() {
    let temp = Temp::new();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_helper", "--nocapture"])
        .env("LOXI_WORKER_TEST_CRASH_ROOT", &temp.0)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    assert_eq!(std::fs::read(temp.0.join("invoked")).unwrap(), b"one");
    let e = Envelope::from_fixture(&temp.0);
    let c = e.correlation();
    let mut reopened =
        Worker::open_recovery(&temp.0.join("worker"), HOST, GRID, &mut FixtureCustody).unwrap();
    let mut exec = Exec::default();
    assert_eq!(reopened.status(&c).unwrap().state, InvocationState::Unknown);
    assert_eq!(
        reopened
            .invoke(&e.as_assignment(), &mut UnavailableLiveGate, &mut exec)
            .unwrap(),
        Invocation::Existing
    );
    assert_eq!(exec.starts, 0);
    assert!(reopened.status(&c).unwrap().receipt.is_none());
}
/// Actual local process adapter for a known inert test executable; no
/// general claim about descendant tracking, sandbox or hardware.
struct LocalProcess {
    child: Option<Child>,
    starts: usize,
}
impl Executor for LocalProcess {
    fn start(&mut self, _: Execution<'_>) -> Result<()> {
        self.starts += 1;
        self.child = Some(
            Command::new("/usr/bin/true")
                .spawn()
                .map_err(|_| Error::Uncertain)?,
        );
        Ok(())
    }
    fn cancel(&mut self, _: &LeaseCorrelation) -> Result<()> {
        Err(Error::Uncertain)
    }
}
#[test]
fn local_child_exit_positive_evidence_not_ttl() {
    let temp = Temp::new();
    let mut h = Harness::new(&temp.0);
    let e = h.dispatch(1, 1);
    let c = e.correlation();
    let mut gate = h.gate(&e);
    let mut exec = LocalProcess {
        child: None,
        starts: 0,
    };
    assert_eq!(
        h.worker
            .invoke(&e.as_assignment(), &mut gate, &mut exec)
            .unwrap(),
        Invocation::Started(c.clone())
    );
    let mut stop = Stop {
        n: 1,
        positive: false,
        c: c.clone(),
        terminal: TerminalState::Completed,
    };
    assert!(h.worker.terminal_ack(&c, &mut stop).is_err());
    assert!(exec.child.take().unwrap().wait().unwrap().success());
    stop.positive = true;
    let ack = h.worker.terminal_ack(&c, &mut stop).unwrap();
    assert!(h.worker.status(&c).unwrap().receipt.is_none());
    let receipt = h.ack_grid(&e, &ack);
    let proof = ReleaseProof::Ack(ack.ack);
    let mut rg = ReceiptGate {
        proof: proof.clone(),
        receipt: receipt.clone(),
        allow: true,
    };
    h.worker.settle(&proof, &receipt, &mut rg).unwrap();
    assert_eq!(h.worker.status(&c).unwrap().state, InvocationState::Settled);
    assert_eq!(exec.starts, 1);
}
