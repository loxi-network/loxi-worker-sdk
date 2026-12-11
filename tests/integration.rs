//! Real pinned Grid and Architect SDK; Node/authority/storage/effect adapters
//! are explicitly synthetic test fixtures. No production physical claim.
#![allow(dead_code)]
mod support;
use loxi_architect_sdk as architect;
use loxi_core::*;
use loxi_orchestrator as grid;
use loxi_worker_sdk::{
    self as worker, DataRequest, HistoricalConfirmation, Invocation, InvocationHistory,
    Registration, RegistrationChannel, SettlementChannel, SettlementEvidence, Worker,
};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
    sync::{atomic::AtomicU8, Arc},
};
use support::{
    node::{self, AuthorityState, Fault, Node, ReadState, State, StopEvidence},
    *,
};

const INPUT: &[u8] = b"input";
const OUTPUT: &[u8] = b"output";
const DATA: ServiceId = ServiceId([22; 16]);
type WResult<T> = worker::Result<T>;
type AResult<T> = architect::Result<T>;

fn map(e: grid::Error) -> architect::Error {
    match e {
        grid::Error::Unauthorized => architect::Error::Unauthorized,
        grid::Error::Stale => architect::Error::Stale,
        grid::Error::Conflict => architect::Error::Conflict,
        grid::Error::Core(e) => architect::Error::Core(e),
        grid::Error::Limit => architect::Error::Limit,
        _ => architect::Error::Uncertain,
    }
}
fn payload(f: &Fixture, output: bool, bytes: &[u8]) -> PayloadRef {
    let schema = if output {
        &f.manifest.output
    } else {
        &f.manifest.inputs.0[0]
    };
    PayloadRef {
        id: d(if output { 15 } else { 14 }),
        content: node::sha(bytes),
        schema: schema.schema.clone(),
        schema_digest: schema.definition,
        bytes: bytes.len() as u64,
    }
}
fn advance(clock: &ManualClock, now: u64) {
    clock.0.set(now);
    clock.1.set(now - NOW);
}
fn refresh_registry(r: &mut grid::Registry, now: u64) {
    for w in r.workers.values_mut() {
        for x in &mut w.executions {
            let ControlBody::ExecutionAuthorization(mut a) = x.authorization.message.body.clone()
            else {
                panic!()
            };
            a.registry_rev = r.revision;
            a.domain_policy_digest = digest(&r.policies[&a.operation.domain]).unwrap();
            a.node_policy_rev = w.provider_policy.generation;
            a.node_policy_digest = digest(&w.provider_policy).unwrap();
            let e = w
                .executors
                .iter()
                .find(|e| e.executor == a.executor)
                .unwrap();
            a.descriptor_digest = digest(e).unwrap();
            x.provision.descriptor_digest = a.descriptor_digest;
            a.provision_digest = digest(&x.provision).unwrap();
            x.authorization = control(
                ControlBody::ExecutionAuthorization(a),
                w.inventory.host,
                now,
                now + 5000,
            );
        }
    }
}
#[derive(Clone)]
struct Local {
    g: Rc<RefCell<grid::Grid<ManualClock>>>,
    registry: Rc<RefCell<grid::Registry>>,
    node: Rc<RefCell<Option<Node>>>,
    clock: ManualClock,
    custody: Arc<Custody>,
    grid_path: PathBuf,
    pending: Rc<RefCell<Vec<InvocationHistory>>>,
    handle: Rc<RefCell<Option<grid::SessionHandle>>>,
    seq: Rc<Cell<u64>>,
    nonce: Rc<Cell<u8>>,
    local_data: bool,
    drop_dispatch: Rc<Cell<bool>>,
    dispatch_calls: Rc<Cell<usize>>,
}
impl Local {
    fn with_node<T>(&self, f: impl FnOnce(&mut Node) -> T) -> T {
        f(self.node.borrow_mut().as_mut().unwrap())
    }
    fn grid_bytes(&self) -> Vec<u8> {
        std::fs::read(self.grid_path.join("state.v1")).unwrap()
    }
    fn checkpoint(&self) -> grid::ReadCheckpoint {
        grid::ReadCheckpoint {
            grid: GRID,
            registry_revision: self.registry.borrow().revision,
            snapshot: node::sha(&self.grid_bytes()),
        }
    }
    fn read_gate(&self, scope: grid::ReadScope) -> ReadGate {
        ReadGate {
            scope,
            checkpoint: self.checkpoint(),
            clock: self.clock.clone(),
        }
    }
    fn refresh(&self) {
        let (mut s, f) = self.with_node(|n| (n.snapshot(), n.fixture.clone()));
        self.seq.set(self.seq.get() + 1);
        s.seq = self.seq.get();
        let mut g = self.g.borrow_mut();
        let challenge = g.challenge(f.inventory.worker).unwrap();
        let executors = &self.registry.borrow().workers[&f.inventory.worker].executors;
        *self.handle.borrow_mut() = Some(register_against(
            &mut g,
            &f,
            s,
            self.clock.0.get(),
            challenge,
            executors,
        ));
    }
    fn save(&self, h: InvocationHistory) {
        let mut all = self.pending.borrow_mut();
        if let Some(i) = all.iter().position(|x| x.hold.key == h.hold.key) {
            all[i] = h;
        } else {
            all.push(h);
        }
    }
    fn history_for(&self, t: &TaskRequest) -> InvocationHistory {
        self.pending
            .borrow()
            .iter()
            .find(|h| h.task.key == t.key)
            .unwrap()
            .clone()
    }
    fn capture_pending(
        &self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
        a: &SignedAdmission,
        h: &Hold,
    ) {
        let bytes = std::fs::read(self.custody.path(h)).unwrap();
        let mut pos = 32;
        let mut frames = vec![];
        for _ in 0..3 {
            let n = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            frames.push(&bytes[pos..pos + n]);
            pos += n;
        }
        assert_eq!(frames[0], encode(a).unwrap());
        assert_eq!(frames[1], encode(h).unwrap());
        self.save(InvocationHistory {
            task: t.clone(),
            grant: gr.clone(),
            admission: a.clone(),
            hold: h.clone(),
            confirm_request: decode(frames[2]).unwrap(),
            confirmation: None,
            intent: None,
            start: None,
            barrier: None,
            settlement_binding: None,
        });
    }
    fn node_history(&self, c: &LeaseCorrelation) -> InvocationHistory {
        self.with_node(|n| Worker::new(n).history(c).unwrap())
    }
    fn invoke(&self, h: &InvocationHistory) -> WResult<Invocation> {
        self.with_node(|n| Worker::new(n).invoke(h))
    }
    fn record_barrier(&self, b: &SignedControl) -> grid::Result<()> {
        self.g.borrow_mut().record_barrier(b, None)
    }
    fn recover_barrier(
        &self,
        h: &InvocationHistory,
        b: &SignedRecoveryBinding,
    ) -> WResult<Option<SignedControl>> {
        self.with_node(|n| Worker::new(n).recover_barrier(h, b))
    }
    fn renew(&self, now: u64, change: impl FnOnce(&mut grid::Registry)) {
        advance(&self.clock, now);
        let mut r = self.registry.borrow().clone();
        r.revision += 1;
        r.confirmed_through_ms = now;
        change(&mut r);
        refresh_registry(&mut r, now);
        self.g.borrow_mut().replace_registry(r.clone()).unwrap();
        *self.registry.borrow_mut() = r;
    }
    fn reopen_node(&self) -> WResult<()> {
        let old = self.node.borrow_mut().take().unwrap();
        let dir = old.store.dir().to_owned();
        let f = old.fixture.clone();
        drop(old);
        let store = node::Store::open(&dir)?;
        let mut n = Node::new(store, self.registry.clone(), self.clock.clone(), f);
        n.recovery_only = true;
        *self.node.borrow_mut() = Some(n);
        Ok(())
    }
    fn proof(
        &self,
        h: &InvocationHistory,
        kind: StopEvidence,
        b: Option<&SignedRecoveryBinding>,
    ) -> WResult<ReleaseProof> {
        self.with_node(|n| {
            n.stop_evidence = kind;
            n.prove(h, b)
        })
    }
    fn record_stop(&self, h: &InvocationHistory, p: &ReleaseProof) -> WResult<()> {
        self.with_node(|n| Worker::new(n).record_stop(h, p))
    }
    fn grid_settle(&self, h: &InvocationHistory, p: &ReleaseProof) -> grid::Result<SignedControl> {
        let secret = self.custody.secret(&h.hold);
        self.g.borrow_mut().settle(
            p.clone(),
            h.settlement_binding.as_ref().map(|b| (b, &secret)),
        )
    }
    fn receipt(&self, c: &LeaseCorrelation, mode: ReadFault) -> WResult<SignedControl> {
        let mut reader = GridReader {
            local: self.clone(),
            authorized: c.clone(),
            fault: mode,
        };
        self.with_node(|n| Worker::new(n).settlement(c, &mut reader))
    }
}
struct ReadGate {
    scope: grid::ReadScope,
    checkpoint: grid::ReadCheckpoint,
    clock: ManualClock,
}
impl grid::ReadAccess for ReadGate {
    fn revalidate(
        &mut self,
        s: &grid::ReadScope,
        c: &grid::ReadCheckpoint,
    ) -> grid::Result<grid::ReadTime> {
        if s != &self.scope || c != &self.checkpoint {
            return Err(grid::Error::Unauthorized);
        }
        let now = self.clock.0.get();
        Ok(grid::ReadTime {
            observed_ms: now,
            expires_ms: now + 50,
        })
    }
}
impl grid::ReadAuthority for ReadGate {
    fn with_read(
        &mut self,
        s: &grid::ReadScope,
        op: impl FnOnce(&mut dyn grid::ReadAccess) -> grid::Result<()>,
    ) -> grid::Result<()> {
        if s != &self.scope {
            return Err(grid::Error::Unauthorized);
        }
        op(self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadFault {
    None,
    Denied,
    Unavailable,
    WrongCorrelation,
    Contradictory,
}
struct GridReader {
    local: Local,
    authorized: LeaseCorrelation,
    fault: ReadFault,
}
impl SettlementChannel for GridReader {
    fn read_settlement(&mut self, c: &LeaseCorrelation) -> WResult<Option<SettlementEvidence>> {
        if self.fault == ReadFault::Unavailable {
            return Err(worker::Error::Uncertain);
        }
        let mut scope = self.authorized.clone();
        if self.fault == ReadFault::Denied {
            scope.fence += 1;
        }
        let mut gate = self
            .local
            .read_gate(grid::ReadScope::WorkerSettlement(scope));
        let r = self
            .local
            .g
            .borrow_mut()
            .read_worker_settlement(c, &mut gate)
            .map_err(node::map)?;
        Ok(r.map(|mut e| {
            if let ControlBody::SettlementReceipt(b) = &mut e.receipt.message.body {
                match self.fault {
                    ReadFault::WrongCorrelation => b.correlation.fence += 1,
                    ReadFault::Contradictory => b.evidence_digest = d(99),
                    _ => {}
                }
            }
            SettlementEvidence {
                proof: e.proof,
                receipt: e.receipt,
            }
        }))
    }
}
struct Observe {
    local: Local,
}
impl RegistrationChannel for Observe {
    fn read_registration(&mut self, w: WorkerId) -> WResult<Registration> {
        let handle = self.local.handle.borrow().clone().unwrap();
        if w != handle.worker() {
            return Err(worker::Error::Unauthorized);
        }
        let mut gate = self
            .local
            .read_gate(grid::ReadScope::WorkerNode(handle.clone()));
        let r = self
            .local
            .g
            .borrow_mut()
            .observe_node(&handle, &mut gate)
            .map_err(node::map)?;
        Ok(Registration {
            inventory: r.inventory,
            announcement: r.announcement,
            snapshot: r.snapshot,
            challenge: r.challenge,
            report: r.report,
            observation: r.observation,
        })
    }
}
fn assignment_inputs<'a>(
    s: &'a grid::PlacementSelection,
    t: &'a TaskRequest,
    gr: &'a SignedOwnerGrant,
    owner_expires_ms: u64,
    r: &grid::Registry,
) -> BindingInputs<'a> {
    let ControlBody::RegistrationChallenge(challenge) = &s.challenge.message.body else {
        panic!()
    };
    let ControlBody::NodeReport(report) = &s.report.message.body else {
        panic!()
    };
    let ControlBody::GridObservation(observation) = &s.observation.message.body else {
        panic!()
    };
    let ControlBody::ExecutionAuthorization(authorization) = &s.authorization.message.body else {
        panic!()
    };
    BindingInputs {
        request: t,
        grant: &gr.body,
        profile: &s.profile,
        manifest: &s.manifest,
        inventory: &s.inventory,
        challenge,
        report,
        announcement: &s.announcement,
        snapshot: &s.snapshot,
        observation,
        executor: &s.executor,
        provision: &s.provision,
        authorization,
        offer: &s.offer,
        policy: &s.policy,
        provider_policy: &s.provider_policy,
        grid_charges: &s.original_g,
        owner_session: gr.body.session,
        owner_expires_ms,
        revocation_freshness: r.revocation,
        confirmed_through_ms: Some(r.confirmed_through_ms),
    }
}
struct ConfirmBridge {
    local: Local,
}
impl grid::ConfirmationTransport for ConfirmBridge {
    fn confirm(&mut self, a: grid::ConfirmationAssignment<'_>) -> grid::Result<SignedControl> {
        let s = a.selection;
        let r = self.local.registry.borrow();
        let owner_end = r.owner(a.task, a.grant, self.local.clock.0.get())?;
        let inputs = assignment_inputs(s, a.task, a.grant, owner_end, &r);
        let evidence = PlacementEvidence {
            challenge: &s.challenge,
            report: &s.report,
            authorization: &s.authorization,
            observation: &s.observation,
        };
        drop(r);
        self.local
            .with_node(|n| {
                Worker::new(n).confirm(&worker::ConfirmationAssignment {
                    hold: a.hold,
                    grant: a.grant,
                    admission: a.admission,
                    request: a.request,
                    inputs,
                    evidence,
                })
            })
            .map_err(node::grid_error)
    }
}
struct Delivery {
    local: Local,
}
impl grid::Transport for Delivery {
    fn enqueue(&mut self, a: grid::Assignment<'_>) -> std::result::Result<(), ()> {
        self.local
            .dispatch_calls
            .set(self.local.dispatch_calls.get() + 1);
        let h = InvocationHistory {
            task: a.task.clone(),
            grant: a.grant.clone(),
            admission: a.admission.clone(),
            hold: a.hold.clone(),
            confirm_request: a.confirm_request.clone(),
            confirmation: Some(HistoricalConfirmation {
                response: a.confirmation.clone(),
                fence: None,
            }),
            intent: Some(a.intent.clone()),
            start: Some(a.start.clone()),
            barrier: None,
            settlement_binding: None,
        };
        h.validate().map_err(|_| ())?;
        self.local.save(h);
        if self.local.drop_dispatch.get() {
            Err(())
        } else {
            Ok(())
        }
    }
}
impl architect::GridTransport for Local {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn catalogue(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> AResult<Vec<Offer>> {
        self.g.borrow_mut().catalogue(t, gr).map_err(map)
    }
    fn propose(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
        c: CredentialContext,
        o: &Offer,
    ) -> AResult<Admission> {
        self.g.borrow_mut().propose(t, gr, c, o).map_err(map)
    }
    fn entry(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> AResult<Option<JournalEntry>> {
        self.g.borrow_mut().entry(t, gr).map_err(map)
    }
    fn admit(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
        a: &SignedAdmission,
    ) -> AResult<AdmissionOutcome> {
        let outcome = self.g.borrow_mut().admit(t, gr, a).map_err(map)?;
        if let AdmissionOutcome::Pending(h) = &outcome {
            self.capture_pending(t, gr, a, h);
        }
        Ok(outcome)
    }
    fn confirm_once(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
    ) -> AResult<ConfirmationOutcome> {
        let old = self.with_node(|n| n.store.revision);
        let out = self.g.borrow_mut().confirm_once(
            t,
            gr,
            &mut ConfirmBridge {
                local: self.clone(),
            },
        );
        if self.with_node(|n| n.store.revision) != old {
            if out
                .as_ref()
                .is_ok_and(|o| *o == ConfirmationOutcome::Confirmed)
            {
                let c = self.history_for(t).correlation().unwrap();
                self.save(self.node_history(&c));
            }
            self.refresh();
        }
        out.map_err(map)
    }
    fn dispatch_once(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> AResult<()> {
        if self.local_data {
            self.g
                .borrow_mut()
                .dispatch_local_once(t, gr)
                .map_err(map)?;
            let mut h = self.history_for(t);
            let c = h.correlation().unwrap();
            let mut gate = self.read_gate(grid::ReadScope::WorkerHeld(c.clone()));
            let view = self
                .g
                .borrow_mut()
                .observe_held(&c, &mut gate)
                .map_err(map)?;
            h.intent = Some(view.intent);
            h.start = Some(view.start);
            self.with_node(|n| n.record_delivery(&h))
                .map_err(|_| architect::Error::Uncertain)?;
            self.save(h);
            Ok(())
        } else {
            self.g
                .borrow_mut()
                .dispatch_once(
                    t,
                    gr,
                    &mut Delivery {
                        local: self.clone(),
                    },
                )
                .map_err(map)
        }
    }
    fn cancel(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> AResult<()> {
        let command = self.g.borrow_mut().cancel(t, gr).map_err(map)?;
        self.with_node(|n| Worker::new(n).cancel(&command))
            .map_err(|_| architect::Error::Uncertain)
    }
}
#[derive(Clone)]
struct Host {
    local: Local,
    domain: Name,
}
impl Host {
    fn context(&self, p: Purpose) -> CredentialContext {
        let mut c = context(&self.domain.0 .0, p, Audience::Grid);
        let now = self.local.clock.0.get();
        c.validity = Validity {
            issued_ms: now,
            expires_ms: now + 5000,
        };
        c.policy_generation = self.local.registry.borrow().policies[&self.domain].generation;
        c
    }
}
impl architect::DomainAuthority for Host {
    type Credential = Name;
    fn registry(&mut self) -> AResult<architect::DomainRegistry> {
        let r = self.local.registry.borrow();
        Ok(architect::DomainRegistry {
            grid: r.grid,
            authority_epoch: r.authority_epoch,
            registry_revision: r.revision,
            policy: r.policies[&self.domain].clone(),
            profiles: r
                .profiles
                .values()
                .filter(|p| p.profile.schema.domain == self.domain)
                .map(|p| architect::DomainProfile {
                    profile: p.profile.clone(),
                    manifest: p.manifest.clone(),
                })
                .collect(),
            now_ms: self.local.clock.0.get(),
            confirmed_through_ms: r.confirmed_through_ms,
            revocation: r.revocation,
        })
    }
    fn authenticate(&mut self, c: &Name) -> AResult<architect::OwnerIdentity> {
        if c != &self.domain {
            return Err(architect::Error::Unauthorized);
        }
        let r = self.local.registry.borrow();
        let o = r.owners.first().ok_or(architect::Error::Unauthorized)?;
        Ok(architect::OwnerIdentity {
            owner: o.owner.clone(),
            session: o.session,
            expires_ms: o.expires_ms,
        })
    }
    fn issue_owner_grant(
        &mut self,
        c: &Name,
        id: &architect::OwnerIdentity,
        t: &TaskRequest,
    ) -> AResult<SignedOwnerGrant> {
        if c != &self.domain || t.key.domain != self.domain {
            return Err(architect::Error::Unauthorized);
        }
        let mut context = self.context(Purpose::OwnerGrant);
        context.validity.expires_ms = context.validity.expires_ms.min(id.expires_ms);
        let nonce = self.local.nonce.get();
        self.local.nonce.set(nonce + 1);
        let body = OwnerGrant {
            context,
            grant: GrantId([nonce; 16]),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest()?,
            session: id.session,
        };
        Ok(SignedOwnerGrant {
            signature: signature(&body),
            body,
        })
    }
    fn admission_context(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
    ) -> AResult<CredentialContext> {
        if c != &self.domain || t.key.domain != self.domain {
            return Err(architect::Error::Unauthorized);
        }
        Ok(self.context(Purpose::Admission))
    }
    fn sign_admission(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
        o: &Offer,
        a: &Admission,
    ) -> AResult<SignedAdmission> {
        if c != &self.domain || t.key.domain != self.domain || digest(o)? != a.offer_digest {
            return Err(architect::Error::Unauthorized);
        }
        Ok(SignedAdmission {
            signature: signature(a),
            body: a.clone(),
        })
    }
}
struct Harness {
    temp: Temp,
    local: Local,
    a: Fixture,
    b: Option<Fixture>,
}
impl Harness {
    fn new(cap: Option<u64>, cross_domain: bool, local_data: bool) -> Self {
        Self::in_temp(Temp::new(), cap, cross_domain, local_data)
    }
    fn in_temp(temp: Temp, cap: Option<u64>, cross_domain: bool, local_data: bool) -> Self {
        let custody = Arc::new(Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        });
        let mut a = fixture_for_duration("domain-a", "execute", 8, 3, 27, cap);
        a.task.requirement.inputs.0[0] = payload(&a, false, INPUT);
        let mut target = a.stage_target.clone();
        target.access = DataAccess::PublishResult;
        target.scope_descriptor = d(97);
        a.task.requirement.result_target = Some(target);
        let mut r = registry(&a, custody.clone());
        let b = cross_domain.then(|| fixture_for_duration("domain-b", "execute", 8, 3, 28, cap));
        if let Some(b) = &b {
            let rb = registry(b, custody.clone());
            r.policies.extend(rb.policies);
            r.profiles.extend(rb.profiles);
            let w = r.workers.get_mut(&a.inventory.worker).unwrap();
            let bw = &rb.workers[&a.inventory.worker];
            w.domains.extend(bw.domains.clone());
            w.executors.extend(bw.executors.clone());
            w.executions.extend(bw.executions.clone());
            w.provider_policy
                .rules
                .0
                .extend(bw.provider_policy.rules.0.clone());
            w.provider_policy.rules.0.sort_by_key(|p| {
                (
                    p.operation.clone(),
                    p.module.clone(),
                    p.profile.schema.clone(),
                    p.profile.identity,
                    p.executor,
                )
            });
            let pd = digest(&w.provider_policy).unwrap();
            for e in &mut w.executors {
                e.policy_digest = pd;
            }
            a.snapshot.node_policy_digest = pd;
        }
        refresh_registry(&mut r, NOW);
        let clock = ManualClock::new();
        let g = grid::Grid::create(&temp.store(), r.clone(), clock.clone()).unwrap();
        let registry = Rc::new(RefCell::new(r));
        let store =
            node::Store::create(&temp.0.join("synthetic-node"), a.snapshot.custody_rev).unwrap();
        let n = Node::new(store, registry.clone(), clock.clone(), a.clone());
        let local = Local {
            g: Rc::new(RefCell::new(g)),
            registry,
            node: Rc::new(RefCell::new(Some(n))),
            clock,
            custody,
            grid_path: temp.store(),
            pending: Rc::new(RefCell::new(vec![])),
            handle: Rc::new(RefCell::new(None)),
            seq: Rc::new(Cell::new(0)),
            nonce: Rc::new(Cell::new(1)),
            local_data,
            drop_dispatch: Rc::new(Cell::new(false)),
            dispatch_calls: Rc::new(Cell::new(0)),
        };
        local.refresh();
        if local_data {
            local.with_node(|n| {
                n.data = Some(node::DataBridge::new(
                    local.g.clone(),
                    local.handle.clone(),
                    local.grid_path.clone(),
                ))
            });
        }
        Self { temp, local, a, b }
    }
    fn architect(&self, f: &Fixture) -> architect::Architect<Host, Local> {
        architect::Architect::new(
            Host {
                local: self.local.clone(),
                domain: f.task.key.domain.clone(),
            },
            self.local.clone(),
        )
        .unwrap()
    }
    fn task(&self, f: &Fixture, id: u8, mode: ContinuationMode) -> TaskRequest {
        let mut a = self.architect(f);
        let mut requirement = f.task.requirement.clone();
        requirement.policy.continuation = mode;
        a.prepare(&f.task.key.domain, RequestId([id; 16]), requirement)
            .unwrap()
    }
    fn submit(&self, t: &TaskRequest) -> architect::Submission {
        let f = if t.key.domain == self.a.task.key.domain {
            &self.a
        } else {
            self.b.as_ref().unwrap()
        };
        let mut a = self.architect(f);
        let o = a.discover(&t.key.domain, t).unwrap().remove(0);
        a.submit(&t.key.domain, t, &o).unwrap()
    }
    fn dispatch(&self, f: &Fixture, id: u8, mode: ContinuationMode) -> InvocationHistory {
        let t = self.task(f, id, mode);
        let architect::Submission::Dispatched(c) = self.submit(&t) else {
            panic!("dispatch failed")
        };
        let h = self.local.history_for(&t);
        assert_eq!(h.correlation().unwrap(), c);
        h
    }
}
fn accepted(l: &Local, h: &InvocationHistory) -> SignedControl {
    let c = h.correlation().unwrap();
    let Invocation::Accepted {
        correlation,
        barrier,
    } = l.invoke(h).unwrap()
    else {
        panic!("expected acceptance")
    };
    assert_eq!(correlation, c);
    if !l.local_data {
        l.record_barrier(&barrier).unwrap();
    }
    assert_eq!(l.node_history(&c).barrier.as_ref(), Some(&barrier));
    barrier
}
fn recovery_for(h: &InvocationHistory, now: u64) -> SignedRecoveryBinding {
    let confirmation_digest =
        h.confirmation
            .as_ref()
            .and_then(|c| match &c.response.message.body {
                ControlBody::NodeConfirmation(c)
                    if c.outcome == ConfirmationOutcomeKind::Confirmed =>
                {
                    Some(digest(c).unwrap())
                }
                _ => None,
            });
    let mut b = recovery(
        &h.hold,
        now,
        confirmation_digest,
        h.intent.as_ref().map(|i| digest(i).unwrap()),
    );
    b.body.start_evidence_digest = h.barrier.as_ref().map(|s| digest(s).unwrap());
    b.signature = signature(&b.body);
    b
}
fn original_stop(l: &Local, c: &LeaseCorrelation) -> (ReleaseProof, SignedControl) {
    let h = l.node_history(c);
    let p = l.proof(&h, StopEvidence::Stopped, None).unwrap();
    l.record_stop(&h, &p).unwrap();
    let receipt = l.grid_settle(&h, &p).unwrap();
    (p, receipt)
}

#[test]
fn real_grid_two_domains_durable_barrier_receipt_and_quota() {
    let h = Harness::new(Some(2000), true, false);
    let l = &h.local;
    let b = h.b.as_ref().unwrap();
    let reg = worker::registration(
        h.a.inventory.worker,
        h.a.inventory.host,
        GRID,
        &mut Observe { local: l.clone() },
    )
    .unwrap();
    assert_eq!(reg.snapshot.charges.charges.0.len(), 0);
    let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let c = e.correlation().unwrap();
    assert_eq!(l.with_node(|n| n.effects), 0); // delivery is not physical effect
    let barrier = accepted(l, &e);
    let before = l.with_node(|n| n.store.bytes());
    assert_eq!(l.invoke(&e).unwrap(), Invocation::Existing);
    let exact = l.node_history(&c);
    let claims = l.with_node(|n| n.claims);
    assert_eq!(l.invoke(&exact).unwrap(), Invocation::Existing);
    assert_eq!(l.with_node(|n| n.claims), claims);
    assert_eq!(l.with_node(|n| n.store.bytes()), before);
    assert_eq!(l.with_node(|n| n.effects), 1);
    // Same worker and same physical pools may accept additional quota.
    l.refresh();
    let second = h.dispatch(b, 2, ContinuationMode::OriginalProcessOnly);
    let c2 = second.correlation().unwrap();
    assert_eq!(c.placement.worker, c2.placement.worker);
    accepted(l, &second);
    l.refresh();
    let third = h.dispatch(&h.a, 3, ContinuationMode::OriginalProcessOnly);
    accepted(l, &third);
    l.refresh();
    let fourth = h.dispatch(b, 4, ContinuationMode::OriginalProcessOnly);
    accepted(l, &fourth);
    l.refresh();
    let fifth = h.task(&h.a, 5, ContinuationMode::OriginalProcessOnly);
    assert!(h
        .architect(&h.a)
        .discover(&fifth.key.domain, &fifth)
        .unwrap()
        .is_empty());
    assert_eq!(l.with_node(|n| n.snapshot().charges.charges.0.len()), 4);
    assert_eq!(l.with_node(|n| n.effects), 4);
    assert!(l.proof(&exact, StopEvidence::Missing, None).is_err());
    let (p, receipt) = original_stop(l, &c);
    assert_eq!(
        architect::validate_terminal(&exact.hold, &exact.release_records(), p.signed(), &receipt)
            .unwrap(),
        Some(d(96))
    );
    // G settlement does not release N. Denied receipt read leaves charge.
    let bytes = l.with_node(|n| n.store.bytes());
    let grid_bytes = l.grid_bytes();
    assert_eq!(
        l.receipt(&c, ReadFault::Denied),
        Err(worker::Error::Uncertain)
    );
    assert_eq!(l.with_node(|n| n.store.bytes()), bytes);
    assert_eq!(l.grid_bytes(), grid_bytes);
    assert_eq!(l.with_node(|n| n.snapshot().charges.charges.0.len()), 4);
    assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), receipt);
    let settled = l.with_node(|n| n.store.bytes());
    assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), receipt);
    assert_eq!(l.with_node(|n| n.store.bytes()), settled);
    assert_eq!(l.with_node(|n| n.settlements), 1);
    assert_eq!(
        l.with_node(|n| n.store.row(&c2).unwrap().state),
        State::Running
    );
    assert_eq!(l.node_history(&c).barrier, Some(barrier));
    l.refresh();
    assert_eq!(
        h.architect(&h.a)
            .discover(&fifth.key.domain, &fifth)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn adversarial_preinvoke_and_post_barrier_edges() {
    for fault in [
        Fault::Deny,
        Fault::WrongReport,
        Fault::RevokedAfterBarrier,
        Fault::OwnerChangedAfterBarrier,
        Fault::HoldChangedAfterBarrier,
        Fault::UtcAfterBarrier,
        Fault::MonoAfterBarrier,
        Fault::ClockRollback,
        Fault::UnavailableAfterBarrier,
        Fault::WrongBarrier,
    ] {
        let h = Harness::new(Some(2000), false, false);
        let l = &h.local;
        let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let c = e.correlation().unwrap();
        let before = l.with_node(|n| {
            n.fault = fault;
            n.store.bytes()
        });
        let result = l.invoke(&e);
        assert_eq!(l.with_node(|n| n.effects), 0, "{fault:?}");
        if matches!(fault, Fault::Deny | Fault::WrongReport) {
            assert!(result.is_err());
            assert_eq!(l.with_node(|n| n.store.bytes()), before);
        } else {
            assert_eq!(result.unwrap(), Invocation::Uncertain(c.clone()));
            assert_eq!(
                l.with_node(|n| n.store.row(&c).unwrap().state),
                State::Unknown
            );
            assert!(l.with_node(|n| n.store.row(&c).unwrap().receipt.is_none()));
            l.with_node(|n| {
                n.fault = Fault::None;
                n.authority = AuthorityState::Current;
            });
            advance(&l.clock, NOW + 1);
            let _ = l.invoke(&e);
            assert_eq!(l.with_node(|n| n.effects), 0);
        }
    }
    let h = Harness::new(None, false, false);
    let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let l = &h.local;
    let before = l.with_node(|n| n.store.bytes());
    let mut bad = e.clone();
    bad.admission.signature.0 .0[0] ^= 1;
    assert!(l.invoke(&bad).is_err());
    let mut bad = e.clone();
    bad.intent.as_mut().unwrap().correlation.fence += 1;
    assert!(l.invoke(&bad).is_err());
    let mut bad = e.clone();
    bad.start.as_mut().unwrap().signature.0 .0[0] ^= 1;
    assert!(l.invoke(&bad).is_err());
    let mut bad = e.clone();
    bad.grant.body.session = d(99);
    bad.grant.signature = signature(&bad.grant.body);
    assert!(l.invoke(&bad).is_err());
    assert_eq!(l.with_node(|n| n.store.bytes()), before);
    assert_eq!(l.with_node(|n| n.effects), 0);
}

#[test]
fn duration_optional_cap_and_continuation_are_not_start_ttl() {
    for cap in [None, Some(48 * 60 * 60 * 1000)] {
        let h = Harness::new(cap, false, false);
        let l = &h.local;
        let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let c = e.correlation().unwrap();
        let s = accepted(l, &e);
        let ControlBody::ExecutionBarrier(b) = s.message.body else {
            panic!()
        };
        assert_eq!(b.runtime_deadline_ms, cap.map(|x| NOW + x));
        l.renew(NOW + 24 * 60 * 60 * 1000, |_| {});
        assert!(l.clock.0.get() > e.intent.as_ref().unwrap().dispatch_deadline_ms);
        l.with_node(|n| {
            n.authority = AuthorityState::Offline;
            n.tick(&c).unwrap();
        });
        assert_eq!(
            l.with_node(|n| n.store.row(&c).unwrap().state),
            State::Running
        );
        if let Some(cap) = cap {
            advance(&l.clock, NOW + cap);
            l.with_node(|n| n.tick(&c).unwrap());
        } else {
            l.with_node(|n| {
                n.authority = AuthorityState::Revoked;
                n.tick(&c).unwrap();
            });
        }
        assert_eq!(
            l.with_node(|n| n.store.row(&c).unwrap().state),
            State::CancelRequested
        );
        assert!(l.with_node(|n| n.store.row(&c).unwrap().receipt.is_none()));
    }
    let h = Harness::new(None, false, false);
    let l = &h.local;
    let e = h.dispatch(&h.a, 1, ContinuationMode::StopOnAuthorityLoss);
    let c = e.correlation().unwrap();
    accepted(l, &e);
    l.with_node(|n| {
        n.authority = AuthorityState::Offline;
        n.tick(&c).unwrap();
    });
    assert_eq!(
        l.with_node(|n| n.store.row(&c).unwrap().state),
        State::CancelRequested
    );
}

#[test]
fn authenticated_cancel_before_claim_and_late_receipt_never_release_new_fence() {
    let h = Harness::new(None, true, false);
    let l = &h.local;
    let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let c = e.correlation().unwrap();
    let command = l.g.borrow_mut().cancel(&e.task, &e.grant).unwrap();
    let mut wrong = command.clone();
    wrong.signature.0 .0[0] ^= 1;
    assert!(l.with_node(|n| Worker::new(n).cancel(&wrong)).is_err());
    l.with_node(|n| Worker::new(n).cancel(&command)).unwrap();
    assert!(l.invoke(&e).is_err());
    assert_eq!(l.with_node(|n| n.effects), 0);
    assert_eq!(
        l.with_node(|n| n.store.row(&c).unwrap().state),
        State::CancelRequested
    );
    // No effect cannot be asserted merely because no start was observed.
    let hist = l.node_history(&c);
    assert!(l.proof(&hist, StopEvidence::Missing, None).is_err());
    // A cancelled unresolved charge cannot be treated as free. Use a separate
    // fixture for the ordinary settled invocation and its later fence.
    let h = Harness::new(None, true, false);
    let l = &h.local;
    let b = h.dispatch(
        h.b.as_ref().unwrap(),
        2,
        ContinuationMode::OriginalProcessOnly,
    );
    let c2 = b.correlation().unwrap();
    accepted(l, &b);
    let (_, r) = original_stop(l, &c2);
    assert_eq!(l.receipt(&c2, ReadFault::None).unwrap(), r);
    l.refresh();
    let third = h.dispatch(&h.a, 3, ContinuationMode::OriginalProcessOnly);
    let c3 = third.correlation().unwrap();
    assert!(c3.fence > c2.fence);
    accepted(l, &third);
    assert_eq!(l.receipt(&c2, ReadFault::None).unwrap(), r);
    assert_eq!(
        l.with_node(|n| n.store.row(&c3).unwrap().state),
        State::Running
    );
}

#[test]
fn lost_barrier_and_receipt_recovery_after_revocation_and_reopen() {
    for effected in [false, true] {
        let h = Harness::new(Some(2000), false, false);
        let l = &h.local;
        let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let c = e.correlation().unwrap();
        l.with_node(|n| {
            n.fault = if effected {
                Fault::LostEffectResponse
            } else {
                Fault::UtcAfterBarrier
            }
        });
        assert_eq!(l.invoke(&e).unwrap(), Invocation::Uncertain(c.clone()));
        let original = l.with_node(|n| n.store.row(&c).unwrap().history.barrier.clone().unwrap());
        let mut history = e.clone();
        l.renew(NOW + 11000, |r| r.owners.clear());
        l.reopen_node().unwrap();
        let b = recovery_for(&history, l.clock.0.get());
        let recovered = l.recover_barrier(&history, &b).unwrap().unwrap();
        assert_eq!(recovered, original);
        let secret = l.custody.secret(&history.hold);
        l.g.borrow_mut()
            .record_barrier(&recovered, Some((&b, &secret)))
            .unwrap();
        history.barrier = Some(recovered);
        history.settlement_binding = Some(recovery_for(&history, l.clock.0.get()));
        let p = l
            .proof(
                &history,
                if effected {
                    StopEvidence::Stopped
                } else {
                    StopEvidence::NeverEffected
                },
                history.settlement_binding.as_ref(),
            )
            .unwrap();
        l.record_stop(&history, &p).unwrap();
        let original_receipt = l.grid_settle(&history, &p).unwrap();
        // Simulate loss of the settle response. No second settle/sign is needed.
        let g = l.grid_bytes();
        let n = l.with_node(|n| n.store.bytes());
        for f in [
            ReadFault::Denied,
            ReadFault::Unavailable,
            ReadFault::WrongCorrelation,
            ReadFault::Contradictory,
        ] {
            assert_eq!(l.receipt(&c, f), Err(worker::Error::Uncertain), "{f:?}");
            assert_eq!(l.grid_bytes(), g);
            assert_eq!(l.with_node(|n| n.store.bytes()), n);
        }
        l.with_node(|n| n.read_state = ReadState::Denied);
        assert_eq!(
            l.receipt(&c, ReadFault::None),
            Err(worker::Error::Uncertain)
        );
        l.with_node(|n| n.read_state = ReadState::Authorized);
        assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), original_receipt);
        let settled = l.with_node(|n| n.store.bytes());
        assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), original_receipt);
        assert_eq!(l.grid_bytes(), g);
        assert_eq!(l.with_node(|n| n.store.bytes()), settled);
        assert_eq!(l.with_node(|n| n.settlements), 1);
    }
}

#[test]
fn persistence_failure_before_and_after_effect_and_recovery_only() {
    for after in [false, true] {
        let h = Harness::new(None, false, false);
        let l = &h.local;
        let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let c = e.correlation().unwrap();
        let path = l.with_node(|n| n.store.dir().to_owned());
        let before = l.with_node(|n| n.store.bytes());
        assert!(matches!(node::Store::open(&path), Err(worker::Error::Busy)));
        if after {
            l.with_node(|n| n.fault = Fault::FailAfterEffect);
        } else {
            std::fs::write(path.join("pending"), b"interrupted").unwrap();
        }
        assert_eq!(l.invoke(&e).unwrap(), Invocation::Uncertain(c.clone()));
        assert_eq!(l.with_node(|n| n.effects), usize::from(after));
        assert!(l.with_node(|n| Worker::new(n).history(&c)).is_err());
        if after {
            l.reopen_node().unwrap();
            assert_eq!(
                l.with_node(|n| n.store.row(&c).unwrap().state),
                State::Unknown
            );
            assert_eq!(l.invoke(&e).unwrap(), Invocation::Existing);
            assert_eq!(l.with_node(|n| n.effects), 0);
        } else {
            assert_eq!(std::fs::read(path.join("state")).unwrap(), before);
            assert_eq!(l.reopen_node(), Err(worker::Error::Corrupt));
            assert_eq!(std::fs::read(path.join("pending")).unwrap(), b"interrupted");
        }
    }
}

#[test]
fn actual_child_exit_positive_evidence_not_timeout() {
    let h = Harness::new(None, false, false);
    let l = &h.local;
    let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let c = e.correlation().unwrap();
    l.with_node(|n| n.launch_child = true);
    accepted(l, &e);
    let hist = l.node_history(&c);
    assert!(l.proof(&hist, StopEvidence::Missing, None).is_err());
    l.with_node(|n| assert!(n.child.take().unwrap().wait().unwrap().success()));
    let (_, receipt) = original_stop(l, &c);
    assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), receipt);
    assert_eq!(l.with_node(|n| n.effects), 1);
}

#[test]
fn crash_helper() {
    let Some(path) = std::env::var_os("LOXI_TEST_CRASH_DIR") else {
        return;
    };
    let h = Harness::in_temp(Temp(PathBuf::from(path)), None, false, false);
    let e = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    h.local.with_node(|n| n.fault = Fault::CrashAfterEffect);
    let _ = h.local.invoke(&e);
    panic!("fixture did not crash");
}

#[test]
fn abrupt_process_exit_after_durable_barrier_never_replays() {
    let tmp = Temp::new();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_helper", "--nocapture"])
        .env("LOXI_TEST_CRASH_DIR", &tmp.0)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    let dir = tmp.0.join("synthetic-node");
    assert_eq!(std::fs::read(dir.join("effect-marker")).unwrap(), b"one");
    let store = node::Store::open(&dir).unwrap();
    let h = store.rows[0].history.clone();
    assert!(h.barrier.is_some());
    assert_eq!(store.rows[0].state, State::Unknown);
    let f = fixture_for_duration("domain-a", "execute", 8, 3, 27, None);
    let custody = Arc::new(Custody {
        dir: tmp.custody(),
        mode: AtomicU8::new(0),
    });
    let mut n = Node::new(
        store,
        Rc::new(RefCell::new(registry(&f, custody))),
        ManualClock::new(),
        f,
    );
    n.recovery_only = true;
    assert_eq!(
        Worker::new(&mut n).invoke(&h).unwrap(),
        Invocation::Existing
    );
    assert_eq!(n.effects, 0);
    assert_eq!(std::fs::read(dir.join("effect-marker")).unwrap(), b"one");
}

struct FenceBridge {
    local: Local,
    original: InvocationHistory,
}
impl grid::RecoveryTransport for FenceBridge {
    fn fence_never_confirmed(
        &mut self,
        a: grid::RecoveryAssignment<'_>,
    ) -> grid::Result<SignedControl> {
        if a.hold != &self.original.hold || a.confirm_request != &self.original.confirm_request {
            return Err(grid::Error::Unauthorized);
        }
        self.local
            .with_node(|n| {
                Worker::new(n).fence_never_confirmed(&self.original, a.recovery, a.fence)
            })
            .map_err(node::grid_error)
    }
}

#[test]
fn lost_role6_and_positive_never_confirmed_fence() {
    for lost in [true, false] {
        let h = Harness::new(None, false, false);
        let l = &h.local;
        let t = h.task(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        l.with_node(|n| {
            n.fault = if lost {
                Fault::LostConfirmation
            } else {
                Fault::Deny
            }
        });
        assert!(matches!(h.submit(&t), architect::Submission::Uncertain(_)));
        let original = l.history_for(&t);
        assert!(original.confirmation.is_none());
        assert_eq!(l.with_node(|n| n.effects), 0);
        l.renew(NOW + 11_000, |r| r.owners.clear());
        l.with_node(|n| n.fault = Fault::None);
        let b = recovery_for(&original, l.clock.0.get());
        let secret = l.custody.secret(&original.hold);
        let c = original.correlation().unwrap();
        if lost {
            let response = l.node_history(&c).confirmation.unwrap().response;
            let before = l.with_node(|n| n.store.bytes());
            // Role13 races the lost positive role6. It must recover the exact
            // original wrapper without writing a new tombstone or freeing N.
            assert_eq!(
                l.g.borrow_mut()
                    .fence_never_confirmed(
                        &b,
                        &secret,
                        &mut FenceBridge {
                            local: l.clone(),
                            original: original.clone()
                        }
                    )
                    .unwrap(),
                ConfirmationOutcome::Existing
            );
            assert_eq!(l.node_history(&c).confirmation.unwrap().response, response);
            assert_eq!(l.with_node(|n| n.store.bytes()), before);
            assert_eq!(l.with_node(|n| n.snapshot().charges.charges.0.len()), 1);
        } else {
            assert!(l.with_node(|n| Worker::new(n).history(&c)).is_err());
            l.g.borrow_mut()
                .fence_never_confirmed(
                    &b,
                    &secret,
                    &mut FenceBridge {
                        local: l.clone(),
                        original: original.clone(),
                    },
                )
                .unwrap();
        }
        let mut current = l.node_history(&c);
        assert_eq!(current.confirmation.as_ref().unwrap().fence.is_none(), lost);
        assert!(l.proof(&current, StopEvidence::Missing, None).is_err());
        // The rejected row uses the original role13 binding in its history;
        // a positive confirmation instead requires a fresh recovery binding.
        if lost {
            current.settlement_binding = Some(recovery_for(&current, l.clock.0.get()));
        }
        let p = l
            .proof(&current, StopEvidence::NeverEnqueued, None)
            .unwrap();
        l.record_stop(&current, &p).unwrap();
        let receipt = l.grid_settle(&current, &p).unwrap();
        assert_eq!(l.receipt(&c, ReadFault::None).unwrap(), receipt);
        assert_eq!(l.with_node(|n| n.effects), 0);
    }
}

fn data_context(r: &DataRequest<'_>, purpose: Purpose, now: u64) -> CredentialContext {
    let mut c = context(
        &r.history.task.key.domain.0 .0,
        purpose,
        Audience::DataPlane,
    );
    c.validity = Validity {
        issued_ms: now,
        expires_ms: now + 400,
    };
    c
}
fn ticket(
    r: &DataRequest<'_>,
    id: u8,
    phase: DataPhase,
    p: PayloadRef,
    now: u64,
) -> SignedDataTicket {
    let body = DataTicket {
        context: data_context(
            r,
            if r.target.access == DataAccess::Read {
                Purpose::DataAccess
            } else {
                Purpose::StageWrite
            },
            now,
        ),
        ticket: TicketId([id; 16]),
        correlation: LeaseCorrelation::from_hold(&r.history.hold).unwrap(),
        confirmation_digest: r.history.intent.as_ref().unwrap().confirmation_digest,
        intent_digest: digest(r.history.intent.as_ref().unwrap()).unwrap(),
        start_evidence_digest: r.history.barrier.as_ref().map(|b| digest(b).unwrap()),
        phase,
        max_execution_ms: r.history.intent.as_ref().unwrap().max_execution_ms,
        access: r.target.access,
        target: digest(r.target).unwrap(),
        limit_bytes: 64,
        payload: p,
    };
    SignedDataTicket {
        signature: signature(&body),
        body,
    }
}
fn publication(r: &DataRequest<'_>, id: u8, p: PayloadRef, now: u64) -> SignedResultCommit {
    let body = ResultCommit {
        context: data_context(r, Purpose::ResultPublication, now),
        commit: TicketId([id; 16]),
        correlation: LeaseCorrelation::from_hold(&r.history.hold).unwrap(),
        confirmation_digest: r.history.intent.as_ref().unwrap().confirmation_digest,
        intent_digest: digest(r.history.intent.as_ref().unwrap()).unwrap(),
        start_evidence_digest: digest(r.history.barrier.as_ref().unwrap()).unwrap(),
        target: digest(r.target).unwrap(),
        staged_digest: p.content,
        payload: p,
    };
    SignedResultCommit {
        signature: signature(&body),
        body,
    }
}

#[test]
fn actual_grid_data_gate_first_effect_and_separate_publication() {
    let h = Harness::new(Some(2000), false, true);
    let l = &h.local;
    let pre = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let c = pre.correlation().unwrap();
    let provider = l.with_node(|n| n.data.as_ref().unwrap().provider.clone());
    let r = DataRequest {
        history: &pre,
        target: &h.a.read_target,
    };
    let input = payload(&h.a, false, INPUT);
    let t = ticket(&r, 1, DataPhase::PreBarrierRead, input.clone(), NOW);
    l.with_node(|n| {
        let mut w = Worker::new(n);
        assert!(w.read(&r, &t).is_err());
        let mut wrong = t.clone();
        wrong.signature.0 .0[0] ^= 1;
        assert!(w.issue(&r, &wrong).is_err());
        let mut wrong = t.clone();
        wrong.body.context.audience_id = ServiceId([99; 16]);
        wrong.signature = signature(&wrong.body);
        assert!(w.issue(&r, &wrong).is_err());
        let mut wrong = t.clone();
        wrong.body.payload = payload(&h.a, false, b"foreign");
        wrong.signature = signature(&wrong.body);
        assert!(w.issue(&r, &wrong).is_err());
        let mut wrong = t.clone();
        wrong.body.correlation.fence += 1;
        wrong.signature = signature(&wrong.body);
        assert!(w.issue(&r, &wrong).is_err());
        assert_eq!(w.issue(&r, &t).unwrap(), t);
        assert!(w.issue(&r, &t).is_err());
        assert_eq!(w.read(&r, &t).unwrap(), INPUT);
        assert!(w.read(&r, &t).is_err());
    });
    assert_eq!(provider.borrow().reads, 1);
    assert_eq!(l.with_node(|n| n.effects), 0);
    accepted(l, &pre); // Actual F2 FirstEffectRead happens inside the opaque Node permit.
    assert_eq!(l.with_node(|n| n.effects), 1);
    assert_eq!(provider.borrow().reads, 2);
    let hist = l.node_history(&c);
    let rr = DataRequest {
        history: &hist,
        target: &h.a.read_target,
    };
    let sr = DataRequest {
        history: &hist,
        target: &h.a.stage_target,
    };
    let pr = DataRequest {
        history: &hist,
        target: hist.task.requirement.result_target.as_ref().unwrap(),
    };
    let out = payload(&h.a, true, OUTPUT);
    let stage = ticket(&sr, 3, DataPhase::Active, out.clone(), NOW);
    let commit = publication(&pr, 40, out.clone(), NOW);
    l.with_node(|n| {
        let mut w = Worker::new(n);
        assert!(w.read(&r, &t).is_err());
        let first = ticket(&rr, 2, DataPhase::FirstEffectRead, input, NOW);
        assert!(w.issue(&rr, &first).is_err());
        assert!(w.read(&rr, &first).is_err());
        assert!(w.stage(&sr, &stage, OUTPUT).is_err());
        let mut foreign = h.a.stage_target.clone();
        foreign.scope_descriptor = d(99);
        let fr = DataRequest {
            history: &hist,
            target: &foreign,
        };
        let ft = ticket(&fr, 30, DataPhase::Active, out.clone(), NOW);
        assert!(w.issue(&fr, &ft).is_err());
        assert_eq!(w.issue(&sr, &stage).unwrap(), stage);
        assert!(w.stage(&sr, &stage, b"wrong!").is_err());
        w.stage(&sr, &stage, OUTPUT).unwrap();
        assert!(w.stage(&sr, &stage, OUTPUT).is_err());
        assert!(w.publish(&sr, &commit).is_err());
        w.publish(&pr, &commit).unwrap();
        assert!(w.publish(&pr, &commit).is_err());
        for id in 4..13 {
            let next = ticket(&sr, id, DataPhase::Active, out.clone(), NOW);
            w.issue(&sr, &next).unwrap();
            w.stage(&sr, &next, OUTPUT).unwrap();
        }
        let over = ticket(&sr, 13, DataPhase::Active, out, NOW);
        w.issue(&sr, &over).unwrap();
        assert!(w.stage(&sr, &over, OUTPUT).is_err());
    });
    assert_eq!(provider.borrow().stages, 10);
    assert_eq!(provider.borrow().publications, 1);
    assert_eq!(l.with_node(|n| n.effects), 1);
}

#[test]
fn current_data_after_old_ttl_optional_cap_and_revocation() {
    for cap in [None, Some(48 * 60 * 60 * 1000)] {
        let h = Harness::new(cap, false, true);
        let l = &h.local;
        let pre = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let c = pre.correlation().unwrap();
        accepted(l, &pre);
        let hist = l.node_history(&c);
        let r = DataRequest {
            history: &hist,
            target: &h.a.read_target,
        };
        let input = payload(&h.a, false, INPUT);
        let later = NOW + 24 * 60 * 60 * 1000;
        l.renew(later, |_| {});
        assert!(later > hist.intent.as_ref().unwrap().dispatch_deadline_ms);
        let fresh = ticket(&r, 4, DataPhase::Active, input.clone(), later);
        l.with_node(|n| {
            let mut w = Worker::new(n);
            w.issue(&r, &fresh).unwrap();
            assert_eq!(w.read(&r, &fresh).unwrap(), INPUT);
        });
        if let Some(duration) = cap {
            // Monotonic cap while UTC is frozen at a still-valid authority horizon.
            l.clock.1.set(duration);
        } else {
            l.with_node(|n| n.authority = AuthorityState::Revoked);
        }
        let next = ticket(&r, 5, DataPhase::Active, input, later);
        assert!(l.with_node(|n| Worker::new(n).issue(&r, &next)).is_err());
        assert!(l.with_node(|n| n.store.row(&c).unwrap().receipt.is_none()));
        assert_eq!(
            l.with_node(|n| n.data.as_ref().unwrap().provider.borrow().reads),
            2
        );
    }
}

#[test]
fn pre_effect_expired_ticket_and_corrupt_payload_never_disclosed() {
    for corrupt in [false, true] {
        let h = Harness::new(None, false, true);
        let l = &h.local;
        let pre = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
        let r = DataRequest {
            history: &pre,
            target: &h.a.read_target,
        };
        let t = ticket(
            &r,
            1,
            DataPhase::PreBarrierRead,
            payload(&h.a, false, INPUT),
            NOW,
        );
        l.with_node(|n| Worker::new(n).issue(&r, &t)).unwrap();
        if corrupt {
            l.with_node(|n| n.data.as_ref().unwrap().provider.borrow_mut().corrupt = true)
        } else {
            advance(&l.clock, t.body.context.validity.expires_ms)
        };
        assert!(l.with_node(|n| Worker::new(n).read(&r, &t)).is_err());
        assert!(l.with_node(|n| Worker::new(n).read(&r, &t)).is_err());
        assert_eq!(
            l.with_node(|n| n.data.as_ref().unwrap().provider.borrow().reads),
            usize::from(corrupt)
        );
        assert_eq!(l.with_node(|n| n.effects), 0);
    }
}

#[test]
fn result_without_private_stage_is_uncertain_and_not_replayed() {
    let h = Harness::new(None, false, true);
    let l = &h.local;
    let pre = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let c = pre.correlation().unwrap();
    accepted(l, &pre);
    let hist = l.node_history(&c);
    let r = DataRequest {
        history: &hist,
        target: hist.task.requirement.result_target.as_ref().unwrap(),
    };
    let commit = publication(&r, 40, payload(&h.a, true, OUTPUT), NOW);
    assert!(l
        .with_node(|n| Worker::new(n).publish(&r, &commit))
        .is_err());
    assert!(l
        .with_node(|n| Worker::new(n).publish(&r, &commit))
        .is_err());
    assert_eq!(
        l.with_node(|n| n.data.as_ref().unwrap().provider.borrow().publications),
        0
    );
    assert!(l.with_node(|n| n.store.row(&c).unwrap().receipt.is_none()));
}

#[test]
fn contradictory_role13_cannot_replace_existing_charge_or_history() {
    let h = Harness::new(None, false, false);
    let l = &h.local;
    let t = h.task(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    l.with_node(|n| n.fault = Fault::LostConfirmation);
    assert!(matches!(h.submit(&t), architect::Submission::Uncertain(_)));
    let original = l.history_for(&t);
    let c = original.correlation().unwrap();
    l.renew(NOW + 11_000, |r| r.owners.clear());
    l.with_node(|n| n.fault = Fault::None);
    let current = l.node_history(&c);
    let before = l.with_node(|n| n.store.bytes());
    let revision = l.with_node(|n| n.store.revision);
    let charges = l.with_node(|n| n.snapshot().charges);
    for different_hold in [true, false] {
        let mut bad = original.clone();
        if different_hold {
            // A contradictory hold with the same TaskKey/lease/fence and
            // different commitment. Rebind all structural preimages.
            bad.hold.recovery_commitment = d(99);
        }
        let ControlBody::ConfirmRequest(mut req) = bad.confirm_request.message.body.clone() else {
            panic!()
        };
        req.correlation = bad.correlation().unwrap();
        bad.confirm_request = control(
            ControlBody::ConfirmRequest(req.clone()),
            bad.hold.placement.host,
            original.confirm_request.message.context.validity.issued_ms,
            original.confirm_request.message.context.validity.expires_ms,
        );
        bad.validate().unwrap();
        let b = recovery_for(&bad, l.clock.0.get());
        let f = control(
            ControlBody::RecoveryFenceRequest(RecoveryFenceRequest {
                correlation: bad.correlation().unwrap(),
                confirm_request_digest: digest(&req).unwrap(),
                recovery_binding_digest: digest(&b).unwrap(),
            }),
            bad.hold.placement.host,
            l.clock.0.get(),
            l.clock.0.get() + 200,
        );
        l.with_node(|n| {
            let v = worker::NodeIntegration::authenticate_fence(n, &bad, &b, &f).unwrap();
            let err = NodeCustody::fence_never_confirmed(
                n,
                &bad.hold,
                &v.original,
                &v.recovery,
                &v.fence,
            )
            .unwrap_err();
            assert_eq!(
                err,
                if different_hold {
                    worker::Error::Correlation
                } else {
                    worker::Error::Conflict
                }
            );
            assert!(Worker::new(n).fence_never_confirmed(&bad, &b, &f).is_err());
            assert_eq!(n.store.bytes(), before);
            assert_eq!(n.store.revision, revision);
            assert_eq!(n.snapshot().charges, charges);
            assert_eq!(n.effects, 0);
            // Even direct fixture update must not replace this TaskKey.
            let mut replacement = n.store.row(&c).unwrap().clone();
            replacement.history.hold = bad.hold.clone();
            replacement.history.confirm_request = bad.confirm_request.clone();
            assert_eq!(n.store.update(replacement), Err(worker::Error::Conflict));
        });
    }
    assert_eq!(l.node_history(&c), current);
    assert_eq!(l.with_node(|n| n.store.bytes()), before);
}

#[test]
fn lost_dispatch_response_retains_exact_hold_and_never_resends() {
    let h = Harness::new(None, false, false);
    let l = &h.local;
    let t = h.task(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let mut a = h.architect(&h.a);
    let offer = a.discover(&t.key.domain, &t).unwrap().remove(0);
    l.drop_dispatch.set(true);
    let architect::Submission::Uncertain(Some(c)) = a.submit(&t.key.domain, &t, &offer).unwrap()
    else {
        panic!("expected uncertain dispatch")
    };
    let sent = l.history_for(&t);
    assert_eq!(sent.correlation().unwrap(), c);
    assert!(sent.intent.is_some() && sent.start.is_some());
    assert_eq!(
        a.status(&t.key.domain, &t).unwrap().unwrap().state,
        TaskState::Unknown
    );
    let bytes = l.with_node(|n| n.store.bytes());
    let gb = l.grid_bytes();
    l.drop_dispatch.set(false);
    assert_eq!(
        a.submit(&t.key.domain, &t, &offer).unwrap(),
        architect::Submission::Existing
    );
    assert_eq!(l.dispatch_calls.get(), 1);
    assert_eq!(l.grid_bytes(), gb);
    assert_eq!(l.with_node(|n| n.store.bytes()), bytes);
    assert_eq!(l.with_node(|n| n.snapshot().charges.charges.0.len()), 1);
    // Transport error is not proof of no effect or release. The delayed
    // exact original start cannot create a barrier at its exclusive expiry.
    advance(&l.clock, sent.intent.as_ref().unwrap().dispatch_deadline_ms);
    assert!(l.invoke(&sent).is_err());
    assert_eq!(l.with_node(|n| n.effects), 0);
    assert_eq!(l.with_node(|n| n.claims), 0);
    assert!(l.node_history(&c).barrier.is_none());
    assert!(l.with_node(|n| n.store.row(&c).unwrap().receipt.is_none()));
    assert_eq!(l.with_node(|n| n.store.bytes()), bytes);
}

#[test]
fn actual_grid_rejects_foreign_peer_and_previous_connection() {
    let h = Harness::new(None, false, true);
    let l = &h.local;
    // Another enrolled Node, not a fabricated session handle. Its distinct
    // domain avoids changing the original task's exact offer.
    let foreign = fixture_for_duration("domain-peer", "execute", 9, 4, 29, None);
    let r = registry(&foreign, l.custody.clone());
    l.renew(NOW, |current| {
        current.policies.extend(r.policies);
        current.profiles.extend(r.profiles);
        current.workers.extend(r.workers);
        current.control_keys.extend(r.control_keys);
    });
    let old = l.handle.borrow().clone().unwrap();
    l.g.borrow_mut().disconnect(&old).unwrap();
    l.refresh();
    let peer = {
        let mut g = l.g.borrow_mut();
        let challenge = g.challenge(foreign.inventory.worker).unwrap();
        let reg = l.registry.borrow();
        register_against(
            &mut g,
            &foreign,
            foreign.snapshot.clone(),
            NOW,
            challenge,
            &reg.workers[&foreign.inventory.worker].executors,
        )
    };
    let current = l.handle.borrow().clone().unwrap();
    assert_ne!(old.connection(), current.connection());
    assert_ne!(peer.worker(), current.worker());
    let pre = h.dispatch(&h.a, 1, ContinuationMode::OriginalProcessOnly);
    let r = DataRequest {
        history: &pre,
        target: &h.a.read_target,
    };
    let t = ticket(
        &r,
        1,
        DataPhase::PreBarrierRead,
        payload(&h.a, false, INPUT),
        NOW,
    );
    l.with_node(|n| {
        for handle in [peer, old] {
            n.data.as_mut().unwrap().peer_override = Some(handle);
            let before = n.store.bytes();
            assert!(Worker::new(n).issue(&r, &t).is_err());
            assert!(Worker::new(n).read(&r, &t).is_err());
            assert_eq!(n.store.bytes(), before);
            assert_eq!(n.data.as_ref().unwrap().provider.borrow().reads, 0);
            assert_eq!(n.effects, 0);
        }
        n.data.as_mut().unwrap().peer_override = None;
        assert_eq!(Worker::new(n).issue(&r, &t).unwrap(), t);
        assert_eq!(Worker::new(n).read(&r, &t).unwrap(), INPUT);
        assert_eq!(n.data.as_ref().unwrap().provider.borrow().reads, 1);
        assert_eq!(n.effects, 0);
    });
}
