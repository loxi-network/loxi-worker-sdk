//! Synthetic same-Node effect adapter; actual Grid F2 APIs mediate all operations.
use super::*;
use crate::{DATA, INPUT, OUTPUT};

#[derive(Clone)]
pub struct DataBridge {
    grid: Rc<RefCell<grid::Grid<ManualClock>>>,
    handle: Rc<RefCell<Option<grid::SessionHandle>>>,
    path: PathBuf,
    pub provider: Rc<RefCell<Provider>>,
    pub peer_override: Option<grid::SessionHandle>,
}
impl DataBridge {
    pub fn new(
        grid: Rc<RefCell<grid::Grid<ManualClock>>>,
        handle: Rc<RefCell<Option<grid::SessionHandle>>>,
        path: PathBuf,
    ) -> Self {
        Self {
            grid,
            handle,
            path,
            provider: Rc::new(RefCell::new(Provider::default())),
            peer_override: None,
        }
    }
    fn handle(&self) -> Result<grid::SessionHandle> {
        self.peer_override
            .clone()
            .or_else(|| self.handle.borrow().clone())
            .ok_or(Error::Unauthorized)
    }
    fn gate<'a>(
        &self,
        n: &'a mut Node,
        r: &'a DataRequest<'a>,
        action: grid::EffectAction,
        permit: Option<&'a Permit>,
    ) -> Result<Gate<'a>> {
        let h = r.history;
        let (policy, revision, watermark) = {
            let reg = n.registry.borrow();
            (
                reg.policies[&h.task.key.domain].clone(),
                reg.revision,
                reg.confirmed_through_ms,
            )
        };
        Ok(Gate {
            node: n,
            request: r,
            scope: grid::EffectScope {
                correlation: h.correlation()?,
                owner_session: h.grant.body.session,
                semantic_digest: h.task.semantic_digest()?,
                intent_digest: digest(h.intent.as_ref().ok_or(Error::Correlation)?)?,
                start_evidence_digest: h.barrier.as_ref().map(digest).transpose()?,
                action,
            },
            checkpoint: grid::ReadCheckpoint {
                grid: super::super::GRID,
                registry_revision: revision,
                snapshot: sha(&std::fs::read(self.path.join("state.v1"))?),
            },
            policy,
            watermark,
            permit,
        })
    }
}
struct Gate<'a> {
    node: &'a mut Node,
    request: &'a DataRequest<'a>,
    scope: grid::EffectScope,
    checkpoint: grid::ReadCheckpoint,
    policy: DomainPolicy,
    watermark: u64,
    permit: Option<&'a Permit>,
}
impl Gate<'_> {
    fn phase(&self) -> Result<(DataPhase, Option<u64>)> {
        self.node.check_current()?;
        let row = self.node.store.row(&self.scope.correlation)?;
        if row.history != *self.request.history {
            return Err(Error::Correlation);
        }
        if row.cap_mono.is_some_and(|d| self.node.mono() >= d) {
            return Err(Error::Stale);
        }
        match row.state {
            State::Confirmed if row.history.barrier.is_none() => {
                self.node.check_start(&row.history)?;
                Ok((DataPhase::PreBarrierRead, None))
            }
            State::Barrier => {
                let p = self.permit.ok_or(Error::Unauthorized)?;
                if p.correlation != self.scope.correlation
                    || Some(&p.barrier) != row.history.barrier.as_ref()
                    || self.node.now() < p.utc
                    || self.node.mono() < p.mono
                    || self.node.now() >= p.utc_end
                    || self.node.mono() >= p.mono_end
                {
                    return Err(Error::Stale);
                }
                self.node.verify_pair(&row.history)?;
                self.node.check_provider(&row.history.hold)?;
                Ok((DataPhase::FirstEffectRead, None))
            }
            State::Running if row.accepted.is_some() => Ok((DataPhase::Active, row.accepted)),
            _ => Err(Error::Unauthorized),
        }
    }
    fn verify(&self, s: &grid::EffectScope, records: &grid::EffectRecords<'_>) -> grid::Result<()> {
        let h = self.request.history;
        let o = &records.original;
        let credential = match (&s.action, &records.credential) {
            (
                grid::EffectAction::Issue(b, d)
                | grid::EffectAction::Read(b, d)
                | grid::EffectAction::Stage(b, d),
                grid::EffectCredential::Data(t, target),
            ) => b == &t.body && *d == digest(*t)? && *target == self.request.target,
            (grid::EffectAction::Publish(b, d), grid::EffectCredential::Result(t, target)) => {
                b == &t.body && *d == digest(*t)? && *target == self.request.target
            }
            _ => false,
        };
        if s != &self.scope
            || !credential
            || o.task != &h.task
            || o.grant != &h.grant
            || o.admission != &h.admission
            || o.hold != &h.hold
            || o.confirm_request != &h.confirm_request
            || o.confirmation != h.confirmation.as_ref().map(|c| &c.response)
            || o.intent != h.intent.as_ref()
            || o.start != h.start.as_ref()
            || o.barrier != h.barrier.as_ref()
            || records.current_policy != &self.policy
            || records.registry_revision != self.checkpoint.registry_revision
            || records.confirmed_through_ms != self.watermark
            || digest(&records.selection.offer)? != h.admission.body.offer_digest
        {
            return Err(grid::Error::Unauthorized);
        }
        self.phase().map_err(grid_error)?;
        Ok(())
    }
}
impl grid::EffectAuthority for Gate<'_> {
    fn with_effect(
        &mut self,
        s: &grid::EffectScope,
        r: &grid::EffectRecords<'_>,
        op: impl FnOnce(&mut dyn grid::EffectAccess) -> grid::Result<()>,
    ) -> grid::Result<()> {
        self.verify(s, r)?;
        op(self)
    }
}
impl grid::EffectAccess for Gate<'_> {
    fn revalidate(
        &mut self,
        s: &grid::EffectScope,
        r: &grid::EffectRecords<'_>,
        c: &grid::ReadCheckpoint,
    ) -> grid::Result<grid::EffectObservation> {
        self.verify(s, r)?;
        if c != &self.checkpoint {
            return Err(grid::Error::Unauthorized);
        }
        let (phase, accepted) = self.phase().map_err(grid_error)?;
        let now = self.node.now();
        Ok(grid::EffectObservation {
            time: grid::ReadTime {
                observed_ms: now,
                expires_ms: now + 50,
            },
            phase,
            first_effect_accepted_ms: accepted,
            current_scope_horizon_ms: now + 1000,
        })
    }
    fn mediate(
        &mut self,
        s: &grid::EffectScope,
        r: &grid::EffectRecords<'_>,
        effect: &mut dyn FnMut() -> grid::Result<()>,
    ) -> grid::Result<()> {
        self.verify(s, r)?;
        let (phase, _) = self.phase().map_err(grid_error)?;
        if phase == DataPhase::FirstEffectRead && !matches!(s.action, grid::EffectAction::Read(..))
        {
            return Err(grid::Error::Unauthorized);
        }
        effect()?;
        if phase == DataPhase::FirstEffectRead {
            let mut row = self
                .node
                .store
                .row(&s.correlation)
                .map_err(grid_error)?
                .clone();
            row.state = State::Running;
            row.accepted = Some(self.node.now());
            self.node.effects += 1;
            self.node.store.update(row).map_err(grid_error)?;
        }
        Ok(())
    }
}
#[derive(Default)]
pub struct Provider {
    pub reads: usize,
    pub stages: usize,
    pub publications: usize,
    pub corrupt: bool,
    staged: Option<(LeaseCorrelation, PayloadRef, Digest)>,
}
impl grid::LocalDataProvider for Provider {
    fn read(&mut self, e: grid::LocalDataEffect<'_>, max: usize) -> grid::Result<Vec<u8>> {
        assert_eq!(e.payload.content, sha(INPUT));
        assert_eq!(max, INPUT.len());
        self.reads += 1;
        Ok(if self.corrupt {
            b"wrong".to_vec()
        } else {
            INPUT.to_vec()
        })
    }
    fn stage(&mut self, e: grid::LocalDataEffect<'_>, bytes: &[u8]) -> grid::Result<()> {
        assert_eq!(e.phase, DataPhase::Active);
        assert_eq!(bytes, OUTPUT);
        self.stages += 1;
        self.staged = Some((e.correlation.clone(), e.payload.clone(), sha(bytes)));
        Ok(())
    }
    fn publish(
        &mut self,
        c: &SignedResultCommit,
        _: &DataTarget,
        _: u64,
        _: u64,
    ) -> grid::Result<()> {
        if self.staged.as_ref()
            != Some(&(
                c.body.correlation.clone(),
                c.body.payload.clone(),
                c.body.staged_digest,
            ))
        {
            return Err(grid::Error::Unauthorized);
        }
        self.publications += 1;
        Ok(())
    }
}
fn request<'a>(
    r: &'a DataRequest<'a>,
    handle: &'a grid::SessionHandle,
) -> grid::LiveEffectRequest<'a> {
    let h = r.history;
    grid::LiveEffectRequest {
        handle,
        task: &h.task,
        grant: &h.grant,
        admission: &h.admission,
        hold: &h.hold,
        intent: h.intent.as_ref().unwrap(),
    }
}
impl Node {
    pub fn record_delivery(&mut self, h: &InvocationHistory) -> Result<()> {
        self.check_start(h)?;
        let mut row = self.store.row(&h.correlation()?)?.clone();
        row.history = h.clone();
        self.store.update(row)
    }
    pub(super) fn first_effect_read(&mut self, p: Permit, h: &InvocationHistory) -> Result<()> {
        let bridge = self.data.clone().ok_or(Error::Unsupported)?;
        bridge
            .grid
            .borrow_mut()
            .record_barrier(&p.barrier, None)
            .map_err(map)?;
        let target = self.fixture.read_target.clone();
        let r = DataRequest {
            history: h,
            target: &target,
        };
        let t = crate::ticket(
            &r,
            2,
            DataPhase::FirstEffectRead,
            h.task.requirement.inputs.0[0].clone(),
            self.now(),
        );
        self.issue_data(&r, &t, Some(&p))?;
        let bytes = self.read_data(&r, &t, Some(&p))?;
        assert_eq!(bytes, INPUT);
        Ok(())
    }
    fn issue_data(
        &mut self,
        r: &DataRequest<'_>,
        t: &SignedDataTicket,
        p: Option<&Permit>,
    ) -> Result<SignedDataTicket> {
        let b = self.data.clone().ok_or(Error::Unsupported)?;
        let handle = b.handle()?;
        let mut gate = b.gate(
            self,
            r,
            grid::EffectAction::Issue(t.body.clone(), digest(t)?),
            p,
        )?;
        let out = b
            .grid
            .borrow_mut()
            .issue_local_ticket(
                &request(r, &handle),
                t,
                DATA,
                t.body.access,
                r.target,
                &t.body.payload,
                &mut gate,
            )
            .map_err(map);
        out
    }
    fn read_data(
        &mut self,
        r: &DataRequest<'_>,
        t: &SignedDataTicket,
        p: Option<&Permit>,
    ) -> Result<Vec<u8>> {
        let b = self.data.clone().ok_or(Error::Unsupported)?;
        let handle = b.handle()?;
        let mut gate = b.gate(
            self,
            r,
            grid::EffectAction::Read(t.body.clone(), digest(t)?),
            p,
        )?;
        let out = b
            .grid
            .borrow_mut()
            .read_local(
                &request(r, &handle),
                t,
                DATA,
                r.target,
                &t.body.payload,
                &mut gate,
                &mut *b.provider.borrow_mut(),
            )
            .map_err(map);
        out
    }
}
impl NodeDataGate for Node {
    fn issue(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket) -> Result<SignedDataTicket> {
        self.issue_data(r, t, None)
    }
    fn read(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket, max: usize) -> Result<Vec<u8>> {
        if t.body.payload.bytes > max as u64 {
            return Err(Error::Limit);
        }
        self.read_data(r, t, None)
    }
    fn stage(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket, bytes: &[u8]) -> Result<()> {
        let b = self.data.clone().ok_or(Error::Unsupported)?;
        let handle = b.handle()?;
        let mut gate = b.gate(
            self,
            r,
            grid::EffectAction::Stage(t.body.clone(), digest(t)?),
            None,
        )?;
        let out = b
            .grid
            .borrow_mut()
            .stage_local(
                &request(r, &handle),
                t,
                DATA,
                r.target,
                &t.body.payload,
                bytes,
                &mut gate,
                &mut *b.provider.borrow_mut(),
            )
            .map_err(map);
        out
    }
    fn publish(&mut self, r: &DataRequest<'_>, t: &SignedResultCommit) -> Result<()> {
        let b = self.data.clone().ok_or(Error::Unsupported)?;
        let handle = b.handle()?;
        let mut gate = b.gate(
            self,
            r,
            grid::EffectAction::Publish(t.body.clone(), digest(t)?),
            None,
        )?;
        let out = b
            .grid
            .borrow_mut()
            .publish_local(
                &request(r, &handle),
                t,
                DATA,
                r.target,
                &mut gate,
                &mut *b.provider.borrow_mut(),
            )
            .map_err(map);
        out
    }
}
