pub use crate::journal::{HistoricalConfirmation, InvocationHistory, SettlementEvidence};
use crate::{Error, Result};
use loxi_core::*;
use sha2::{Digest as _, Sha256};

/// Exact original role5 and placement preimages. The Node authenticates all
/// values and supplies its own time, local policy, N and authority evidence.
pub struct ConfirmationAssignment<'a> {
    pub hold: &'a Hold,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub request: &'a SignedControl,
    pub inputs: BindingInputs<'a>,
    pub evidence: PlacementEvidence<'a>,
}

pub struct VerifiedConfirmation<N: NodeCustody> {
    pub owner: N::VerifiedOwner,
    pub admission: N::VerifiedAdmission,
    pub request: N::VerifiedControl,
}
pub struct VerifiedStart<N: NodeCustody> {
    pub owner: N::VerifiedOwner,
    pub admission: N::VerifiedAdmission,
    pub confirmation: N::VerifiedControl,
    pub start: N::VerifiedControl,
}
pub struct VerifiedFence<N: NodeCustody> {
    pub original: N::VerifiedControl,
    pub recovery: N::VerifiedRecovery,
    pub fence: N::VerifiedControl,
}
pub struct VerifiedSettlement<N: NodeCustody> {
    pub proof: N::VerifiedRelease,
    pub receipt: N::VerifiedControl,
}

/// Mandatory integration with the single Node custody and physical gate.
/// Associated verified values are private to that integration; no SDK
/// constructor/default implementation authenticates them. The implementation
/// verifies the exact wrappers, independent identities, original journal,
/// current authority and continuity. Core custody operations must revalidate
/// under the actual serialized Node boundary, including after fsync.
/// Existing historical operations use fresh independent status/read scope,
/// never revive expired owner/start authorization. No returned boolean is a
/// permission. This trait adds authentication to the existing Core seam;
/// it does not add another ledger, scheduler or supervisor.
pub trait NodeIntegration:
    NodeCustody<Error = Error>
    + InvocationGate<Permit = <Self as NodeCustody>::InvocationPermit, Error = Error>
    + Sized
{
    fn authenticate_confirmation(
        &mut self,
        a: &ConfirmationAssignment<'_>,
    ) -> Result<VerifiedConfirmation<Self>>;
    fn authenticate_start(&mut self, history: &InvocationHistory) -> Result<VerifiedStart<Self>>;
    fn authenticate_fence(
        &mut self,
        history: &InvocationHistory,
        recovery: &SignedRecoveryBinding,
        fence: &SignedControl,
    ) -> Result<VerifiedFence<Self>>;
    fn authenticate_recovery(
        &mut self,
        history: &InvocationHistory,
        recovery: &SignedRecoveryBinding,
    ) -> Result<Self::VerifiedRecovery>;
    fn authenticate_cancel(&mut self, command: &SignedControl) -> Result<Self::VerifiedControl>;
    /// Independent positive stop/no-effect proof, exact durable history and
    /// current scope; a module result or timeout is never sufficient.
    fn authenticate_stop(
        &mut self,
        history: &InvocationHistory,
        proof: &ReleaseProof,
    ) -> Result<Self::VerifiedRelease>;
    /// Read the original Node history under authenticated current status
    /// scope. No reconstructed permit, no inference of no effect.
    fn read_history(&mut self, correlation: &LeaseCorrelation) -> Result<InvocationHistory>;
    /// Validate the original Grid proof/receipt pair and own durable positive
    /// stop/no-effect record against current historical-read authority. Do
    /// not require an expired proof to be reissued or make a fresh settlement
    /// authorization out of the historical binding.
    fn authenticate_settlement(
        &mut self,
        history: &InvocationHistory,
        evidence: &SettlementEvidence,
    ) -> Result<VerifiedSettlement<Self>>;
}

/// Adapter to Grid::read_worker_settlement, with its independent, currently
/// authenticated WorkerSettlement scope for this exact original worker/lease.
/// None is authenticated absence; denial, outage or partial read is an error.
/// No fresh settle, signing or mutation is allowed at this boundary.
pub trait SettlementChannel {
    fn read_settlement(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> Result<Option<SettlementEvidence>>;
}

/// An atomic authenticated Grid observation. Structural verification does not
/// establish availability or physical custody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub inventory: ResourceInventory,
    pub announcement: WorkerAnnouncement,
    pub snapshot: NodeSnapshot,
    pub challenge: SignedControl,
    pub report: SignedControl,
    pub observation: SignedControl,
}
impl Registration {
    pub fn validate(&self) -> Result<()> {
        self.challenge.validate()?;
        self.report.validate()?;
        self.observation.validate()?;
        let (
            ControlBody::RegistrationChallenge(c),
            ControlBody::NodeReport(r),
            ControlBody::GridObservation(o),
        ) = (
            &self.challenge.message.body,
            &self.report.message.body,
            &self.observation.message.body,
        )
        else {
            return Err(Error::Correlation);
        };
        o.bind(r, c, &self.announcement, &self.inventory, &self.snapshot)?;
        c.validity
            .live(self.report.message.context.validity.issued_ms, 0)?;
        Ok(())
    }
}

/// Adapter to Grid::observe_node using the actual authenticated session
/// handle. Registration and report signing remain at the Node, not the SDK.
pub trait RegistrationChannel {
    fn read_registration(&mut self, worker: WorkerId) -> Result<Registration>;
}
pub fn registration(
    worker: WorkerId,
    host: HostId,
    grid: ServiceId,
    channel: &mut impl RegistrationChannel,
) -> Result<Registration> {
    let r = channel.read_registration(worker)?;
    r.validate()?;
    if r.inventory.worker != worker || r.inventory.host != host || r.announcement.grid != grid {
        return Err(Error::Correlation);
    }
    Ok(r)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// First effect accepted by the Node gate; not a result, a process state,
    /// or evidence that a process is still running.
    Accepted {
        correlation: LeaseCorrelation,
        barrier: SignedControl,
    },
    Existing,
    Conflict,
    Uncertain(LeaseCorrelation),
}

/// Borrow the sole Node integration. No SDK-owned state can grant authority,
/// persist a physical charge, reconstruct a permit, or enforce a deadline.
pub struct Worker<'a, N> {
    node: &'a mut N,
}
impl<'a, N: NodeIntegration> Worker<'a, N> {
    pub fn new(node: &'a mut N) -> Self {
        Self { node }
    }

    pub fn confirm(&mut self, a: &ConfirmationAssignment<'_>) -> Result<SignedControl> {
        a.grant.validate()?;
        a.admission.validate()?;
        a.request.validate()?;
        a.hold.bind(&a.admission.body)?;
        let ControlBody::ConfirmRequest(request) = &a.request.message.body else {
            return Err(Error::Correlation);
        };
        request.bind(a.hold, &a.admission.body)?;
        if a.inputs.grant != &a.grant.body
            || a.inputs.request.key != a.hold.key
            || a.inputs.request.semantic_digest()? != a.hold.semantic_digest
        {
            return Err(Error::Correlation);
        }
        if a.inputs.request.requirement.policy.payment != PaymentPolicy::FreeOnly {
            return Err(Error::Unsupported);
        }
        a.evidence.bind(&a.inputs)?;
        a.admission
            .body
            .bind(&a.inputs, a.request.message.context.validity.issued_ms)?;
        let v = self.node.authenticate_confirmation(a)?;
        let signed = self
            .node
            .confirm(
                a.hold,
                &v.request,
                &v.owner,
                &v.admission,
                &a.inputs,
                &a.evidence,
            )
            .map_err(|_| Error::Uncertain)?;
        let result = (|| {
            signed.validate()?;
            let ControlBody::NodeConfirmation(c) = &signed.message.body else {
                return Err(Error::Correlation);
            };
            c.bind(request, a.hold, &a.admission.body, None)?;
            a.request.message.context.validity.live(c.committed_ms, 0)?;
            Ok(())
        })();
        result.map_err(|_: Error| Error::Uncertain)?;
        Ok(signed)
    }

    pub fn invoke(&mut self, history: &InvocationHistory) -> Result<Invocation> {
        history.validate()?;
        let original = history.start_records()?;
        let key = WorkerInvocationKey::from_hold(&history.hold)?;
        let correlation = history.correlation()?;
        // A known barrier can only be an authenticated status request. Do
        // not obtain new authority or ask custody for another permit.
        if history.barrier.is_some() || history.settlement_binding.is_some() {
            let current = self.history(&correlation)?;
            if current.task != history.task
                || current.grant != history.grant
                || current.admission != history.admission
                || current.hold != history.hold
                || current.confirm_request != history.confirm_request
                || current.confirmation != history.confirmation
                || current.intent != history.intent
                || current.start != history.start
                || current.barrier != history.barrier
                || (history.settlement_binding.is_some()
                    && current.settlement_binding != history.settlement_binding)
            {
                return Err(Error::Correlation);
            }
            return Ok(Invocation::Existing);
        }
        if history.task.requirement.policy.payment != PaymentPolicy::FreeOnly {
            return Err(Error::Unsupported);
        }
        let v = self.node.authenticate_start(history)?;
        // Only the Node can claim durably and return a one-use permit.
        let claimed = self.node.claim_invocation(
            &key,
            &history.hold,
            &v.confirmation,
            original.intent,
            &v.start,
            &v.owner,
            &v.admission,
        );
        match claimed {
            Ok(InvocationOutcome::Existing) => Ok(Invocation::Existing),
            Ok(InvocationOutcome::Conflict) => Ok(Invocation::Conflict),
            Ok(InvocationOutcome::New { barrier, permit }) => {
                if history.barrier.is_some()
                    || ExecutionBarrier::bind_signed(
                        &barrier,
                        &original,
                        barrier.message.context.validity.issued_ms,
                    )
                    .is_err()
                {
                    // Drop permit without effect. Node owns quarantine and N.
                    drop(permit);
                    let _ = self.node.quarantine(&correlation);
                    return Ok(Invocation::Uncertain(correlation));
                }
                // The same Node's live gate consumes the opaque permit.
                // It rechecks both clocks, authority, cap and physical
                // continuity after its own callbacks and durable writes.
                if self.node.invoke_once(permit).is_err() {
                    let _ = self.node.quarantine(&correlation);
                    return Ok(Invocation::Uncertain(correlation));
                }
                Ok(Invocation::Accepted {
                    correlation,
                    barrier,
                })
            }
            Err(_) => {
                let _ = self.node.quarantine(&correlation);
                Ok(Invocation::Uncertain(correlation))
            }
        }
    }

    /// Read only, independently authenticated. No local existence oracle.
    pub fn history(&mut self, correlation: &LeaseCorrelation) -> Result<InvocationHistory> {
        correlation.validate()?;
        let h = self.node.read_history(correlation)?;
        h.validate()?;
        if &h.correlation()? != correlation {
            return Err(Error::Correlation);
        }
        Ok(h)
    }

    pub fn fence_never_confirmed(
        &mut self,
        history: &InvocationHistory,
        recovery: &SignedRecoveryBinding,
        fence: &SignedControl,
    ) -> Result<SignedControl> {
        history.check_recovery(recovery)?;
        fence.validate()?;
        let ControlBody::RecoveryFenceRequest(f) = &fence.message.body else {
            return Err(Error::Correlation);
        };
        if history.confirmation.is_some()
            || history.intent.is_some()
            || history.barrier.is_some()
            || f.correlation != history.correlation()?
            || f.confirm_request_digest != digest(history.confirm_body()?)?
            || f.recovery_binding_digest != digest(recovery)?
        {
            return Err(Error::Correlation);
        }
        let v = self.node.authenticate_fence(history, recovery, fence)?;
        let response = self
            .node
            .fence_never_confirmed(&history.hold, &v.original, &v.recovery, &v.fence)
            .map_err(|_| Error::Uncertain)?;
        let mut original = history.clone();
        let proof = match &response.message.body {
            ControlBody::NodeConfirmation(c) if c.recovery_fence_digest.is_some() => {
                HistoricalConfirmation {
                    response: response.clone(),
                    fence: Some((fence.clone(), recovery.clone())),
                }
            }
            ControlBody::NodeConfirmation(_) => HistoricalConfirmation {
                response: response.clone(),
                fence: None,
            },
            _ => return Err(Error::Uncertain),
        };
        if original.confirmation.as_ref().is_some_and(|c| c != &proof) {
            return Err(Error::Uncertain);
        }
        original.confirmation = Some(proof);
        original.validate().map_err(|_| Error::Uncertain)?;
        Ok(response)
    }

    pub fn recover_barrier(
        &mut self,
        history: &InvocationHistory,
        recovery: &SignedRecoveryBinding,
    ) -> Result<Option<SignedControl>> {
        history.check_recovery(recovery)?;
        let original = history.start_records()?;
        let v = self.node.authenticate_recovery(history, recovery)?;
        let result = self
            .node
            .recover_barrier(&history.hold, &v)
            .map_err(|_| Error::Uncertain)?;
        if let Some(signed) = &result {
            ExecutionBarrier::bind_signed(
                signed,
                &original,
                signed.message.context.validity.issued_ms,
            )
            .map_err(|_| Error::Uncertain)?;
        }
        if history.barrier.is_some() && history.barrier != result {
            return Err(Error::Uncertain);
        }
        // None is not positive no-effect evidence.
        Ok(result)
    }

    pub fn cancel(&mut self, command: &SignedControl) -> Result<()> {
        command.validate()?;
        if !matches!(command.message.body, ControlBody::CancelCommand(_)) {
            return Err(Error::Correlation);
        }
        let v = self.node.authenticate_cancel(command)?;
        self.node.cancel(&v).map_err(|_| Error::Uncertain)
    }

    pub fn record_stop(&mut self, history: &InvocationHistory, proof: &ReleaseProof) -> Result<()> {
        history.validate_proof(proof)?;
        let v = self.node.authenticate_stop(history, proof)?;
        self.node.record_stop(&v).map_err(|_| Error::Uncertain)
    }

    /// Read Grid's original pair, validate it against authentic Node history,
    /// then apply its exact receipt in N. Never call Grid::settle here.
    /// The Node CAS must treat identical reapplication as a read-only no-op.
    pub fn settlement(
        &mut self,
        correlation: &LeaseCorrelation,
        channel: &mut impl SettlementChannel,
    ) -> Result<SignedControl> {
        let history = self.history(correlation).map_err(|_| Error::Uncertain)?;
        let evidence = channel
            .read_settlement(correlation)
            .map_err(|_| Error::Uncertain)?
            .ok_or(Error::Uncertain)?;
        history
            .validate_settlement(&evidence.proof, &evidence.receipt)
            .map_err(|_| Error::Uncertain)?;
        let v = self
            .node
            .authenticate_settlement(&history, &evidence)
            .map_err(|_| Error::Uncertain)?;
        self.node
            .settle(&v.proof, &v.receipt)
            .map_err(|_| Error::Uncertain)?;
        Ok(evidence.receipt)
    }
}

/// Original request and typed target. These are preimages, never the
/// authenticated current phase or authority observation.
pub struct DataRequest<'a> {
    pub history: &'a InvocationHistory,
    pub target: &'a DataTarget,
}
pub const MAX_BUFFERED_BYTES: usize = 16 * 1024 * 1024;

/// Complete privileged operations under the SAME Node integration. The
/// implementation obtains actual current DataTicketInputs, verifies full
/// Core binding and signatures, intersects original/current rights, mediates
/// effects under the sole Node gate (Grid local EffectAuthority when used),
/// persists replay/quotas and private staging, and checks UTC/mono edges.
/// FirstEffectRead belongs inside InvocationGate::invoke_once, with its
/// original opaque permit. The public Worker data methods cannot initiate
/// that phase or recreate a permit. ResultCommit is independent.
/// No callback returning a detachable permission, no default provider.
pub trait NodeDataGate: NodeIntegration {
    fn issue(&mut self, r: &DataRequest<'_>, ticket: &SignedDataTicket)
        -> Result<SignedDataTicket>;
    fn read(
        &mut self,
        r: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        max_bytes: usize,
    ) -> Result<Vec<u8>>;
    fn stage(&mut self, r: &DataRequest<'_>, ticket: &SignedDataTicket, bytes: &[u8])
        -> Result<()>;
    fn publish(&mut self, r: &DataRequest<'_>, commit: &SignedResultCommit) -> Result<()>;
}
impl DataRequest<'_> {
    fn check_ticket(&self, signed: &SignedDataTicket, direction: DataAccess) -> Result<()> {
        let h = self.history;
        h.validate()?;
        let original = h.start_records()?;
        signed.validate()?;
        self.target.validate()?;
        let t = &signed.body;
        let purpose = match direction {
            DataAccess::Read => Purpose::DataAccess,
            DataAccess::StageWrite => Purpose::StageWrite,
            DataAccess::PublishResult => return Err(Error::Unauthorized),
        };
        if t.access != direction
            || self.target.access != direction
            || t.context.purpose != purpose
            || t.context.audience != Audience::DataPlane
            || t.context.audience_id != self.target.service
            || t.target != digest(self.target)?
            || t.payload.schema != self.target.schema
            || t.payload.schema_digest != self.target.schema_digest
            || t.correlation != h.correlation()?
            || t.confirmation_digest != original.intent.confirmation_digest
            || t.intent_digest != digest(original.intent)?
            || t.start_evidence_digest != h.barrier.as_ref().map(digest).transpose()?
            || t.max_execution_ms != original.intent.max_execution_ms
        {
            return Err(Error::Correlation);
        }
        if t.payload.bytes > MAX_BUFFERED_BYTES as u64 {
            return Err(Error::Limit);
        }
        if direction == DataAccess::Read
            && !h.task.requirement.inputs.0.contains(&t.payload)
            && h.task.requirement.parameters.as_ref() != Some(&t.payload)
        {
            return Err(Error::Correlation);
        }
        if t.phase != DataPhase::Active
            && t.context.validity.expires_ms
                > original
                    .intent
                    .dispatch_deadline_ms
                    .min(original.start_command.message.context.validity.expires_ms)
        {
            return Err(Error::Stale);
        }
        if let Some(barrier) = &h.barrier {
            let b =
                ExecutionBarrier::bind_signed(barrier, &original, t.context.validity.issued_ms)?;
            if b.runtime_deadline_ms
                .is_some_and(|end| t.context.validity.expires_ms > end)
            {
                return Err(Error::Stale);
            }
        }
        Ok(())
    }
    fn check_publish(&self, signed: &SignedResultCommit) -> Result<()> {
        let h = self.history;
        h.validate()?;
        let original = h.start_records()?;
        signed.validate()?;
        self.target.validate()?;
        let c = &signed.body;
        let barrier = h.barrier.as_ref().ok_or(Error::Correlation)?;
        let b = ExecutionBarrier::bind_signed(barrier, &original, c.context.validity.issued_ms)?;
        if self.target.access != DataAccess::PublishResult
            || h.task.requirement.result_target.as_ref() != Some(self.target)
            || c.context.purpose != Purpose::ResultPublication
            || c.context.audience != Audience::DataPlane
            || c.context.audience_id != self.target.service
            || c.target != digest(self.target)?
            || c.correlation != h.correlation()?
            || c.confirmation_digest != original.intent.confirmation_digest
            || c.intent_digest != digest(original.intent)?
            || c.start_evidence_digest != digest(barrier)?
            || c.payload.schema != self.target.schema
            || c.payload.schema_digest != self.target.schema_digest
        {
            return Err(Error::Correlation);
        }
        if c.payload.bytes > MAX_BUFFERED_BYTES as u64 {
            return Err(Error::Limit);
        }
        if b.runtime_deadline_ms
            .is_some_and(|end| c.context.validity.expires_ms > end)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
fn check_bytes(payload: &PayloadRef, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_BUFFERED_BYTES || bytes.len() as u64 != payload.bytes {
        return Err(Error::Limit);
    }
    if Digest(Sha256::digest(bytes).into()) != payload.content {
        return Err(Error::Correlation);
    }
    Ok(())
}
impl<N: NodeDataGate> Worker<'_, N> {
    pub fn issue(
        &mut self,
        r: &DataRequest<'_>,
        ticket: &SignedDataTicket,
    ) -> Result<SignedDataTicket> {
        r.check_ticket(ticket, ticket.body.access)?;
        if ticket.body.phase == DataPhase::FirstEffectRead {
            return Err(Error::Unauthorized);
        }
        let accepted = self.node.issue(r, ticket)?;
        if accepted != *ticket {
            return Err(Error::Uncertain);
        }
        Ok(accepted)
    }
    pub fn read(&mut self, r: &DataRequest<'_>, ticket: &SignedDataTicket) -> Result<Vec<u8>> {
        r.check_ticket(ticket, DataAccess::Read)?;
        if ticket.body.phase == DataPhase::FirstEffectRead {
            return Err(Error::Unauthorized);
        }
        let bytes = self.node.read(r, ticket, MAX_BUFFERED_BYTES)?;
        check_bytes(&ticket.body.payload, &bytes)?;
        Ok(bytes)
    }
    pub fn stage(
        &mut self,
        r: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        bytes: &[u8],
    ) -> Result<()> {
        r.check_ticket(ticket, DataAccess::StageWrite)?;
        check_bytes(&ticket.body.payload, bytes)?;
        self.node.stage(r, ticket, bytes)
    }
    pub fn publish(&mut self, r: &DataRequest<'_>, commit: &SignedResultCommit) -> Result<()> {
        r.check_publish(commit)?;
        self.node.publish(r, commit)
    }
}
