//! Borrowed/owned views of original Node records. This SDK has no physical
//! journal, lock, ledger, restart permit, or independently releasable charge.
use crate::{Error, Result};
use loxi_core::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalConfirmation {
    pub response: SignedControl,
    pub fence: Option<(SignedControl, SignedRecoveryBinding)>,
}

/// Exact historical preimages from the authenticated Node journal. Public
/// fields are untrusted structural inputs, never a permit or an authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationHistory {
    pub task: TaskRequest,
    pub grant: SignedOwnerGrant,
    pub admission: SignedAdmission,
    pub hold: Hold,
    pub confirm_request: SignedControl,
    pub confirmation: Option<HistoricalConfirmation>,
    pub intent: Option<DispatchIntent>,
    pub start: Option<SignedControl>,
    pub barrier: Option<SignedControl>,
    pub settlement_binding: Option<SignedRecoveryBinding>,
}

impl InvocationHistory {
    pub fn correlation(&self) -> Result<LeaseCorrelation> {
        Ok(LeaseCorrelation::from_hold(&self.hold)?)
    }

    pub(crate) fn confirm_body(&self) -> Result<&ConfirmRequest> {
        self.confirm_request.validate()?;
        match &self.confirm_request.message.body {
            ControlBody::ConfirmRequest(r) => Ok(r),
            _ => Err(Error::Correlation),
        }
    }

    pub(crate) fn confirmation_body(&self) -> Result<Option<&NodeConfirmation>> {
        self.confirmation
            .as_ref()
            .map(|h| {
                h.response.validate()?;
                match &h.response.message.body {
                    ControlBody::NodeConfirmation(c) => Ok(c),
                    _ => Err(Error::Correlation),
                }
            })
            .transpose()
    }

    pub fn start_records(&self) -> Result<StartRecords<'_>> {
        let confirmation = self.confirmation.as_ref().ok_or(Error::Correlation)?;
        if confirmation.fence.is_some() {
            return Err(Error::Correlation);
        }
        let r = StartRecords {
            hold: &self.hold,
            admission: &self.admission.body,
            task: &self.task,
            confirm_request: &self.confirm_request,
            confirmation: &confirmation.response,
            intent: self.intent.as_ref().ok_or(Error::Correlation)?,
            start_command: self.start.as_ref().ok_or(Error::Correlation)?,
        };
        r.bind()?;
        r.intent.bind_grant(r.admission, &self.grant)?;
        Ok(r)
    }

    /// Validate relationships at original event times. This does not verify
    /// signatures, current authority, storage continuity or physical evidence.
    pub fn validate(&self) -> Result<()> {
        self.task.validate()?;
        self.grant.validate()?;
        self.admission.validate()?;
        let a = &self.admission.body;
        let g = &self.grant.body;
        self.hold.bind(a)?;
        let request = self.confirm_body()?;
        request.bind(&self.hold, a)?;
        if self.task.key != self.hold.key
            || self.task.semantic_digest()? != self.hold.semantic_digest
            || g.key != a.key
            || g.grant != a.grant
            || g.requirement_digest != a.requirement_digest
            || digest(g)? != a.grant_digest
            || g.context.issuer != a.context.issuer
            || g.context.audience_id != a.context.audience_id
            || a.dispatch_deadline_ms > g.context.validity.expires_ms
            || self.task.requirement.profile != a.profile
            || self.task.requirement.operation != a.operation
            || self.task.requirement.policy.duration != a.duration
            || self.task.requirement.policy.continuation != a.continuation
        {
            return Err(Error::Correlation);
        }
        let issued = self.confirm_request.message.context.validity.issued_ms;
        g.context.validity.live(issued, 0)?;
        a.context.validity.live(issued, 0)?;
        self.task.requirement.start_window.live(issued, 0)?;
        if let Some(c) = self.confirmation_body()? {
            let history = self.confirmation.as_ref().ok_or(Error::Correlation)?;
            let fence = history
                .fence
                .as_ref()
                .map(|(fence, recovery)| RecoveryFenceEvidence { fence, recovery });
            c.bind(request, &self.hold, a, fence.as_ref())?;
            if fence.is_none() {
                self.confirm_request
                    .message
                    .context
                    .validity
                    .live(c.committed_ms, 0)?;
            }
        }
        match (&self.intent, &self.start, &self.barrier) {
            (Some(_), Some(_), barrier) => {
                let original = self.start_records()?;
                if let Some(signed) = barrier {
                    ExecutionBarrier::bind_signed(
                        signed,
                        &original,
                        signed.message.context.validity.issued_ms,
                    )?;
                }
            }
            (None, None, None) => {}
            _ => return Err(Error::Correlation),
        }
        if let Some(binding) = &self.settlement_binding {
            if !self
                .confirmation_body()?
                .is_some_and(|c| c.outcome == ConfirmationOutcomeKind::Confirmed)
            {
                return Err(Error::Correlation);
            }
            self.check_recovery_preimage(binding)?;
        }
        Ok(())
    }

    pub fn release_records(&self) -> ReleaseRecords<'_> {
        let fence = self.confirmation.as_ref().and_then(|c| c.fence.as_ref());
        ReleaseRecords {
            task: &self.task,
            admission: &self.admission.body,
            confirm_request: &self.confirm_request,
            confirmation: self.confirmation.as_ref().map(|c| &c.response),
            intent: self.intent.as_ref(),
            start_command: self.start.as_ref(),
            start_evidence: self.barrier.as_ref(),
            recovery: fence.map(|(_, b)| b).or(self.settlement_binding.as_ref()),
            recovery_fence: fence.map(|(f, _)| f),
        }
    }

    pub fn validate_proof(&self, proof: &ReleaseProof) -> Result<()> {
        self.validate()?;
        proof.matches_hold(&self.hold, &self.release_records())?;
        Ok(())
    }

    pub fn validate_settlement(&self, proof: &ReleaseProof, receipt: &SignedControl) -> Result<()> {
        self.validate_proof(proof)?;
        receipt.validate()?;
        let ControlBody::SettlementReceipt(body) = &receipt.message.body else {
            return Err(Error::Correlation);
        };
        body.matches_proof(proof)?;
        Ok(())
    }

    /// Exact recovery scope preimage. Current authorization and actual
    /// history are checked independently by the Node integration.
    pub(crate) fn check_recovery(&self, recovery: &SignedRecoveryBinding) -> Result<()> {
        self.validate()?;
        self.check_recovery_preimage(recovery)
    }

    fn check_recovery_preimage(&self, recovery: &SignedRecoveryBinding) -> Result<()> {
        recovery.validate()?;
        let b = &recovery.body;
        let c = self
            .confirmation_body()?
            .filter(|c| c.outcome == ConfirmationOutcomeKind::Confirmed);
        if b.correlation != self.correlation()?
            || b.confirmation_digest != c.map(digest).transpose()?
            || b.intent_digest != self.intent.as_ref().map(digest).transpose()?
            || b.start_evidence_digest != self.barrier.as_ref().map(digest).transpose()?
            || b.proof_digest != self.hold.recovery_commitment
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementEvidence {
    pub proof: ReleaseProof,
    pub receipt: SignedControl,
}
