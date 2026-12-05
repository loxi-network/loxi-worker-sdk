//! Local storage format only; Core is the sole wire codec.
use crate::{Error, Result};
use fs2::FileExt;
use loxi_core::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const MAX_ROWS: usize = 4096;
const MAX_BYTES: usize = 32 * 1024 * 1024;
// Reserve space for eventual receipt/ACK on each claim. No eviction or reset.
const RESERVED_PER_ROW: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvocationState {
    Claimed,
    Running,
    CancelRequested,
    Unknown,
    AckReady,
    Settled,
}
#[derive(Clone)]
pub(crate) struct Row {
    pub hold: Hold,
    pub intent: DispatchIntent,
    pub state: InvocationState,
    pub deadline: u64,
    pub ack: Option<TerminalAck>,
    pub receipt: Option<SettlementReceipt>,
}
impl Row {
    pub fn active(&self) -> bool {
        self.receipt.is_none()
    }
    pub fn key(&self) -> Result<WorkerInvocationKey> {
        Ok(WorkerInvocationKey::from_hold(&self.hold)?)
    }
}
#[derive(Clone)]
pub(crate) struct State {
    pub host: HostId,
    pub grid: ServiceId,
    pub high_fence: u64,
    pub rows: Vec<Row>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRow {
    hold: Vec<u8>,
    intent: Vec<u8>,
    state: InvocationState,
    deadline: u64,
    ack: Option<Vec<u8>>,
    receipt: Option<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    version: u32,
    host: [u8; 16],
    grid: [u8; 16],
    high_fence: u64,
    rows: Vec<DiskRow>,
}
impl State {
    fn validate(&self) -> Result<()> {
        if self.host.0 == [0; 16] || self.grid.0 == [0; 16] || self.rows.len() > MAX_ROWS {
            return Err(Error::Corrupt);
        }
        let (mut keys, mut leases, mut fences, mut receipts) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        let mut active: Vec<&Hold> = Vec::new();
        for r in &self.rows {
            let h = &r.hold;
            let i = &r.intent;
            h.validate()?;
            i.validate()?;
            if h.grid != self.grid
                || h.resources.slices.0.iter().any(|s| s.host != self.host)
                || h.slot_state != SlotState::Held
                || !keys.insert(encode(&h.key)?)
                || !leases.insert(h.lease)
                || !fences.insert(h.fence)
                || h.fence > self.high_fence
                || i.key != h.key
                || i.lease != h.lease
                || i.admission_digest != h.admission_digest
                || i.hold_digest != digest(h)?
                || i.fence != h.fence
                || r.deadline == 0
                || r.deadline > i.dispatch_deadline_ms
                || (r.state == InvocationState::Settled) != r.receipt.is_some()
                || (r.state == InvocationState::AckReady && r.ack.is_none())
            {
                return Err(Error::Corrupt);
            }
            if let Some(a) = &r.ack {
                ReleaseProof::Ack(a.clone()).matches_hold(h)?;
            }
            if let Some(s) = &r.receipt {
                s.validate()?;
                if s.correlation != LeaseCorrelation::from_hold(h)?
                    || !receipts.insert(s.receipt)
                    || s.evidence == EvidenceKind::NeverEnqueued
                {
                    return Err(Error::Corrupt);
                }
                if s.evidence == EvidenceKind::OriginalProcessStopped {
                    s.matches_proof(&ReleaseProof::Ack(r.ack.clone().ok_or(Error::Corrupt)?))?;
                }
            }
            if r.active() {
                if active
                    .iter()
                    .any(|a| a.worker == h.worker || a.resources.overlaps(&h.resources))
                {
                    return Err(Error::Corrupt);
                }
                active.push(h);
            }
        }
        if fences.iter().next_back().copied().unwrap_or(0) != self.high_fence {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let rows = self
            .rows
            .iter()
            .map(|r| {
                Ok(DiskRow {
                    hold: encode(&r.hold)?,
                    intent: encode(&r.intent)?,
                    state: r.state,
                    deadline: r.deadline,
                    ack: r.ack.as_ref().map(encode).transpose()?,
                    receipt: r.receipt.as_ref().map(encode).transpose()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let d = Disk {
            version: 1,
            host: self.host.0,
            grid: self.grid.0,
            high_fence: self.high_fence,
            rows,
        };
        let data = serde_json::to_vec(&d).map_err(|_| Error::Corrupt)?;
        if data
            .len()
            .checked_add(32)
            .and_then(|n| {
                n.checked_add(self.rows.iter().filter(|r| r.active()).count() * RESERVED_PER_ROW)
            })
            .is_none_or(|n| n > MAX_BYTES)
        {
            return Err(Error::Limit);
        }
        let mut bytes = Sha256::digest(&data).to_vec();
        bytes.extend(data);
        Ok(bytes)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32
            || bytes.len() > MAX_BYTES
            || Sha256::digest(&bytes[32..]).as_slice() != &bytes[..32]
        {
            return Err(Error::Corrupt);
        }
        let d: Disk = serde_json::from_slice(&bytes[32..]).map_err(|_| Error::Corrupt)?;
        if d.version != 1 || d.rows.len() > MAX_ROWS {
            return Err(Error::Corrupt);
        }
        let mut rows = Vec::new();
        for r in d.rows {
            rows.push(Row {
                hold: decode(&r.hold)?,
                intent: decode(&r.intent)?,
                state: r.state,
                deadline: r.deadline,
                ack: r.ack.as_deref().map(decode).transpose()?,
                receipt: r.receipt.as_deref().map(decode).transpose()?,
            });
        }
        let s = Self {
            host: HostId(d.host),
            grid: ServiceId(d.grid),
            high_fence: d.high_fence,
            rows,
        };
        s.validate()?;
        Ok(s)
    }
    pub fn index(&self, c: &LeaseCorrelation) -> Result<usize> {
        c.validate()?;
        let i = self
            .rows
            .iter()
            .position(|r| r.hold.key == c.key)
            .ok_or(Error::Missing)?;
        if LeaseCorrelation::from_hold(&self.rows[i].hold)? != *c {
            return Err(Error::Correlation);
        }
        Ok(i)
    }
}
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
    pub state: State,
    poison: bool,
}
impl Store {
    fn lock(dir: &Path, create: bool) -> Result<File> {
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Invalid);
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create)
            .mode(0o600)
            .open(dir.join("lock"))?;
        FileExt::try_lock_exclusive(&f).map_err(|_| Error::Busy)?;
        Ok(f)
    }
    pub fn create(dir: &Path, host: HostId, grid: ServiceId) -> Result<Self> {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        let lock = Self::lock(dir, true)?;
        let state = State {
            host,
            grid,
            high_fence: 0,
            rows: Vec::new(),
        };
        let mut s = Self {
            dir: dir.into(),
            _lock: lock,
            state: state.clone(),
            poison: false,
        };
        s.commit(state)?;
        File::open(
            dir.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(s)
    }
    pub fn open(dir: &Path, host: HostId, grid: ServiceId) -> Result<Self> {
        let lock = Self::lock(dir, false)?;
        // An interrupted transaction cannot authorize replay or release.
        match std::fs::symlink_metadata(dir.join("pending.v1")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Corrupt),
        }
        let mut bytes = Vec::new();
        File::open(dir.join("state.v1"))?
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let state = State::decode(&bytes)?;
        if state.host != host || state.grid != grid {
            return Err(Error::Correlation);
        }
        let mut s = Self {
            dir: dir.into(),
            _lock: lock,
            state: state.clone(),
            poison: false,
        };
        let mut next = state;
        for r in &mut next.rows {
            if r.active() {
                r.state = InvocationState::Unknown;
            }
        }
        s.commit(next)?;
        Ok(s)
    }
    pub fn check(&self) -> Result<()> {
        if self.poison {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }
    pub fn commit(&mut self, next: State) -> Result<()> {
        self.check()?;
        let result = (|| {
            let bytes = next.bytes()?;
            let tmp = self.dir.join("pending.v1");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(tmp, self.dir.join("state.v1"))?;
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            self.poison = true;
            return result;
        }
        self.state = next;
        Ok(())
    }
}
