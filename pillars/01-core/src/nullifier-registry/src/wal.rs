use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use torn_note_trust_log::merkle::Digest;

use crate::shard::SpendReceipt;

const WAL_MAGIC: &[u8; 4] = b"TNWL";
const WAL_CHECKSUM_DOMAIN: &[u8] = b"TORN-WAL/frame/v2\0";

#[derive(Debug, Error)]
pub enum WalError {
    #[error("WAL I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WAL serialization error: {0}")]
    Serialization(String),
    #[error("WAL corrupted frame at byte offset {offset}: {reason}")]
    CorruptedFrame { offset: usize, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalEntry {
    RegisterTripwires {
        batch_id: String,
        commitments: Vec<Digest>,
    },
    Commit {
        #[serde(default)]
        note_epoch: u64,
        receipt: SpendReceipt,
    },
    AdvanceEpoch {
        new_active_epoch: u64,
        delta: u64,
    },
    TripwireRevoke {
        batch_id: String,
        eta: [u8; 32],
    },
    AnchorEpoch {
        shard_id: u32,
        new_epoch: u64,
        nullifier_root: Digest,
    },
    /// A spend whose record has expired but which no `SpendBatchAnchor` covers yet.
    Unanchored { eta: [u8; 32] },
}

fn frame_checksum(payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(WAL_CHECKSUM_DOMAIN);
    h.update(&(payload.len() as u32).to_be_bytes());
    h.update(payload);
    h.finalize().into()
}

/// File-backed, SHA-256-checksummed append-only Write-Ahead Log with `sync_data()` durability.
/// Tolerates truncated partial crash tails cleanly while rejecting mid-file checksum tampering.
#[derive(Debug)]
pub struct ShardWal {
    path: PathBuf,
    file: File,
}

impl ShardWal {
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, Vec<WalEntry>), WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut existing = Vec::new();
        if path.exists() {
            let mut r = File::open(&path)?;
            r.read_to_end(&mut existing)?;
        }

        let mut entries = Vec::new();
        let mut cursor = 0usize;
        let total = existing.len();

        while cursor < total {
            // Incomplete header / tail from sudden crash -> truncate cleanly at cursor
            if total - cursor < 8 {
                break;
            }
            if &existing[cursor..cursor + 4] != WAL_MAGIC {
                return Err(WalError::CorruptedFrame {
                    offset: cursor,
                    reason: "invalid TNWL frame magic".to_string(),
                });
            }
            let len = u32::from_be_bytes([
                existing[cursor + 4],
                existing[cursor + 5],
                existing[cursor + 6],
                existing[cursor + 7],
            ]) as usize;
            let frame_total = 8usize + len + 32usize;
            if cursor + frame_total > total {
                // Partial crash write at tail -> truncate safely
                break;
            }
            let payload = &existing[cursor + 8..cursor + 8 + len];
            let stored_sum = &existing[cursor + 8 + len..cursor + frame_total];
            let expected_sum = frame_checksum(payload);
            if stored_sum != expected_sum {
                // Mid-log checksum mismatch -> fail closed!
                return Err(WalError::CorruptedFrame {
                    offset: cursor,
                    reason: "SHA-256 checksum mismatch".to_string(),
                });
            }
            let entry: WalEntry = ciborium::de::from_reader(payload)
                .map_err(|e| WalError::Serialization(e.to_string()))?;
            entries.push(entry);
            cursor += frame_total;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;
        if cursor < total {
            file.set_len(cursor as u64)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;

        Ok((Self { path, file }, entries))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Swap the whole log for `entries`. A crash leaves either the old file or the new one.
    pub fn replace(&mut self, entries: &[WalEntry]) -> Result<(), WalError> {
        let next = self.path.with_extension("next");
        let file = OpenOptions::new().create(true).write(true).truncate(true).open(&next)?;
        let mut fresh = Self { path: self.path.clone(), file };
        for entry in entries {
            fresh.write(entry)?;
        }
        fresh.file.sync_all()?;
        fs::rename(&next, &self.path)?;
        *self = fresh;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    pub fn append(&mut self, entry: &WalEntry) -> Result<(), WalError> {
        self.write(entry)?;
        self.file.sync_data()?;
        Ok(())
    }

    fn write(&mut self, entry: &WalEntry) -> Result<(), WalError> {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(entry, &mut payload)
            .map_err(|e| WalError::Serialization(e.to_string()))?;
        let sum = frame_checksum(&payload);
        let len_be = (u32::try_from(payload.len())
            .map_err(|_| WalError::Serialization("frame too large".to_string()))?)
        .to_be_bytes();

        self.file.write_all(WAL_MAGIC)?;
        self.file.write_all(&len_be)?;
        self.file.write_all(&payload)?;
        self.file.write_all(&sum)?;
        Ok(())
    }
}
