use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::shard::{RegistryError, SpendReceipt};
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;
use torn_note_trust_log::merkle::Digest;

const PSI_DOMAIN: &[u8] = b"TORN-PSI/v6\0";
const CRL_ROOT_DOMAIN: &[u8] = b"TORN-CRL-ROOT/v6\0";

#[inline]
fn xor_in_place(acc: &mut [u8; 32], item: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(item.iter()) {
        *a ^= *b;
    }
}

/// Compute order-independent commutative 32-byte Entangled State Vector `Psi_t`:
/// `Psi_t = BLAKE3("TORN-PSI/v6\0" || be64(epoch_t) || nullifier_xor || decoy_xor || crl_root)`.
/// Passing distinct items as `BTreeSet`s guarantees associativity, commutativity, and idempotency.
pub fn compute_psi(
    epoch_t: u64,
    nullifiers: &BTreeSet<[u8; 32]>,
    decoys: &BTreeSet<LeafAddress>,
    crl_commitments: &BTreeSet<Digest>,
) -> [u8; 32] {
    let mut nullifier_xor = [0u8; 32];
    for eta in nullifiers {
        xor_in_place(&mut nullifier_xor, eta);
    }

    let mut decoy_xor = [0u8; 32];
    for addr in decoys {
        xor_in_place(&mut decoy_xor, &addr.0);
    }

    let crl_root = if crl_commitments.is_empty() {
        [0u8; 32]
    } else {
        let mut h = blake3::Hasher::new();
        h.update(CRL_ROOT_DOMAIN);
        h.update(&(crl_commitments.len() as u64).to_be_bytes());
        for c in crl_commitments {
            h.update(c);
        }
        *h.finalize().as_bytes()
    };

    let mut out = blake3::Hasher::new();
    out.update(PSI_DOMAIN);
    out.update(&epoch_t.to_be_bytes());
    out.update(&nullifier_xor);
    out.update(&decoy_xor);
    out.update(&crl_root);
    *out.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochDiffSummary {
    pub epoch_t: u64,
    pub psi_before_a: [u8; 32],
    pub psi_before_b: [u8; 32],
    pub psi_after: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub epoch_t: u64,
    pub fast_path_identical: bool,
    pub bytes_transferred: usize,
    pub applied_nullifiers_a: usize,
    pub applied_nullifiers_b: usize,
    pub applied_decoys_a: usize,
    pub applied_decoys_b: usize,
    pub applied_crl_a: usize,
    pub applied_crl_b: usize,
    pub diff: EpochDiffSummary,
}

pub trait EpochSyncTarget {
    fn epoch_psi(&self, epoch_t: u64) -> [u8; 32];
    fn export_nullifiers_set(&self, epoch_t: u64) -> BTreeSet<[u8; 32]>;
    fn export_receipts_for(&self, epoch_t: u64, etas: &[[u8; 32]]) -> Vec<SpendReceipt>;
    fn apply_imported_receipts(
        &mut self,
        epoch_t: u64,
        receipts: Vec<SpendReceipt>,
    ) -> Result<usize, RegistryError>;
    fn export_decoys_set(&self, epoch_t: u64) -> BTreeSet<LeafAddress>;
    fn apply_imported_decoys(&mut self, epoch_t: u64, decoys: Vec<LeafAddress>) -> usize;
    fn export_crl_set(&self) -> BTreeSet<Digest>;
    fn apply_imported_crl(&mut self, commitments: Vec<Digest>) -> usize;
}

/// Perform 1-RTT Entangled State-Vector reconciliation over bounded active epoch `epoch_t`.
/// - When `psi_a == psi_b`, exits immediately with `bytes_transferred = 0` (`fast_path_identical = true`).
/// - When `psi_a != psi_b`, exchanges only the symmetric difference in 1 RTT so both nodes converge
///   to the identical `psi_t`.
pub fn reconcile_epoch<A: EpochSyncTarget, B: EpochSyncTarget>(
    a: &mut A,
    b: &mut B,
    epoch_t: u64,
) -> Result<SyncOutcome, RegistryError> {
    let psi_a = a.epoch_psi(epoch_t);
    let psi_b = b.epoch_psi(epoch_t);

    if psi_a == psi_b {
        return Ok(SyncOutcome {
            epoch_t,
            fast_path_identical: true,
            bytes_transferred: 0,
            applied_nullifiers_a: 0,
            applied_nullifiers_b: 0,
            applied_decoys_a: 0,
            applied_decoys_b: 0,
            applied_crl_a: 0,
            applied_crl_b: 0,
            diff: EpochDiffSummary {
                epoch_t,
                psi_before_a: psi_a,
                psi_before_b: psi_b,
                psi_after: psi_a,
            },
        });
    }

    // 1-RTT symmetric-difference computation across nullifiers, surgical decoys, and CRL sets.
    let etas_a = a.export_nullifiers_set(epoch_t);
    let etas_b = b.export_nullifiers_set(epoch_t);
    let need_for_a: Vec<[u8; 32]> = etas_b.difference(&etas_a).copied().collect();
    let need_for_b: Vec<[u8; 32]> = etas_a.difference(&etas_b).copied().collect();

    let receipts_for_a = b.export_receipts_for(epoch_t, &need_for_a);
    let receipts_for_b = a.export_receipts_for(epoch_t, &need_for_b);

    let decoys_a = a.export_decoys_set(epoch_t);
    let decoys_b = b.export_decoys_set(epoch_t);
    let decoys_for_a: Vec<LeafAddress> = decoys_b.difference(&decoys_a).copied().collect();
    let decoys_for_b: Vec<LeafAddress> = decoys_a.difference(&decoys_b).copied().collect();

    let crl_a = a.export_crl_set();
    let crl_b = b.export_crl_set();
    let crl_for_a: Vec<Digest> = crl_b.difference(&crl_a).copied().collect();
    let crl_for_b: Vec<Digest> = crl_a.difference(&crl_b).copied().collect();

    // Wire cost model: 32-byte Psi exchange (64B round-trip header) + 32B IDs + ~160B receipt deltas.
    let bytes_transferred = 64
        + (etas_a.len() + etas_b.len()) * 32
        + (receipts_for_a.len() + receipts_for_b.len()) * 160
        + (decoys_for_a.len() + decoys_for_b.len()) * 32
        + (crl_for_a.len() + crl_for_b.len()) * 32;

    let applied_nullifiers_a = a.apply_imported_receipts(epoch_t, receipts_for_a)?;
    let applied_nullifiers_b = b.apply_imported_receipts(epoch_t, receipts_for_b)?;
    let applied_decoys_a = a.apply_imported_decoys(epoch_t, decoys_for_a);
    let applied_decoys_b = b.apply_imported_decoys(epoch_t, decoys_for_b);
    let applied_crl_a = a.apply_imported_crl(crl_for_a);
    let applied_crl_b = b.apply_imported_crl(crl_for_b);

    let psi_after_a = a.epoch_psi(epoch_t);
    let psi_after_b = b.epoch_psi(epoch_t);
    debug_assert_eq!(psi_after_a, psi_after_b, "1-RTT reconciliation must converge Psi_t");

    Ok(SyncOutcome {
        epoch_t,
        fast_path_identical: false,
        bytes_transferred,
        applied_nullifiers_a,
        applied_nullifiers_b,
        applied_decoys_a,
        applied_decoys_b,
        applied_crl_a,
        applied_crl_b,
        diff: EpochDiffSummary {
            epoch_t,
            psi_before_a: psi_a,
            psi_before_b: psi_b,
            psi_after: psi_after_a,
        },
    })
}
