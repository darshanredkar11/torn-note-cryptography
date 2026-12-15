use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::shard::{RegistryError, SpendReceipt};
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;
use torn_note_trust_log::merkle::Digest;

const PSI_ROOT_DOMAIN: &[u8] = b"TORN-PSI-ROOT/v1\0";
const PSI_LEAF_DOMAIN: &[u8] = b"TORN-PSI-LEAF/v1\0";
const PSI_NODE_DOMAIN: &[u8] = b"TORN-PSI-NODE/v1\0";

fn canonical_sorted_merkle_root(set_label: &[u8], sorted_unique: &[[u8; 32]]) -> [u8; 32] {
    if sorted_unique.is_empty() {
        return [0u8; 32];
    }
    let count = sorted_unique.len() as u64;
    let mut layer: Vec<[u8; 32]> = sorted_unique
        .iter()
        .map(|item| {
            let mut h = blake3::Hasher::new();
            h.update(PSI_LEAF_DOMAIN);
            h.update(&(set_label.len() as u32).to_be_bytes());
            h.update(set_label);
            h.update(&count.to_be_bytes());
            h.update(item);
            *h.finalize().as_bytes()
        })
        .collect();

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let mut h = blake3::Hasher::new();
            h.update(PSI_NODE_DOMAIN);
            if pair.len() == 2 {
                h.update(&[0x02]);
                h.update(&pair[0]);
                h.update(&pair[1]);
            } else {
                h.update(&[0x01]);
                h.update(&pair[0]);
            }
            next.push(*h.finalize().as_bytes());
        }
        layer = next;
    }
    layer[0]
}

/// Compute order-independent, collision-resistant 32-byte Entangled State Vector `Psi_t`:
/// canonical sorted domain-separated Merkle roots over `nullifiers`, `decoys`, and `crl_commitments`,
/// bound to `epoch_t`:
/// `Psi_t = BLAKE3("TORN-PSI-ROOT/v1\0" || be64(epoch_t) || nullifier_merkle_root || decoy_merkle_root || crl_merkle_root)`.
/// Eliminates XOR cancellation (`A ^ B == C ^ D`) while preserving order independence via `BTreeSet` sorting.
pub fn compute_psi(
    epoch_t: u64,
    nullifiers: &BTreeSet<[u8; 32]>,
    decoys: &BTreeSet<LeafAddress>,
    crl_commitments: &BTreeSet<Digest>,
) -> [u8; 32] {
    let nullifier_items: Vec<[u8; 32]> = nullifiers.iter().copied().collect();
    let nullifier_merkle_root = canonical_sorted_merkle_root(b"nullifiers", &nullifier_items);

    let mut decoy_items: Vec<[u8; 32]> = decoys.iter().map(|a| a.0).collect();
    decoy_items.sort_unstable();
    decoy_items.dedup();
    let decoy_merkle_root = canonical_sorted_merkle_root(b"decoys", &decoy_items);

    let crl_items: Vec<[u8; 32]> = crl_commitments.iter().copied().collect();
    let crl_merkle_root = canonical_sorted_merkle_root(b"crl", &crl_items);

    let mut out = blake3::Hasher::new();
    out.update(PSI_ROOT_DOMAIN);
    out.update(&epoch_t.to_be_bytes());
    out.update(&nullifier_merkle_root);
    out.update(&decoy_merkle_root);
    out.update(&crl_merkle_root);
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
