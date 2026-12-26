use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::epoch::EpochWindow;

const LEAF_ADDR_DOMAIN: &[u8] = b"TORN-LEAF-ADDR/v5\0";

/// Default pre-expired single-pass time-to-live: burned after first observation.
pub const SINGLE_PASS_TTL: u8 = 1;

/// Address-blind cryptographic leaf identifier:
/// `BLAKE3("TORN-LEAF-ADDR/v5\0" || be32(|aud|) || aud || be32(|route_scope|) || route_scope || be64(epoch_t) || be64(leaf_idx))`.
/// Commits a leaf exclusively to one `(aud, route_scope, epoch_t, leaf_idx)` without exposing
/// sibling addresses, tree depth metadata, or neighboring commitments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LeafAddress(pub [u8; 32]);

impl LeafAddress {
    pub fn derive(aud: &str, route_scope: &str, epoch_t: u64, leaf_idx: u64) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(LEAF_ADDR_DOMAIN);
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(&(route_scope.len() as u32).to_be_bytes());
        h.update(route_scope.as_bytes());
        h.update(&epoch_t.to_be_bytes());
        h.update(&leaf_idx.to_be_bytes());
        Self(*h.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Strictly address-blind leaf carrier containing ONLY its own `LeafAddress` and local
/// verification witness—never sibling indices, sibling addresses, or tree-wide metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBlindLeafContext {
    pub leaf_addr: LeafAddress,
    pub epoch_t: u64,
    pub leaf_idx: u64,
    pub single_pass_ttl: u8,
    pub local_witness: Vec<u8>,
}

impl AddressBlindLeafContext {
    pub fn new(
        aud: &str,
        route_scope: &str,
        epoch_t: u64,
        leaf_idx: u64,
        local_witness: Vec<u8>,
    ) -> Self {
        Self {
            leaf_addr: LeafAddress::derive(aud, route_scope, epoch_t, leaf_idx),
            epoch_t,
            leaf_idx,
            single_pass_ttl: SINGLE_PASS_TTL,
            local_witness,
        }
    }

    /// Enforce single-pass pre-expiration TTL, active epoch window bounds (zero CRL needed for
    /// stale leaves), and exact `(aud, route_scope)` address-blind scoping.
    pub fn verify_scope_and_ttl(
        &self,
        expected_aud: &str,
        expected_route_scope: &str,
        window: &EpochWindow,
        min_retained_epoch: u64,
    ) -> bool {
        if self.single_pass_ttl != SINGLE_PASS_TTL {
            return false;
        }
        if window.validate(self.epoch_t, min_retained_epoch).is_err() {
            return false;
        }
        self.leaf_addr == LeafAddress::derive(expected_aud, expected_route_scope, self.epoch_t, self.leaf_idx)
    }
}

/// Epoch-bounded surgical revocation filter keyed strictly by `LeafAddress`.
/// Decoying one compromised leaf affects ONLY that `LeafAddress`—leaving `C_0` and every sibling
/// leaf under the same tree completely operational—and expired buckets evict automatically in O(active window).
#[derive(Debug, Clone)]
pub struct SurgicalDecoyTable {
    window_delta: u64,
    min_retained_epoch: u64,
    buckets: BTreeMap<u64, BTreeSet<LeafAddress>>,
}

impl SurgicalDecoyTable {
    pub fn new(window_delta: u64) -> Self {
        Self {
            window_delta,
            min_retained_epoch: 0,
            buckets: BTreeMap::new(),
        }
    }

    pub fn min_retained_epoch(&self) -> u64 {
        self.min_retained_epoch
    }

    pub fn retained_epoch_buckets(&self) -> usize {
        self.buckets.len()
    }

    pub fn total_decoyed_leaves(&self) -> usize {
        self.buckets.values().map(BTreeSet::len).sum()
    }

    /// Approximate active heap usage of retained decoy buckets (entries + bucket headers).
    pub fn retained_bytes_estimate(&self) -> usize {
        let leaf_bytes = self.total_decoyed_leaves() * core::mem::size_of::<LeafAddress>();
        let bucket_hdrs = self.buckets.len() * 64;
        leaf_bytes + bucket_hdrs
    }

    /// Advance active epoch floor and evict every expired epoch bucket `< active_epoch - window_delta`
    /// in O(expired) time so retained memory stays strictly O(active window).
    pub fn advance_epoch(&mut self, active_epoch: u64) -> usize {
        let new_floor = active_epoch.saturating_sub(self.window_delta);
        if new_floor <= self.min_retained_epoch {
            return 0;
        }
        self.min_retained_epoch = new_floor;
        let expired: Vec<u64> = self.buckets.range(..new_floor).map(|(k, _)| *k).collect();
        let mut evicted = 0usize;
        for ep in expired {
            if let Some(set) = self.buckets.remove(&ep) {
                evicted += set.len();
            }
        }
        evicted
    }

    /// Surgically mark a single `LeafAddress` as a decoy at `epoch_t`.
    /// Stale already-expired epochs below `min_retained_epoch` are already pre-expired and skipped
    /// without allocating memory; healthy siblings and parent root `C_0` remain untouched.
    pub fn decoy_leaf(&mut self, leaf_addr: LeafAddress, epoch_t: u64) {
        if epoch_t < self.min_retained_epoch {
            return;
        }
        self.buckets.entry(epoch_t).or_default().insert(leaf_addr);
    }

    /// Returns `true` if `leaf_addr` is surgically decoyed in `epoch_t`.
    pub fn is_decoyed(&self, leaf_addr: LeafAddress, epoch_t: u64) -> bool {
        self.buckets
            .get(&epoch_t)
            .is_some_and(|set| set.contains(&leaf_addr))
    }

    pub fn all_decoys(&self) -> impl Iterator<Item = (u64, LeafAddress)> + '_ {
        self.buckets.iter().flat_map(|(epoch, set)| set.iter().map(|leaf| (*epoch, *leaf)))
    }

    /// Snapshot sorted decoyed `LeafAddress` entries for `epoch_t` for commutative mesh sync.
    pub fn epoch_decoys(&self, epoch_t: u64) -> Vec<LeafAddress> {
        self.buckets
            .get(&epoch_t)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }
}
