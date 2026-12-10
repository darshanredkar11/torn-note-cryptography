use std::collections::BTreeSet;
use std::time::Instant;

use thiserror::Error;
use torn_note_nullifier_registry::epoch::{EpochGate, EpochWindow};
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::{RegistryError, SpendReceipt};
use torn_note_nullifier_registry::surgical_decoy::{LeafAddress, SurgicalDecoyTable};
use torn_note_trust_log::merkle::Digest;
use torn_note_vc_envelope::klein_manifold::{
    KleinBottleStateMachine, KleinError, KleinExpectedContext, KleinTransitionOutput, Orientation,
};

use crate::discovery::{PeerDescriptor, XorRoutingTable};
use crate::psi::{compute_psi, reconcile_epoch, EpochSyncTarget, SyncOutcome};

#[derive(Debug, Error)]
pub enum MeshError {
    #[error("503 NodeNotReady: mesh node has not completed 1-RTT Psi_t hydration")]
    NodeNotReady,
    #[error("admission orklein transition error: {0}")]
    Klein(#[from] KleinError),
    #[error("nullifier registry error: {0}")]
    Registry(#[from] RegistryError),
    #[error("hydration mismatch on epoch {epoch_t}: local != peer Psi_t")]
    HydrationPsiMismatch { epoch_t: u64 },
}

#[derive(Debug, Clone)]
pub struct JoinResponse {
    pub admitted: bool,
    pub orientation: Orientation,
    pub transition_output: KleinTransitionOutput,
    /// Empty when `orientation == Orientation::ShadowMinusOne` (zero topology leak).
    pub discovered_peers: Vec<PeerDescriptor>,
}

#[derive(Debug, Clone)]
pub struct HydrationReport {
    pub active_epochs_synced: Vec<u64>,
    pub total_bytes_transferred: usize,
    pub hydration_ms: u64,
    pub ready: bool,
}

#[derive(Debug, Clone)]
pub struct SpendIfReadyOutcome {
    pub receipt: SpendReceipt,
    pub epoch_psi: [u8; 32],
}

/// Torn Note Entangled State-Vector Mesh node combining:
/// - deterministic XOR-metric routing (`XorRoutingTable`)
/// - single-pass Klein Bottle node admission
/// - commutative per-epoch 32-byte `Psi_t` accumulators
/// - strict `/readyz` hydration gating prior to spend acceptance
pub struct MeshNode {
    pub local_peer: PeerDescriptor,
    pub routing_table: XorRoutingTable,
    pub window: EpochWindow,
    pub admission_registry: NullifierRegistry,
    pub state_registry: NullifierRegistry,
    pub decoy_table: SurgicalDecoyTable,
    pub revocation_filter: RevocationDeltaFilter,
    hydrated: bool,
    last_hydration_ms: u64,
    evictions_total: u64,
}

impl MeshNode {
    /// Boot an unhydrated node (`is_ready() == false` -> `/readyz` returns `503`).
    pub fn new_unhydrated(
        local_peer: PeerDescriptor,
        window: EpochWindow,
        admission_registry: NullifierRegistry,
        state_registry: NullifierRegistry,
    ) -> Self {
        let routing_table = XorRoutingTable::new(local_peer.node_id);
        let decoy_table = SurgicalDecoyTable::new(window.delta);
        Self {
            local_peer,
            routing_table,
            window,
            admission_registry,
            state_registry,
            decoy_table,
            revocation_filter: RevocationDeltaFilter::new(2048, 5),
            hydrated: false,
            last_hydration_ms: 0,
            evictions_total: 0,
        }
    }

    /// Genesis bootstrap node (the first seed node of a cluster starts ready for initial window).
    pub fn new_bootstrap(
        local_peer: PeerDescriptor,
        window: EpochWindow,
        admission_registry: NullifierRegistry,
        state_registry: NullifierRegistry,
    ) -> Self {
        let mut node = Self::new_unhydrated(
            local_peer,
            window,
            admission_registry,
            state_registry,
        );
        node.hydrated = true;
        node
    }

    pub fn is_ready(&self) -> bool {
        self.hydrated
    }

    pub fn last_hydration_ms(&self) -> u64 {
        self.last_hydration_ms
    }

    pub fn evictions_total(&self) -> u64 {
        self.evictions_total
    }

    pub fn psi(&self, epoch_t: u64) -> [u8; 32] {
        self.epoch_psi(epoch_t)
    }

    /// Single-pass Node Admission using a Klein-verified Torn Note.
    /// - Valid admission (`Orientation::RealPlusOne`): admits `candidate` into `XorRoutingTable` and discloses peers.
    /// - Forged/replayed/invalid admission (`Orientation::ShadowMinusOne`): leaves `XorRoutingTable` and
    ///   `admission_registry` untouched, discloses ZERO real peers, and returns an indistinguishable envelope.
    pub fn admit_peer_single_pass(
        &mut self,
        klein: &KleinBottleStateMachine,
        candidate: PeerDescriptor,
        admission_vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
    ) -> Result<JoinResponse, MeshError> {
        let table_len_before = self.routing_table.len();
        let reg_count_before = self.admission_registry.total_retained_nullifiers();

        let transition_output = klein.transition(
            admission_vp_bytes,
            ctx,
            &mut self.admission_registry,
        )?;
        let (orientation, _depth, _c0) =
            klein.inspect_orientation_internal(&transition_output.opaque_token_cbor)?;

        match orientation {
            Orientation::RealPlusOne => {
                self.routing_table.insert(candidate);
                Ok(JoinResponse {
                    admitted: true,
                    orientation,
                    transition_output,
                    discovered_peers: self.routing_table.all_peers(),
                })
            }
            Orientation::ShadowMinusOne => {
                // Invariant check: unauthorized join never mutates peer topology.
                debug_assert_eq!(self.routing_table.len(), table_len_before);
                let _ = reg_count_before;
                Ok(JoinResponse {
                    admitted: false,
                    orientation,
                    transition_output,
                    discovered_peers: Vec::new(),
                })
            }
        }
    }

    /// Perform 1-RTT hydration across all epochs in `[active_epoch - delta, active_epoch + delta]`
    /// from an authenticated peer, flipping `is_ready()` to `true` only once every active `Psi_t` matches.
    pub fn hydrate_from_peer(&mut self, peer: &mut MeshNode) -> Result<HydrationReport, MeshError> {
        let start = Instant::now();
        self.window = peer.window;
        let min_ep = self.window.min_accepted();
        let max_ep = self.window.max_accepted();

        let mut synced = Vec::new();
        let mut total_bytes = 0usize;
        for epoch_t in min_ep..=max_ep {
            let outcome = reconcile_epoch(self, peer, epoch_t)?;
            total_bytes += outcome.bytes_transferred;
            if self.epoch_psi(epoch_t) != peer.epoch_psi(epoch_t) {
                return Err(MeshError::HydrationPsiMismatch { epoch_t });
            }
            synced.push(epoch_t);
        }

        // Also register each other in deterministic XOR routing tables if not already present.
        self.routing_table.insert(peer.local_peer.clone());
        peer.routing_table.insert(self.local_peer.clone());

        let elapsed_ms = start.elapsed().as_millis() as u64;
        self.last_hydration_ms = elapsed_ms;
        self.hydrated = true;

        Ok(HydrationReport {
            active_epochs_synced: synced,
            total_bytes_transferred: total_bytes,
            hydration_ms: elapsed_ms,
            ready: self.hydrated,
        })
    }

    /// Record a spent nullifier ONLY if this mesh node has completed 1-RTT hydration (`is_ready() == true`).
    pub fn record_spend_if_ready(
        &mut self,
        eta: [u8; 32],
        tx_digest: [u8; 32],
        batch_id: &str,
        note_epoch: u64,
        gate: Option<(&dyn EpochGate, Option<&[u8]>)>,
    ) -> Result<SpendIfReadyOutcome, MeshError> {
        if !self.hydrated {
            return Err(MeshError::NodeNotReady);
        }
        let receipt = self.state_registry.commit_in_window(
            eta,
            tx_digest,
            batch_id,
            note_epoch,
            &self.window,
            gate,
        )?;
        let epoch_psi = self.epoch_psi(note_epoch);
        Ok(SpendIfReadyOutcome { receipt, epoch_psi })
    }

    pub fn advance_epoch(&mut self, new_active_epoch: u64) -> usize {
        self.window.active_epoch = new_active_epoch;
        let ev1 = self.state_registry.advance_epoch(new_active_epoch, self.window.delta);
        let ev2 = self.decoy_table.advance_epoch(new_active_epoch);
        let total = ev1 + ev2;
        self.evictions_total += total as u64;
        total
    }

    /// Synchronize one epoch between `self` and `peer` (transfers 0 bytes if `Psi_t` matches).
    pub fn sync_epoch_with(
        &mut self,
        peer: &mut MeshNode,
        epoch_t: u64,
    ) -> Result<SyncOutcome, MeshError> {
        Ok(reconcile_epoch(self, peer, epoch_t)?)
    }

    /// Surgically decoy `leaf_addr` in `epoch_t` locally and immediately synchronize `epoch_t`
    /// with a slice of peers.
    pub fn decoy_leaf_and_sync(
        &mut self,
        leaf_addr: LeafAddress,
        epoch_t: u64,
        peers: &mut [&mut MeshNode],
    ) -> Result<Vec<SyncOutcome>, MeshError> {
        self.decoy_table.decoy_leaf(leaf_addr, epoch_t);
        let mut outcomes = Vec::with_capacity(peers.len());
        for peer in peers.iter_mut() {
            outcomes.push(reconcile_epoch(self, *peer, epoch_t)?);
        }
        Ok(outcomes)
    }
}

impl EpochSyncTarget for MeshNode {
    fn epoch_psi(&self, epoch_t: u64) -> [u8; 32] {
        let nullifiers = self.export_nullifiers_set(epoch_t);
        let decoys = self.export_decoys_set(epoch_t);
        let crl = self.export_crl_set();
        compute_psi(epoch_t, &nullifiers, &decoys, &crl)
    }

    fn export_nullifiers_set(&self, epoch_t: u64) -> BTreeSet<[u8; 32]> {
        self.state_registry
            .export_epoch_records(epoch_t)
            .into_iter()
            .map(|r| r.eta)
            .collect()
    }

    fn export_receipts_for(&self, epoch_t: u64, etas: &[[u8; 32]]) -> Vec<SpendReceipt> {
        let wanted: BTreeSet<[u8; 32]> = etas.iter().copied().collect();
        self.state_registry
            .export_epoch_records(epoch_t)
            .into_iter()
            .filter(|r| wanted.contains(&r.eta))
            .collect()
    }

    fn apply_imported_receipts(
        &mut self,
        epoch_t: u64,
        receipts: Vec<SpendReceipt>,
    ) -> Result<usize, RegistryError> {
        let mut applied = 0usize;
        for receipt in receipts {
            if self.state_registry.import_epoch_record(epoch_t, receipt)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    fn export_decoys_set(&self, epoch_t: u64) -> BTreeSet<LeafAddress> {
        self.decoy_table.epoch_decoys(epoch_t).into_iter().collect()
    }

    fn apply_imported_decoys(&mut self, epoch_t: u64, decoys: Vec<LeafAddress>) -> usize {
        let mut inserted = 0usize;
        for addr in decoys {
            if !self.decoy_table.is_decoyed(addr, epoch_t) {
                self.decoy_table.decoy_leaf(addr, epoch_t);
                inserted += 1;
            }
        }
        inserted
    }

    fn export_crl_set(&self) -> BTreeSet<Digest> {
        self.revocation_filter.crl_commitments.clone()
    }

    fn apply_imported_crl(&mut self, commitments: Vec<Digest>) -> usize {
        let mut applied = 0usize;
        for c in commitments {
            if !self.revocation_filter.is_commitment_revoked(&c) {
                self.revocation_filter.flag_klein_trap(c, "mesh-sync-crl");
                applied += 1;
            }
        }
        applied
    }
}
