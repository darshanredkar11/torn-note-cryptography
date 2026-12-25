use std::collections::BTreeSet;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use torn_note_adapter::codec::b64url_decode;
use torn_note_adapter::http::{
    error_response, handle_http_request_with_fallback, jwks_response, HttpRequest, HttpResponse,
};
use torn_note_adapter::pq::{PqSigningKey, PqVerifyingKey};
use torn_note_adapter::service::{TokenExchangeResponse, TornNoteAdapter};
use torn_note_mesh::psi::{compute_psi, reconcile_epoch, EpochSyncTarget, SyncOutcome};
use torn_note_nullifier_registry::shard::{RegistryError, SpendReceipt};
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;
use torn_note_trust_log::merkle::Digest;
use torn_note_vc_envelope::klein_manifold::{ConstantTimeTwistPadder, Orientation};

use crate::keyring::KeyRing;
use crate::mesh_transport::{MeshNullifierSyncRequest, OutboundMeshPush};
use crate::observability::{SiemExporter, TenantMetricSample};

/// Strictly isolated per-tenant execution context owning its own `NullifierRegistry`,
/// `SurgicalDecoyTable`, `EpochWindow`, `TrustLog`, `KeyRing`, and readiness flag.
pub struct TenantContext {
    pub tenant_id: String,
    pub adapter: TornNoteAdapter,
    pub keyring: KeyRing,
    pub mesh_ready: bool,
    pub mesh_hydration_ms: u64,
    pub transitions_real: u64,
    pub transitions_shadow: u64,
    pub epoch_evictions_total: u64,
    pub root_signing_key: Option<SigningKey>,
    pub pq_root_signing_key: Option<PqSigningKey>,
}

impl TenantContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_id: impl Into<String>,
        mut adapter: TornNoteAdapter,
        initial_kid: impl Into<String>,
        initial_k_trap: [u8; 32],
        trap_reporter_sk: SigningKey,
        padder: ConstantTimeTwistPadder,
        bootstrap_ready: bool,
    ) -> Self {
        let keyring = KeyRing::new(
            initial_kid,
            initial_k_trap,
            trap_reporter_sk,
            padder,
            &adapter.config.legacy_ed25519_pk,
            &adapter.config.mldsa65_pk_bytes,
            &adapter.config.mldsa44_pk_bytes,
        );
        adapter.klein = keyring.make_active_klein();
        Self {
            tenant_id: tenant_id.into(),
            adapter,
            keyring,
            mesh_ready: bootstrap_ready,
            mesh_hydration_ms: 0,
            transitions_real: 0,
            transitions_shadow: 0,
            epoch_evictions_total: 0,
            root_signing_key: None,
            pq_root_signing_key: None,
        }
    }

    pub fn with_root_signing_key(mut self, root_sk: SigningKey) -> Self {
        self.root_signing_key = Some(root_sk);
        self
    }

    /// Issue ML-DSA-65 enrollment certificates with `root` and require them on every login.
    pub fn with_pq_root_signing_key(mut self, root: PqSigningKey) -> Self {
        let issuer = PqVerifyingKey::from_bytes(&root.public_key_bytes())
            .expect("own ML-DSA-65 public key decodes");
        self.adapter = self.adapter.with_pq_issuer(issuer);
        self.pq_root_signing_key = Some(root);
        self
    }

    pub fn active_epoch(&self) -> u64 {
        self.adapter.config.epoch_window.active_epoch
    }

    pub fn current_psi(&self) -> [u8; 32] {
        self.epoch_psi(self.active_epoch())
    }

    pub fn metric_sample(&self) -> TenantMetricSample {
        TenantMetricSample {
            tenant_id: self.tenant_id.clone(),
            transitions_real: self.transitions_real,
            transitions_shadow: self.transitions_shadow,
            surgical_decoys_active: self.adapter.surgical_decoys.total_decoyed_leaves(),
            mesh_psi_synced: if self.mesh_ready { 1 } else { 0 },
            mesh_hydration_ms: self.mesh_hydration_ms,
            epoch_evictions_total: self.epoch_evictions_total,
        }
    }

    /// Zero-downtime `K_trap` rotation keeping in-flight sessions verifiable.
    pub fn rotate_k_trap(&mut self, new_kid: impl Into<String>, new_k_trap: [u8; 32]) {
        self.adapter.klein = self.keyring.rotate_k_trap(new_kid, new_k_trap);
    }

    /// Advance epoch floor for both `NullifierRegistry` and `SurgicalDecoyTable` in this tenant only.
    pub fn advance_epoch(&mut self, active_epoch: u64) -> usize {
        self.adapter.config.epoch_window.active_epoch = active_epoch;
        let ev1 = self
            .adapter
            .registry
            .advance_epoch(active_epoch, self.adapter.config.epoch_window.delta);
        let ev2 = self.adapter.surgical_decoys.advance_epoch(active_epoch);
        let total = ev1 + ev2;
        self.epoch_evictions_total += total as u64;
        total
    }

    /// Hydrate active window `[active_epoch - delta, active_epoch + delta]` from an authenticated
    /// peer tenant context via 1-RTT `Psi_t` reconciliation before marking this tenant ready.
    pub fn hydrate_from_peer(&mut self, peer: &mut TenantContext) -> Result<usize, RegistryError> {
        let start = Instant::now();
        self.adapter.config.epoch_window = peer.adapter.config.epoch_window;
        let min_ep = self.adapter.config.epoch_window.min_accepted();
        let max_ep = self.adapter.config.epoch_window.max_accepted();

        let mut total_bytes = 0usize;
        for epoch_t in min_ep..=max_ep {
            let sync = reconcile_epoch(self, peer, epoch_t)?;
            total_bytes += sync.bytes_transferred;
            debug_assert_eq!(self.epoch_psi(epoch_t), peer.epoch_psi(epoch_t));
        }

        self.mesh_hydration_ms = start.elapsed().as_millis() as u64;
        self.mesh_ready = true;
        Ok(total_bytes)
    }

    pub fn sync_epoch_with(
        &mut self,
        peer: &mut TenantContext,
        epoch_t: u64,
    ) -> Result<SyncOutcome, RegistryError> {
        reconcile_epoch(self, peer, epoch_t)
    }

    pub fn handle_adapter_http(
        &mut self,
        req: &HttpRequest,
        now_ms: u64,
        siem: &mut SiemExporter,
    ) -> HttpResponse {
        self.handle_adapter_http_with_mesh(req, now_ms, siem).0
    }

    pub fn handle_adapter_http_with_mesh(
        &mut self,
        req: &HttpRequest,
        now_ms: u64,
        siem: &mut SiemExporter,
    ) -> (HttpResponse, Option<OutboundMeshPush>) {
        let (resp, push, siem_notes, _) = self.handle_adapter_http_isolated(req, now_ms);
        for (leaf_idx, psi, detail) in siem_notes {
            siem.emit(
                now_ms,
                &self.tenant_id,
                "klein_trap_neck",
                Some(leaf_idx),
                &psi,
                detail,
            );
        }
        (resp, push)
    }

    pub fn handle_adapter_http_isolated(
        &mut self,
        req: &HttpRequest,
        now_ms: u64,
    ) -> (
        HttpResponse,
        Option<OutboundMeshPush>,
        Vec<(usize, [u8; 32], &'static str)>,
        Option<[u8; 32]>,
    ) {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/jwks.json") => {
                return (jwks_response(&self.keyring.legacy_jwks()), None, Vec::new(), None)
            }
            ("GET", "/.well-known/jwks-pqc.json") => {
                return (jwks_response(&self.keyring.pqc_jwks()), None, Vec::new(), None)
            }
            _ => {}
        }

        if !self.mesh_ready && req.path.starts_with("/v1/") {
            return (
                error_response(
                    503,
                    "Service Unavailable",
                    "mesh_hydration_pending",
                    "service unavailable: mesh hydration pending".to_string(),
                ),
                None,
                Vec::new(),
                None,
            );
        }

        let log_len_before = self.adapter.trust_log.tree_size();
        let crl_len_before = self.adapter.revocation_filter.crl_commitments.len();
        let prev_refs = self.keyring.previous_klein_refs();
        let resp =
            handle_http_request_with_fallback(&mut self.adapter, &prev_refs, req, now_ms);

        let mut outbound_push = None;
        let mut updated_psi = None;
        // Update orientation metrics cleanly on /v1/oauth/token without exposing orientation externally.
        if req.method == "POST" && req.path == "/v1/oauth/token" && resp.status == 200 {
            if let Ok(parsed) = serde_json::from_slice::<TokenExchangeResponse>(&resp.body) {
                if let Ok(tok_cbor) = b64url_decode(&parsed.access_token) {
                    match self.adapter.klein.inspect_orientation_internal(&tok_cbor) {
                        Ok((Orientation::RealPlusOne, _, _)) => {
                            self.transitions_real += 1;
                            updated_psi = Some(self.current_psi());
                            if let Some((note_epoch, receipt)) = self.adapter.take_last_spent_receipt()
                            {
                                outbound_push = Some(OutboundMeshPush::NullifierSync(
                                    MeshNullifierSyncRequest {
                                        tenant_id: self.tenant_id.clone(),
                                        note_epoch,
                                        receipt,
                                    },
                                ));
                            }
                        }
                        _ => self.transitions_shadow += 1,
                    }
                }
            }
        }

        // Collect any newly appended TrustLog entries (e.g., KleinTrap Neck at D_neck) for SIEM.
        let mut siem_notes = Vec::new();
        let log_len_after = self.adapter.trust_log.tree_size();
        let crl_flagged = self.adapter.revocation_filter.crl_commitments.len() > crl_len_before;
        if log_len_after > log_len_before {
            let psi = self.current_psi();
            updated_psi = Some(psi);
            let detail = if crl_flagged {
                "Klein Bottle D_neck self-intersection telemetry + CRL flagged"
            } else {
                "Klein Bottle D_neck self-intersection telemetry (unverified C_0 not flagged)"
            };
            for leaf_idx in log_len_before..log_len_after {
                siem_notes.push((leaf_idx, psi, detail));
            }
        }

        (resp, outbound_push, siem_notes, updated_psi)
    }
}

impl EpochSyncTarget for TenantContext {
    fn epoch_psi(&self, epoch_t: u64) -> [u8; 32] {
        let nullifiers = self.export_nullifiers_set(epoch_t);
        let decoys = self.export_decoys_set(epoch_t);
        let crl = self.export_crl_set();
        compute_psi(epoch_t, &nullifiers, &decoys, &crl)
    }

    fn export_nullifiers_set(&self, epoch_t: u64) -> BTreeSet<[u8; 32]> {
        self.adapter
            .registry
            .export_epoch_records(epoch_t)
            .into_iter()
            .map(|r| r.eta)
            .collect()
    }

    fn export_receipts_for(&self, epoch_t: u64, etas: &[[u8; 32]]) -> Vec<SpendReceipt> {
        let wanted: BTreeSet<[u8; 32]> = etas.iter().copied().collect();
        self.adapter
            .registry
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
        for r in receipts {
            if self.adapter.registry.merge_epoch_record(epoch_t, r)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    fn export_decoys_set(&self, epoch_t: u64) -> BTreeSet<LeafAddress> {
        self.adapter
            .surgical_decoys
            .epoch_decoys(epoch_t)
            .into_iter()
            .collect()
    }

    fn apply_imported_decoys(&mut self, epoch_t: u64, decoys: Vec<LeafAddress>) -> usize {
        let mut added = 0usize;
        for addr in decoys {
            if !self.adapter.surgical_decoys.is_decoyed(addr, epoch_t) {
                self.adapter.surgical_decoys.decoy_leaf(addr, epoch_t);
                added += 1;
            }
        }
        added
    }

    fn export_crl_set(&self) -> BTreeSet<Digest> {
        self.adapter.revocation_filter.crl_commitments.clone()
    }

    fn apply_imported_crl(&mut self, commitments: Vec<Digest>) -> usize {
        let mut added = 0usize;
        for c in commitments {
            if !self.adapter.revocation_filter.is_commitment_revoked(&c) {
                self.adapter
                    .revocation_filter
                    .flag_klein_trap(c, "mesh-sync-crl");
                added += 1;
            }
        }
        added
    }
}
