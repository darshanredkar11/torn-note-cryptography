use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use torn_note_adapter::http::{
    error_response, json_response, read_http_request_with_timeout, write_http_response,
    HttpRequest, HttpResponse, DEFAULT_HTTP_IO_TIMEOUT, MAX_ADAPTER_BODY_BYTES,
};
use torn_note_adapter::pq::PqEnrollmentCert;
use torn_note_mesh::discovery::{PeerDescriptor, XorRoutingTable};
use torn_note_mesh::psi::{compute_psi, EpochSyncTarget};
use torn_note_nullifier_registry::shard::RegistryError;
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::witness::Witness;
use torn_note_vc_envelope::cose_vcdm::{issue_batch_manifest_vc, issue_delegation_vc};
use torn_note_vc_envelope::models::{
    BatchManifestSubjectClaims, DelegationSubjectClaims, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};

use crate::bootstrap::DEFAULT_ENROLLMENT_TTL;
use crate::bootstrap::DEFAULT_MAX_CONCURRENT_REQUESTS;
use crate::mesh_transport::{
    claim_note_with_peers, dispatch_mesh_pushes, normalize_peer_host_port, post_mesh_json, split_state, MeshIdentity, MeshSender,
    MeshDecoySyncRequest, MeshEpochDelta, MeshNullifierSyncRequest, MeshReconcileRequest,
    MeshNoteClaimResponse, MeshReconcileResponse, OutboundMeshPush, HEADER_MESH_AUTH, MESH_HTTP_TIMEOUT,
};
use crate::observability::{render_prometheus_metrics, SiemEvent, SiemExporter, TenantMetricSample};
use crate::tenant::TenantContext;

#[derive(Debug, Deserialize)]
pub struct AdminDecoyLeafRequest {
    pub tenant_id: Option<String>,
    pub leaf_addr_hex: Option<String>,
    pub aud: Option<String>,
    pub route_scope: Option<String>,
    pub leaf_idx: Option<u64>,
    pub epoch_t: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct AdminDecoyLeafResponse {
    pub status: &'static str,
    pub tenant_id: String,
    pub leaf_addr_hex: String,
    pub epoch_t: u64,
    pub psi_t_hex: String,
    pub siem_seq: u64,
}

#[derive(Debug, Deserialize)]
pub struct AdminEnrollRequest {
    pub tenant_id: Option<String>,
    pub c0_hex: String,
    pub holder_pk_hex: String,
    /// ML-DSA-65 public key of the device. Required when the server enforces post-quantum login.
    pub holder_pq_pk_hex: Option<String>,
    /// Ed25519 public key that attests this device's epoch counter. Required with `holder_pq_pk_hex`.
    pub hw_gate_pk_hex: Option<String>,
    pub t_max: Option<u32>,
    pub max_k: Option<u32>,
    pub batch_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminEnrollResponse {
    pub tenant_id: String,
    pub batch_id: String,
    pub delegation_vc_hex: String,
    pub batch_manifest_vc_hex: String,
    pub root_pk_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_enrollment_cert_hex: Option<String>,
}

#[derive(Debug, Serialize)]
struct HealthResponse<'a> {
    status: &'a str,
    service: &'a str,
    version: &'a str,
    node_id_hex: String,
}

fn header_get<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers.get(&lower).map(String::as_str)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(input.trim()).map_err(|e| e.to_string())?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| "expected 32-byte hex LeafAddress".to_string())
}

struct ReadinessSlot {
    ready: Arc<AtomicBool>,
    psi_hex: Arc<RwLock<String>>,
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Multi-tenant deployable Torn Note proxy server with:
/// - Per-tenant `Arc<Mutex<TenantContext>>` isolation & lock-free `/healthz` + `/readyz`
/// - Bounded in-flight worker concurrency (`503 Retry-After: 1` on saturation) & panic containment
/// - XOR-metric peer routing & `Psi_t` mesh readiness gating (`/readyz`)
/// - Zero-downtime `KeyRing` rotation per tenant
/// - Klein Bottle RFC 8693 / RFC 7662 / RFC 9964 endpoints
/// - Authenticated SRE surgical decoy injection (`POST /admin/v1/decoy-leaf`)
/// - Prometheus `/metrics` & structured JSON `TrustLog` SIEM exporter (`/admin/v1/siem`)
pub struct TornNoteServer {
    pub local_peer: PeerDescriptor,
    pub routing_table: Mutex<XorRoutingTable>,
    pub tenants: RwLock<BTreeMap<String, Arc<Mutex<TenantContext>>>>,
    ready_slots: RwLock<BTreeMap<String, ReadinessSlot>>,
    cluster_ready: AtomicBool,
    tenant_count: AtomicUsize,
    pub default_tenant: String,
    admin_token: String,
    metrics_token: Option<String>,
    pub mesh_peers: RwLock<Vec<String>>,
    mesh: Arc<MeshIdentity>,
    pub siem: Mutex<SiemExporter>,
    in_flight: Arc<AtomicUsize>,
    max_concurrent_requests: usize,
    io_timeout: Duration,
    cluster_size: Option<usize>,
    response_floor: Option<Duration>,
    enrollment_ttl: Duration,
}

impl TornNoteServer {
    pub fn new(
        local_peer: PeerDescriptor,
        admin_token: impl Into<String>,
        default_tenant: impl Into<String>,
    ) -> Self {
        let admin_token = admin_token.into();
        let mesh_auth_key = blake3::derive_key("TORN-MESH-AUTH/v1", admin_token.as_bytes());
        let node_key = SigningKey::from_bytes(&crate::bootstrap::csprng_32().expect("OS CSPRNG"));
        let routing_table = XorRoutingTable::new(local_peer.node_id);
        Self {
            local_peer,
            routing_table: Mutex::new(routing_table),
            tenants: RwLock::new(BTreeMap::new()),
            ready_slots: RwLock::new(BTreeMap::new()),
            cluster_ready: AtomicBool::new(false),
            tenant_count: AtomicUsize::new(0),
            default_tenant: default_tenant.into(),
            admin_token,
            metrics_token: std::env::var("TORN_METRICS_TOKEN")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            mesh_peers: RwLock::new(Vec::new()),
            mesh: Arc::new(MeshIdentity::new(mesh_auth_key, node_key, BTreeSet::new())),
            siem: Mutex::new(SiemExporter::default()),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            io_timeout: DEFAULT_HTTP_IO_TIMEOUT,
            cluster_size: None,
            response_floor: None,
            enrollment_ttl: DEFAULT_ENROLLMENT_TTL,
        }
    }

    pub fn with_mesh_peers(self, peers: Vec<String>) -> Self {
        self.set_mesh_peers(peers);
        self
    }

    pub fn set_mesh_peers(&self, peers: Vec<String>) {
        let mut g = self.mesh_peers.write().unwrap_or_else(|e| e.into_inner());
        *g = peers;
    }

    pub fn mesh_peers_snapshot(&self) -> Vec<String> {
        self.mesh_peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Join the cluster sharing `mesh_auth_key` under a node key made for this process.
    pub fn with_mesh_auth_key(self, mesh_auth_key: [u8; 32]) -> Self {
        let node_key = SigningKey::from_bytes(&crate::bootstrap::csprng_32().expect("OS CSPRNG"));
        self.with_mesh_identity(MeshIdentity::new(mesh_auth_key, node_key, BTreeSet::new()))
    }

    pub fn with_mesh_identity(mut self, identity: MeshIdentity) -> Self {
        self.mesh = Arc::new(identity);
        self
    }

    pub fn node_public_key(&self) -> [u8; 32] {
        self.mesh.node_pk()
    }

    /// Total number of nodes in the cluster, this one included. Defaults to the peer list plus this
    /// node; set it explicitly when peers are discovered, since a partial peer list would make the
    /// spend majority too small.
    pub fn with_cluster_size(mut self, nodes: usize) -> Self {
        self.cluster_size = Some(nodes);
        self
    }

    /// Lifetime of issued enrollments. The tenant's `WitnessPolicy::max_checkpoint_age_ms` must be at
    /// least this long, since every login re-checks the enrollment's log receipts.
    pub fn with_enrollment_ttl(mut self, ttl: Duration) -> Self {
        self.enrollment_ttl = ttl;
        self
    }

    /// Answer login requests only at multiples of `floor` after they arrive, so that real, fake and
    /// refused logins take the same time as long as the work fits inside `floor`.
    pub fn with_response_floor(mut self, floor: Duration) -> Self {
        self.response_floor = (!floor.is_zero()).then_some(floor);
        self
    }

    /// Peers that must grant a spend for it to hold a cluster-wide majority with this node.
    fn peer_grants_needed(&self, peers: &[String]) -> usize {
        let self_ep = normalize_peer_host_port(&self.local_peer.endpoint);
        let listed = peers
            .iter()
            .filter(|p| normalize_peer_host_port(p) != self_ep)
            .count();
        // An explicit size may be listed in full, this node included under a name it cannot recognise.
        self.cluster_size.map_or(listed + 1, |n| n.max(listed)) / 2
    }

    /// Replicate a request's side effects. A login only stands if a majority of the cluster agrees
    /// that this node was first to spend the note; otherwise the caller gets a shadow token.
    fn settle_pushes(
        &self,
        req: &HttpRequest,
        resp: HttpResponse,
        pushes: Vec<OutboundMeshPush>,
        now_ms: u64,
    ) -> HttpResponse {
        let peers = self.mesh_peers_snapshot();
        let (claims, notices): (Vec<_>, Vec<_>) = pushes
            .into_iter()
            .partition(|p| matches!(p, OutboundMeshPush::NullifierSync(_)));
        if !notices.is_empty() && !peers.is_empty() {
            let (peers, own) = (peers.clone(), self.local_peer.endpoint.clone());
            let mesh = Arc::clone(&self.mesh);
            let administrator = req.path.starts_with("/admin/");
            let send = std::thread::spawn(move || dispatch_mesh_pushes(&peers, Some(&own), &mesh, &notices));
            // An administrator waits until peers know. Anyone else must not see, by the delay, that
            // their request caused a revocation.
            if administrator {
                let _ = send.join();
            }
        }
        let needed = self.peer_grants_needed(&peers);
        for claim in claims {
            let OutboundMeshPush::NullifierSync(claim) = claim else {
                continue;
            };
            if needed > 0
                && !claim_note_with_peers(&peers, &self.mesh, &claim, needed)
            {
                return self.shadow_login_response(req, &claim.tenant_id, now_ms);
            }
        }
        resp
    }

    fn shadow_login_response(&self, req: &HttpRequest, tenant_id: &str, now_ms: u64) -> HttpResponse {
        let shadow = self.get_tenant(tenant_id).and_then(|handle| {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            tenant.transitions_real = tenant.transitions_real.saturating_sub(1);
            tenant.transitions_shadow += 1;
            tenant.adapter.shadow_token_exchange(&req.body, now_ms).ok()
        });
        match shadow {
            Some(body) => json_response(200, "OK", &body),
            None => error_response(
                500,
                "Internal Server Error",
                "server_error",
                "login could not be completed".to_string(),
            ),
        }
    }

    /// Endpoints whose answer must not reveal, by its timing, whether a login or token was real.
    /// Introspection by an authenticated app is exempt: it is told the answer anyway.
    fn hides_outcome(&self, req: &HttpRequest) -> bool {
        match req.path.as_str() {
            "/v1/oauth/token" => true,
            p if p == "/v1/oauth/introspect" || p.starts_with("/v1/envoy/ext-authz") => {
                let secret = header_get(&req.headers, "x-tornnote-rp-auth").or_else(|| {
                    header_get(&req.headers, "authorization")
                        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                });
                let tid = header_get(&req.headers, "x-tenant-id").unwrap_or(&self.default_tenant);
                !self.get_tenant(tid).is_some_and(|t| {
                    let tenant = t.lock().unwrap_or_else(|e| e.into_inner());
                    tenant.adapter.verify_rp_secret(secret)
                })
            }
            _ => false,
        }
    }

    fn pace(&self, req: &HttpRequest, started: Instant) {
        let Some(floor) = self.response_floor.filter(|_| self.hides_outcome(req)) else {
            return;
        };
        let steps = started.elapsed().as_nanos() / floor.as_nanos() + 1;
        let target = floor.saturating_mul(u32::try_from(steps).unwrap_or(u32::MAX));
        std::thread::sleep(target.saturating_sub(started.elapsed()));
    }

    pub fn with_max_concurrent_requests(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent_requests = max_concurrent.max(1);
        self
    }

    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    pub fn with_metrics_token(mut self, token: impl Into<String>) -> Self {
        let t = token.into();
        self.metrics_token = if t.is_empty() { None } else { Some(t) };
        self
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn get_tenant(&self, tenant_id: &str) -> Option<Arc<Mutex<TenantContext>>> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .cloned()
    }

    pub fn with_tenant<R>(&self, tenant_id: &str, f: impl FnOnce(&TenantContext) -> R) -> R {
        let handle = self
            .get_tenant(tenant_id)
            .unwrap_or_else(|| panic!("unknown tenant '{tenant_id}'"));
        let guard = handle.lock().unwrap_or_else(|e| e.into_inner());
        f(&guard)
    }

    pub fn with_tenant_mut<R>(
        &self,
        tenant_id: &str,
        f: impl FnOnce(&mut TenantContext) -> R,
    ) -> R {
        let handle = self
            .get_tenant(tenant_id)
            .unwrap_or_else(|| panic!("unknown tenant '{tenant_id}'"));
        let mut guard = handle.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    fn refresh_cluster_ready(&self) {
        let slots = self.ready_slots.read().unwrap_or_else(|e| e.into_inner());
        let all_ready = !slots.is_empty()
            && slots
                .values()
                .all(|s| s.ready.load(Ordering::Acquire));
        self.cluster_ready.store(all_ready, Ordering::Release);
    }

    fn update_tenant_readiness_snapshot(&self, tenant_id: &str, ready: bool, psi: [u8; 32]) {
        let psi_str = hex::encode(psi);
        {
            let slots = self.ready_slots.read().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = slots.get(tenant_id) {
                slot.ready.store(ready, Ordering::Release);
                *slot.psi_hex.write().unwrap_or_else(|e| e.into_inner()) = psi_str;
            }
        }
        self.refresh_cluster_ready();
    }

    fn update_tenant_psi_snapshot(&self, tenant_id: &str, psi: [u8; 32]) {
        let slots = self.ready_slots.read().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = slots.get(tenant_id) {
            *slot.psi_hex.write().unwrap_or_else(|e| e.into_inner()) = hex::encode(psi);
        }
    }

    pub fn insert_tenant(&self, ctx: TenantContext) {
        let tid = ctx.tenant_id.clone();
        let ready = ctx.mesh_ready;
        let psi_str = hex::encode(ctx.current_psi());
        {
            let mut map = self.tenants.write().unwrap_or_else(|e| e.into_inner());
            map.insert(tid.clone(), Arc::new(Mutex::new(ctx)));
            self.tenant_count.store(map.len(), Ordering::Release);
        }
        {
            let mut slots = self.ready_slots.write().unwrap_or_else(|e| e.into_inner());
            slots.insert(
                tid,
                ReadinessSlot {
                    ready: Arc::new(AtomicBool::new(ready)),
                    psi_hex: Arc::new(RwLock::new(psi_str)),
                },
            );
        }
        self.refresh_cluster_ready();
    }

    pub fn is_cluster_ready(&self) -> bool {
        self.cluster_ready.load(Ordering::Acquire)
    }

    pub fn hydrate_tenant_from_peer(
        &self,
        tenant_id: &str,
        peer: &TornNoteServer,
    ) -> Result<usize, String> {
        let local_handle = self
            .get_tenant(tenant_id)
            .ok_or_else(|| format!("unknown local tenant '{tenant_id}'"))?;
        let peer_handle = peer
            .get_tenant(tenant_id)
            .ok_or_else(|| format!("unknown peer tenant '{tenant_id}'"))?;

        let (bytes, ready, psi) = {
            let mut local_t = local_handle.lock().unwrap_or_else(|e| e.into_inner());
            let mut peer_t = peer_handle.lock().unwrap_or_else(|e| e.into_inner());
            let bytes = local_t
                .hydrate_from_peer(&mut peer_t)
                .map_err(|e| e.to_string())?;
            (bytes, local_t.mesh_ready, local_t.current_psi())
        };

        self.update_tenant_readiness_snapshot(tenant_id, ready, psi);
        self.routing_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer.local_peer.clone());
        peer.routing_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(self.local_peer.clone());
        Ok(bytes)
    }

    /// SRE surgical decoy injection + immediate 1-RTT mesh push across connected `peers`.
    pub fn admin_decoy_and_broadcast(
        &self,
        tenant_id: &str,
        leaf_addr: LeafAddress,
        epoch_t: u64,
        now_ms: u64,
        peers: &mut [&mut TornNoteServer],
    ) -> Result<AdminDecoyLeafResponse, String> {
        let local_handle = self
            .get_tenant(tenant_id)
            .ok_or_else(|| format!("unknown tenant '{tenant_id}'"))?;

        let psi = {
            let mut tenant = local_handle.lock().unwrap_or_else(|e| e.into_inner());
            tenant.adapter.decoy_leaf(leaf_addr, epoch_t);
            tenant.current_psi()
        };
        self.update_tenant_psi_snapshot(tenant_id, psi);

        let ev = {
            let mut siem = self.siem.lock().unwrap_or_else(|e| e.into_inner());
            siem.emit(
                now_ms,
                tenant_id,
                "surgical_decoy",
                None,
                &psi,
                format!(
                    "SRE surgical decoy applied to leaf {} at epoch {}",
                    hex::encode(leaf_addr.0),
                    epoch_t
                ),
            )
        };

        for peer_srv in peers.iter_mut() {
            if let Some(peer_handle) = peer_srv.get_tenant(tenant_id) {
                let (peer_ready, peer_psi) = {
                    let mut local_t = local_handle.lock().unwrap_or_else(|e| e.into_inner());
                    let mut peer_t = peer_handle.lock().unwrap_or_else(|e| e.into_inner());
                    local_t
                        .sync_epoch_with(&mut peer_t, epoch_t)
                        .map_err(|e| e.to_string())?;
                    (peer_t.mesh_ready, peer_t.current_psi())
                };
                peer_srv.update_tenant_readiness_snapshot(tenant_id, peer_ready, peer_psi);
            }
        }

        Ok(AdminDecoyLeafResponse {
            status: "decoyed",
            tenant_id: tenant_id.to_string(),
            leaf_addr_hex: hex::encode(leaf_addr.0),
            epoch_t,
            psi_t_hex: hex::encode(psi),
            siem_seq: ev.seq,
        })
    }

    pub fn siem_events(&self) -> Vec<SiemEvent> {
        self.siem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .events()
    }

    pub fn prometheus_metrics(&self) -> String {
        let handles: Vec<Arc<Mutex<TenantContext>>> = self
            .tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let samples: Vec<TenantMetricSample> = handles
            .iter()
            .map(|h| h.lock().unwrap_or_else(|e| e.into_inner()).metric_sample())
            .collect();
        render_prometheus_metrics(&samples)
    }

    fn verify_admin_auth(&self, req: &HttpRequest) -> bool {
        let provided = header_get(&req.headers, "x-tornnote-admin-token")
            .or_else(|| {
                header_get(&req.headers, "authorization")
                    .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
            })
            .unwrap_or("");
        !self.admin_token.is_empty() && constant_time_eq(&self.admin_token, provided)
    }

    fn verify_metrics_auth(&self, req: &HttpRequest) -> bool {
        let provided = header_get(&req.headers, "authorization")
            .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
            .unwrap_or("");
        if let Some(ref mt) = self.metrics_token {
            return !mt.is_empty() && constant_time_eq(mt, provided);
        }
        self.verify_admin_auth(req)
    }

    fn verify_mesh_auth(&self, req: &HttpRequest) -> Option<MeshSender> {
        self.mesh.open_request(
            &req.method,
            &req.path,
            &req.body,
            header_get(&req.headers, HEADER_MESH_AUTH),
        )
    }

    fn prepare_reconcile_query(
        &self,
        tenant_id: &str,
    ) -> Result<(Vec<u64>, BTreeMap<u64, String>), String> {
        let handle = self
            .get_tenant(tenant_id)
            .ok_or_else(|| format!("unknown tenant '{tenant_id}'"))?;
        let tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
        let win = tenant.adapter.config.epoch_window;
        let min_ep = win.min_accepted();
        let max_ep = win.max_accepted();
        let mut epochs = Vec::new();
        let mut local_psi = BTreeMap::new();
        for ep in min_ep..=max_ep {
            epochs.push(ep);
            local_psi.insert(ep, hex::encode(tenant.epoch_psi(ep)));
        }
        Ok((epochs, local_psi))
    }

    /// Add a peer's spends, decoys and revocations to this node's own. Nothing is ever removed.
    fn merge_state(tenant: &mut TenantContext, state: &MeshReconcileResponse) -> Result<(), String> {
        let digests = |items: &[String]| items.iter().map(|h| decode_hex_32(h)).collect::<Result<Vec<_>, _>>();
        tenant.apply_imported_crl(digests(&state.crl_commitments_hex)?);
        for delta in state.epochs.iter().filter(|d| !d.identical) {
            tenant
                .apply_imported_receipts(delta.epoch_t, delta.receipts.clone())
                .map_err(|e| e.to_string())?;
            let decoys = digests(&delta.decoys_hex)?.into_iter().map(LeafAddress).collect();
            tenant.apply_imported_decoys(delta.epoch_t, decoys);
        }
        tenant.save_revocations().map_err(|e| format!("cannot save revocations: {e}"))
    }

    /// Merge a peer's answer, and return whatever this node holds that the peer did not.
    fn apply_reconcile_response(
        &self,
        tenant_id: &str,
        peer_addr: &str,
        node_pk: [u8; 32],
        resp: &MeshReconcileResponse,
        elapsed_ms: u64,
    ) -> Result<MeshReconcileResponse, String> {
        let handle = self
            .get_tenant(tenant_id)
            .ok_or_else(|| format!("unknown tenant '{tenant_id}'"))?;
        let peer_crl: BTreeSet<[u8; 32]> =
            resp.crl_commitments_hex.iter().map(|h| decode_hex_32(h)).collect::<Result<_, _>>()?;

        let (missing, psi_now) = {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            Self::merge_state(&mut tenant, resp)?;

            let mut missing = MeshReconcileResponse {
                tenant_id: tenant_id.to_string(),
                epochs: Vec::new(),
                crl_commitments_hex: Vec::new(),
            };
            for delta in resp.epochs.iter().filter(|d| !d.identical) {
                let etas: BTreeSet<[u8; 32]> = delta.receipts.iter().map(|r| r.eta).collect();
                let decoys = delta
                    .decoys_hex
                    .iter()
                    .map(|h| decode_hex_32(h).map(LeafAddress))
                    .collect::<Result<BTreeSet<_>, _>>()?;
                if hex::encode(compute_psi(delta.epoch_t, &etas, &decoys, &peer_crl)) != delta.psi_t_hex {
                    return Err(format!("peer '{peer_addr}' sent an incomplete epoch {}", delta.epoch_t));
                }
                let spent: Vec<[u8; 32]> =
                    tenant.export_nullifiers_set(delta.epoch_t).difference(&etas).copied().collect();
                missing.epochs.push(MeshEpochDelta {
                    epoch_t: delta.epoch_t,
                    psi_t_hex: String::new(),
                    identical: false,
                    receipts: tenant.export_receipts_for(delta.epoch_t, &spent),
                    decoys_hex: tenant
                        .export_decoys_set(delta.epoch_t)
                        .difference(&decoys)
                        .map(|a| hex::encode(a.0))
                        .collect(),
                });
            }
            if !missing.epochs.is_empty() {
                missing.crl_commitments_hex =
                    tenant.export_crl_set().difference(&peer_crl).map(hex::encode).collect();
            }

            tenant.mesh_hydration_ms = elapsed_ms;
            tenant.mesh_ready = true;
            (missing, tenant.current_psi())
        };

        self.update_tenant_readiness_snapshot(tenant_id, true, psi_now);
        self.routing_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(PeerDescriptor::new(node_pk, format!("http://{peer_addr}")));
        Ok(missing)
    }

    /// Exchange state with every configured peer, in both directions. The node is ready once it holds
    /// everything at least one peer holds. No tenant lock is held while waiting on the network.
    pub fn hydrate_tenant_over_network(&self, tenant_id: &str) -> Result<usize, String> {
        let peers = self.mesh_peers_snapshot();
        if peers.is_empty() {
            return Err("no mesh peers configured for network hydration".to_string());
        }
        let self_ep = normalize_peer_host_port(&self.local_peer.endpoint).to_string();
        let (mut received, mut reached) = (0, false);
        let mut last_err = "no reachable peer".to_string();
        for peer in peers.iter().map(|p| normalize_peer_host_port(p)).filter(|p| *p != self_ep) {
            match self.exchange_state(tenant_id, peer) {
                Ok(bytes) => {
                    received += bytes;
                    reached = true;
                }
                Err(e) => last_err = e,
            }
        }
        if reached {
            Ok(received)
        } else {
            Err(last_err)
        }
    }

    fn exchange_state(&self, tenant_id: &str, peer: &str) -> Result<usize, String> {
        let start = Instant::now();
        let (epochs, peer_psi) = self.prepare_reconcile_query(tenant_id)?;
        let query = MeshReconcileRequest { tenant_id: tenant_id.to_string(), epochs, peer_psi };
        let answer = post_mesh_json(peer, "/mesh/v1/reconcile", &query, &self.mesh, MESH_HTTP_TIMEOUT)?;
        if answer.node_pk == self.mesh.node_pk() {
            return Err(format!("'{peer}' is this node"));
        }
        if answer.status != 200 {
            let detail = String::from_utf8_lossy(&answer.body).into_owned();
            return Err(format!("peer '{peer}' returned HTTP {}: {detail}", answer.status));
        }
        let state: MeshReconcileResponse = serde_json::from_slice(&answer.body).map_err(|e| e.to_string())?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let missing = self.apply_reconcile_response(tenant_id, peer, answer.node_pk, &state, elapsed_ms)?;
        let pushes: Vec<_> = split_state(missing).into_iter().map(OutboundMeshPush::StateMerge).collect();
        dispatch_mesh_pushes(&[peer.to_string()], None, &self.mesh, &pushes);
        Ok(answer.body.len())
    }

    fn handle_mesh_state_merge(&self, req: &HttpRequest) -> HttpResponse {
        let state: MeshReconcileResponse = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        };
        let Some(handle) = self.get_tenant(&state.tenant_id) else {
            return error_response(
                404,
                "Not Found",
                "unknown_tenant",
                format!("unknown tenant '{}'", state.tenant_id),
            );
        };
        let (merged, psi) = {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            (Self::merge_state(&mut tenant, &state), tenant.current_psi())
        };
        self.update_tenant_psi_snapshot(&state.tenant_id, psi);
        match merged {
            Ok(()) => json_response(200, "OK", &serde_json::json!({"status": "ok"})),
            Err(e) => error_response(400, "Bad Request", "invalid_state", e),
        }
    }

    fn handle_mesh_reconcile(&self, req: &HttpRequest) -> HttpResponse {
        let parsed: MeshReconcileRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        };
        let Some(handle) = self.get_tenant(&parsed.tenant_id) else {
            return error_response(
                404,
                "Not Found",
                "unknown_tenant",
                format!("unknown tenant '{}'", parsed.tenant_id),
            );
        };
        let tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
        let mut any_diff = false;
        let mut deltas = Vec::with_capacity(parsed.epochs.len());
        for &epoch_t in &parsed.epochs {
            let local_psi = tenant.epoch_psi(epoch_t);
            let local_psi_hex = hex::encode(local_psi);
            let identical = parsed
                .peer_psi
                .get(&epoch_t)
                .map(|p| p == &local_psi_hex)
                .unwrap_or(false);
            if identical {
                deltas.push(MeshEpochDelta {
                    epoch_t,
                    psi_t_hex: local_psi_hex,
                    identical: true,
                    receipts: Vec::new(),
                    decoys_hex: Vec::new(),
                });
            } else {
                any_diff = true;
                let etas: Vec<[u8; 32]> = tenant.export_nullifiers_set(epoch_t).into_iter().collect();
                let receipts = tenant.export_receipts_for(epoch_t, &etas);
                let decoys_hex = tenant
                    .export_decoys_set(epoch_t)
                    .into_iter()
                    .map(|addr| hex::encode(addr.0))
                    .collect();
                deltas.push(MeshEpochDelta {
                    epoch_t,
                    psi_t_hex: local_psi_hex,
                    identical: false,
                    receipts,
                    decoys_hex,
                });
            }
        }
        let crl_commitments_hex = if any_diff {
            tenant
                .export_crl_set()
                .into_iter()
                .map(|c| hex::encode(c))
                .collect()
        } else {
            Vec::new()
        };
        json_response(
            200,
            "OK",
            &MeshReconcileResponse {
                tenant_id: parsed.tenant_id,
                epochs: deltas,
                crl_commitments_hex,
            },
        )
    }

    fn handle_mesh_decoy_sync(&self, req: &HttpRequest) -> HttpResponse {
        let parsed: MeshDecoySyncRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        };
        let leaf_bytes = match decode_hex_32(&parsed.leaf_addr_hex) {
            Ok(b) => b,
            Err(e) => return error_response(400, "Bad Request", "invalid_leaf_addr", e),
        };
        let Some(handle) = self.get_tenant(&parsed.tenant_id) else {
            return error_response(
                404,
                "Not Found",
                "unknown_tenant",
                format!("unknown tenant '{}'", parsed.tenant_id),
            );
        };
        let (psi_epoch, psi_cur) = {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            let leaf_addr = LeafAddress(leaf_bytes);
            tenant.adapter.decoy_leaf(leaf_addr, parsed.epoch_t);
            if let Err(e) = tenant.save_revocations() {
                return error_response(500, "Internal Server Error", "storage_error", e.to_string());
            }
            (tenant.epoch_psi(parsed.epoch_t), tenant.current_psi())
        };
        self.update_tenant_psi_snapshot(&parsed.tenant_id, psi_cur);
        json_response(
            200,
            "OK",
            &serde_json::json!({
                "status": "ok",
                "tenant_id": parsed.tenant_id,
                "epoch_t": parsed.epoch_t,
                "psi_t_hex": hex::encode(psi_epoch),
            }),
        )
    }

    fn handle_mesh_nullifier_sync(&self, req: &HttpRequest) -> HttpResponse {
        let parsed: MeshNullifierSyncRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        };
        let Some(handle) = self.get_tenant(&parsed.tenant_id) else {
            return error_response(
                404,
                "Not Found",
                "unknown_tenant",
                format!("unknown tenant '{}'", parsed.tenant_id),
            );
        };
        let res = {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            let imported = tenant
                .adapter
                .registry
                .import_epoch_record(parsed.note_epoch, parsed.receipt);
            let psi = tenant.current_psi();
            (imported, psi)
        };
        match res.0 {
            Ok(imported) => {
                if imported {
                    self.update_tenant_psi_snapshot(&parsed.tenant_id, res.1);
                }
                json_response(
                    200,
                    "OK",
                    &serde_json::json!({
                        "status": "ok",
                        "tenant_id": parsed.tenant_id,
                        "note_epoch": parsed.note_epoch,
                        "imported": imported,
                    }),
                )
            }
            Err(RegistryError::DoubleSpendConflict { .. }) => error_response(
                409,
                "Conflict",
                "double_spend_conflict",
                "conflicting nullifier spend receipt".to_string(),
            ),
            Err(e) => error_response(400, "Bad Request", "invalid_receipt", e.to_string()),
        }
    }

    /// Record a peer's spend if, and only if, this node has never seen the note spent.
    fn handle_mesh_note_claim(&self, req: &HttpRequest) -> HttpResponse {
        let parsed: MeshNullifierSyncRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        };
        let granted = self.get_tenant(&parsed.tenant_id).is_some_and(|handle| {
            let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
            // A node that has not caught up may have missed an earlier spend, so it cannot vouch.
            let first = matches!(
                tenant
                    .adapter
                    .registry
                    .import_epoch_record(parsed.note_epoch, parsed.receipt),
                Ok(true)
            );
            let (ready, psi) = (tenant.mesh_ready, tenant.current_psi());
            drop(tenant);
            self.update_tenant_psi_snapshot(&parsed.tenant_id, psi);
            first && ready
        });
        json_response(
            200,
            "OK",
            &MeshNoteClaimResponse { granted },
        )
    }

    pub fn handle_http_request(&self, req: &HttpRequest, now_ms: u64) -> HttpResponse {
        let started = Instant::now();
        let (resp, pushes) = self.handle_http_request_deferred_mesh(req, now_ms);
        let resp = self.settle_pushes(req, resp, pushes, now_ms);
        self.pace(req, started);
        resp
    }

    pub fn handle_http_request_deferred_mesh(
        &self,
        req: &HttpRequest,
        now_ms: u64,
    ) -> (HttpResponse, Vec<OutboundMeshPush>) {
        if req.body.len() > MAX_ADAPTER_BODY_BYTES {
            return (
                error_response(
                    413,
                    "Payload Too Large",
                    "payload_too_large",
                    format!("body exceeds {MAX_ADAPTER_BODY_BYTES} bytes"),
                ),
                Vec::new(),
            );
        }

        if req.path.starts_with("/mesh/v1/") {
            let Some(sender) = self.verify_mesh_auth(req) else {
                return (
                    error_response(
                        401,
                        "Unauthorized",
                        "unauthorized_mesh",
                        "valid X-TornNote-Mesh-Auth required".to_string(),
                    ),
                    Vec::new(),
                );
            };
            let mut resp = match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/mesh/v1/reconcile") => self.handle_mesh_reconcile(req),
                ("POST", "/mesh/v1/decoy-sync") => self.handle_mesh_decoy_sync(req),
                ("POST", "/mesh/v1/nullifier-sync") => self.handle_mesh_nullifier_sync(req),
                ("POST", "/mesh/v1/note-claim") => self.handle_mesh_note_claim(req),
                ("POST", "/mesh/v1/state-merge") => self.handle_mesh_state_merge(req),
                _ => error_response(
                    404,
                    "Not Found",
                    "not_found",
                    "unknown mesh endpoint".to_string(),
                ),
            };
            let auth = self.mesh.seal_answer(sender.request_id, &req.path, resp.status, &resp.body);
            resp.headers.insert(HEADER_MESH_AUTH.to_string(), auth);
            return (resp, Vec::new());
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => (
                json_response(
                    200,
                    "OK",
                    &HealthResponse {
                        status: "ok",
                        service: "torn-note-server",
                        version: env!("CARGO_PKG_VERSION"),
                        node_id_hex: hex::encode(self.local_peer.node_id.0),
                    },
                ),
                Vec::new(),
            ),
            ("GET", "/readyz") => {
                // Lock-free readiness check: never acquires any tenant compute Mutex!
                if let Some(tid) = header_get(&req.headers, "x-tenant-id") {
                    let slots = self.ready_slots.read().unwrap_or_else(|e| e.into_inner());
                    if let Some(slot) = slots.get(tid) {
                        if slot.ready.load(Ordering::Acquire) {
                            let psi_hex = slot
                                .psi_hex
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            return (
                                json_response(
                                    200,
                                    "OK",
                                    &serde_json::json!({"status":"ready","tenant":tid,"psi_t_hex":psi_hex}),
                                ),
                                Vec::new(),
                            );
                        }
                    }
                    return (
                        json_response(
                            503,
                            "Service Unavailable",
                            &serde_json::json!({"status":"not_ready","reason":"mesh_hydration_pending"}),
                        ),
                        Vec::new(),
                    );
                }
                if self.is_cluster_ready() {
                    (
                        json_response(
                            200,
                            "OK",
                            &serde_json::json!({"status":"ready","tenants":self.tenant_count.load(Ordering::Acquire)}),
                        ),
                        Vec::new(),
                    )
                } else {
                    (
                        json_response(
                            503,
                            "Service Unavailable",
                            &serde_json::json!({"status":"not_ready","reason":"mesh_hydration_pending"}),
                        ),
                        Vec::new(),
                    )
                }
            }
            ("GET", "/metrics") => {
                if !self.verify_metrics_auth(req) {
                    return (
                        error_response(
                            401,
                            "Unauthorized",
                            "unauthorized_metrics",
                            "Authorization: Bearer <admin|metrics token> required".to_string(),
                        ),
                        Vec::new(),
                    );
                }
                (
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "text/plain; version=0.0.4; charset=utf-8",
                        headers: std::collections::BTreeMap::new(),
                        body: self.prometheus_metrics().into_bytes(),
                    },
                    Vec::new(),
                )
            }
            ("POST", "/admin/v1/decoy-leaf") => {
                if !self.verify_admin_auth(req) {
                    return (
                        error_response(
                            401,
                            "Unauthorized",
                            "unauthorized_admin",
                            "valid admin bearer token required".to_string(),
                        ),
                        Vec::new(),
                    );
                }
                let parsed: AdminDecoyLeafRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            error_response(400, "Bad Request", "invalid_request", e.to_string()),
                            Vec::new(),
                        )
                    }
                };
                let tid = parsed
                    .tenant_id
                    .as_deref()
                    .or_else(|| header_get(&req.headers, "x-tenant-id"))
                    .unwrap_or(&self.default_tenant)
                    .to_string();
                let Some(handle) = self.get_tenant(&tid) else {
                    return (
                        error_response(
                            404,
                            "Not Found",
                            "unknown_tenant",
                            format!("unknown tenant '{tid}'"),
                        ),
                        Vec::new(),
                    );
                };

                let (epoch_t, leaf_addr, psi) = {
                    let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
                    let epoch_t = parsed.epoch_t.unwrap_or_else(|| tenant.active_epoch());
                    let leaf_addr = if let Some(hex_str) = &parsed.leaf_addr_hex {
                        match decode_hex_32(hex_str) {
                            Ok(b) => LeafAddress(b),
                            Err(e) => {
                                return (
                                    error_response(400, "Bad Request", "invalid_leaf_addr", e),
                                    Vec::new(),
                                )
                            }
                        }
                    } else if let (Some(aud), Some(route), Some(idx)) =
                        (&parsed.aud, &parsed.route_scope, parsed.leaf_idx)
                    {
                        LeafAddress::derive(aud, route, epoch_t, idx)
                    } else {
                        return (
                            error_response(
                                400,
                                "Bad Request",
                                "invalid_request",
                                "provide leaf_addr_hex or (aud, route_scope, leaf_idx)".to_string(),
                            ),
                            Vec::new(),
                        );
                    };
                    tenant.adapter.decoy_leaf(leaf_addr, epoch_t);
                    if let Err(e) = tenant.save_revocations() {
                        return (
                            error_response(500, "Internal Server Error", "storage_error", e.to_string()),
                            Vec::new(),
                        );
                    }
                    (epoch_t, leaf_addr, tenant.current_psi())
                };
                self.update_tenant_psi_snapshot(&tid, psi);
                let ev = {
                    let mut siem = self.siem.lock().unwrap_or_else(|e| e.into_inner());
                    siem.emit(
                        now_ms,
                        &tid,
                        "surgical_decoy",
                        None,
                        &psi,
                        format!(
                            "SRE surgical decoy applied to leaf {} at epoch {}",
                            hex::encode(leaf_addr.0),
                            epoch_t
                        ),
                    )
                };
                let leaf_addr_hex = hex::encode(leaf_addr.0);
                let res = AdminDecoyLeafResponse {
                    status: "decoyed",
                    tenant_id: tid.clone(),
                    leaf_addr_hex: leaf_addr_hex.clone(),
                    epoch_t,
                    psi_t_hex: hex::encode(psi),
                    siem_seq: ev.seq,
                };
                let push = OutboundMeshPush::DecoySync(MeshDecoySyncRequest {
                    tenant_id: tid,
                    leaf_addr_hex,
                    epoch_t,
                });
                (json_response(200, "OK", &res), vec![push])
            }
            ("GET", "/admin/v1/siem") => {
                if !self.verify_admin_auth(req) {
                    return (
                        error_response(
                            401,
                            "Unauthorized",
                            "unauthorized_admin",
                            "valid admin bearer token required".to_string(),
                        ),
                        Vec::new(),
                    );
                }
                (json_response(200, "OK", &self.siem_events()), Vec::new())
            }
            ("POST", "/admin/v1/enroll") => {
                if !self.verify_admin_auth(req) {
                    return (
                        error_response(
                            401,
                            "Unauthorized",
                            "unauthorized_admin",
                            "valid admin bearer token required".to_string(),
                        ),
                        Vec::new(),
                    );
                }
                let parsed: AdminEnrollRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            error_response(400, "Bad Request", "invalid_request", e.to_string()),
                            Vec::new(),
                        )
                    }
                };
                let c0 = match decode_hex_32(&parsed.c0_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        return (
                            error_response(400, "Bad Request", "invalid_c0", e),
                            Vec::new(),
                        )
                    }
                };
                let holder_pk = match decode_hex_32(&parsed.holder_pk_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        return (
                            error_response(400, "Bad Request", "invalid_holder_pk", e),
                            Vec::new(),
                        )
                    }
                };
                let tid = parsed
                    .tenant_id
                    .as_deref()
                    .or_else(|| header_get(&req.headers, "x-tenant-id"))
                    .unwrap_or(&self.default_tenant)
                    .to_string();
                let Some(handle) = self.get_tenant(&tid) else {
                    return (
                        error_response(
                            404,
                            "Not Found",
                            "unknown_tenant",
                            format!("unknown tenant '{tid}'"),
                        ),
                        Vec::new(),
                    );
                };

                let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
                let Some(root_sk) = tenant.root_signing_key.clone() else {
                    return (
                        error_response(
                            501,
                            "Not Implemented",
                            "enrollment_unavailable",
                            "tenant does not have root signing key configured".to_string(),
                        ),
                        Vec::new(),
                    );
                };
                let valid_until = now_ms.saturating_add(self.enrollment_ttl.as_millis() as u64);
                let pq_enrollment_cert_hex = match &tenant.pq_root_signing_key {
                    None => None,
                    Some(issuer) => {
                        let cert = parsed
                            .holder_pq_pk_hex
                            .as_deref()
                            .and_then(|h| hex::decode(h.trim()).ok())
                            .zip(parsed.hw_gate_pk_hex.as_deref().and_then(|h| decode_hex_32(h).ok()))
                            .ok_or("holder_pq_pk_hex and hw_gate_pk_hex are required")
                            .and_then(|(holder_pq_pk, hw_gate_pk)| {
                                PqEnrollmentCert {
                                    c0,
                                    hw_gate_pk,
                                    valid_until_ms: valid_until,
                                    holder_pq_pk,
                                }
                                .issue(issuer)
                            });
                        match cert {
                            Ok(bytes) => Some(hex::encode(bytes)),
                            Err(msg) => {
                                return (
                                    error_response(400, "Bad Request", "invalid_device_keys", msg.to_string()),
                                    Vec::new(),
                                )
                            }
                        }
                    }
                };
                let max_k = parsed.max_k.unwrap_or(16).max(1);
                let _t_max = parsed.t_max.unwrap_or(365).max(1);
                let batch_id = parsed
                    .batch_id
                    .clone()
                    .unwrap_or_else(|| format!("batch-{now_ms}-{}", hex::encode(&c0[..6])));
                let cert_id = format!("cert-{batch_id}");
                let del_id = format!("del-{batch_id}");

                let mut del_h = blake3::Hasher::new();
                del_h.update(b"TORN-SERVER/enroll-delegate/v1\0");
                del_h.update(&root_sk.to_bytes());
                del_h.update(del_id.as_bytes());
                let del_sk = SigningKey::from_bytes(del_h.finalize().as_bytes());

                let origin = tenant.adapter.config.trusted_log_origin.clone();
                let cert = DelegationCert::sign(
                    &root_sk,
                    &del_id,
                    del_sk.verifying_key().to_bytes(),
                    max_k as u64,
                    64,
                    "oidc:passwordless",
                    valid_until,
                    1,
                );
                let batch = BatchManifest::sign(&del_sk, &del_id, &batch_id, 0, max_k as u64, c0);

                let (del_entry, batch_entry, del_receipt) = {
                    let adapter = &mut tenant.adapter;
                    let mut wrefs: Vec<&mut Witness> = adapter.witnesses.iter_mut().collect();
                    let del_entry = match adapter.trust_log.append_with_witnesses(
                        TrustLogEvent::Delegate(cert.clone()),
                        &mut wrefs,
                        now_ms,
                    ) {
                        Ok(e) => e,
                        Err(e) => {
                            return (
                                error_response(
                                    500,
                                    "Internal Server Error",
                                    "trust_log_error",
                                    e.to_string(),
                                ),
                                Vec::new(),
                            )
                        }
                    };
                    let batch_entry = match adapter.trust_log.append_with_witnesses(
                        TrustLogEvent::Batch(batch),
                        &mut wrefs,
                        now_ms.saturating_add(1),
                    ) {
                        Ok(e) => e,
                        Err(e) => {
                            return (
                                error_response(
                                    500,
                                    "Internal Server Error",
                                    "trust_log_error",
                                    e.to_string(),
                                ),
                                Vec::new(),
                            )
                        }
                    };
                    let del_receipt = match adapter.trust_log.receipt_for_index(del_entry.leaf_index) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                error_response(
                                    500,
                                    "Internal Server Error",
                                    "trust_log_error",
                                    e.to_string(),
                                ),
                                Vec::new(),
                            )
                        }
                    };
                    (del_entry, batch_entry, del_receipt)
                };

                let del_vc = match issue_delegation_vc(
                    &root_sk,
                    now_ms,
                    valid_until,
                    DelegationSubjectClaims {
                        cert_id: cert_id.clone(),
                        delegate_id: del_id.clone(),
                        delegate_pk: cert.delegate_pk,
                        max_note_count: max_k as u64,
                        max_batches: 64,
                        scope: cert.asset_scope,
                        revocation_epoch: 1,
                    },
                    vec![TransparencyLogEvidence {
                        kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
                        origin: origin.clone(),
                        receipt_cbor: del_receipt,
                        statement_bytes: del_entry.statement_bytes,
                    }],
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            error_response(
                                500,
                                "Internal Server Error",
                                "vc_issue_error",
                                e.to_string(),
                            ),
                            Vec::new(),
                        )
                    }
                };

                let batch_vc = match issue_batch_manifest_vc(
                    &del_sk,
                    now_ms,
                    valid_until,
                    BatchManifestSubjectClaims {
                        batch_id: batch_id.clone(),
                        batch_seq: 0,
                        merkle_root: c0,
                        note_count: max_k as u64,
                        delegation_cert_id: cert_id,
                        delegate_id: del_id,
                        holder_pk: Some(holder_pk),
                    },
                    vec![TransparencyLogEvidence {
                        kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.to_string(),
                        origin,
                        receipt_cbor: batch_entry.receipt_cbor,
                        statement_bytes: batch_entry.statement_bytes,
                    }],
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            error_response(
                                500,
                                "Internal Server Error",
                                "vc_issue_error",
                                e.to_string(),
                            ),
                            Vec::new(),
                        )
                    }
                };

                let res = AdminEnrollResponse {
                    tenant_id: tid,
                    batch_id,
                    delegation_vc_hex: hex::encode(del_vc),
                    batch_manifest_vc_hex: hex::encode(batch_vc),
                    root_pk_hex: hex::encode(root_sk.verifying_key().to_bytes()),
                    pq_enrollment_cert_hex,
                };
                (json_response(200, "OK", &res), Vec::new())
            }
            _ => {
                let tid = header_get(&req.headers, "x-tenant-id")
                    .unwrap_or(&self.default_tenant)
                    .to_string();
                let Some(handle) = self.get_tenant(&tid) else {
                    return (
                        error_response(
                            404,
                            "Not Found",
                            "unknown_tenant",
                            format!("unknown tenant '{tid}'"),
                        ),
                        Vec::new(),
                    );
                };
                let (resp, maybe_push, siem_notes, updated_psi) = {
                    let mut tenant = handle.lock().unwrap_or_else(|e| e.into_inner());
                    tenant.handle_adapter_http_isolated(req, now_ms)
                };
                if let Some(psi) = updated_psi {
                    self.update_tenant_psi_snapshot(&tid, psi);
                }
                if !siem_notes.is_empty() {
                    let mut siem = self.siem.lock().unwrap_or_else(|e| e.into_inner());
                    for (leaf_idx, psi, detail) in siem_notes {
                        siem.emit(
                            now_ms,
                            &tid,
                            "klein_trap_neck",
                            Some(leaf_idx),
                            &psi,
                            detail,
                        );
                    }
                }
                let pushes = maybe_push.into_iter().collect();
                (resp, pushes)
            }
        }
    }
}

/// Lock-safe 1-RTT network hydration for a running `Arc<TornNoteServer>`: drops all locks
/// during TCP I/O so concurrent peers cannot deadlock.
pub fn hydrate_server_from_mesh(
    server: &Arc<TornNoteServer>,
    tenant_id: &str,
) -> Result<usize, String> {
    server.hydrate_tenant_over_network(tenant_id)
}

/// Return live wall-clock time in milliseconds since the Unix epoch.
pub fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Serve `TornNoteServer` concurrently over a bound `TcpListener` using live wall-clock time.
pub fn serve_proxy(listener: TcpListener, server: Arc<TornNoteServer>) -> std::io::Result<()> {
    serve_proxy_with_clock(listener, server, Arc::new(system_now_ms))
}

/// Serve `TornNoteServer` concurrently over a bound `TcpListener` with bounded in-flight
/// concurrency, per-tenant parallel locking, HTTP I/O timeouts, and panic isolation.
pub fn serve_proxy_with_clock(
    listener: TcpListener,
    server: Arc<TornNoteServer>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let max_conc = server.max_concurrent_requests;
        let acquired = server
            .in_flight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                if cur < max_conc {
                    Some(cur + 1)
                } else {
                    None
                }
            });
        if acquired.is_err() {
            // Drain pending client request bytes briefly so Darwin/BSD does not
            // emit TCP RST on close before the peer finishes reading the 503.
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let mut drain = [0u8; 1024];
            let _ = stream.read(&mut drain);
            let _ = stream.set_write_timeout(Some(server.io_timeout));
            let mut resp = error_response(
                503,
                "Service Unavailable",
                "server_overloaded",
                "maximum concurrent request limit reached".to_string(),
            );
            resp.headers.insert("Retry-After".to_string(), "1".to_string());
            write_http_response(&mut stream, &resp);
            let _ = stream.shutdown(std::net::Shutdown::Write);
            continue;
        }

        let guard = InFlightGuard {
            counter: Arc::clone(&server.in_flight),
        };
        let srv = Arc::clone(&server);
        let clk = Arc::clone(&clock);
        let io_timeout = server.io_timeout;

        std::thread::spawn(move || {
            let _in_flight_guard = guard;
            let _ = stream.set_read_timeout(Some(io_timeout));
            let _ = stream.set_write_timeout(Some(io_timeout));

            let outcome = catch_unwind(AssertUnwindSafe(|| {
                match read_http_request_with_timeout(&mut stream, io_timeout) {
                    Ok(req) => {
                        let now_ms = clk();
                        srv.handle_http_request(&req, now_ms)
                    }
                    Err((status, reason, msg)) => {
                        error_response(status, reason, "invalid_request", msg)
                    }
                }
            }));

            let resp = match outcome {
                Ok(r) => r,
                Err(_) => error_response(
                    500,
                    "Internal Server Error",
                    "internal_error",
                    "request handler panicked; isolated".to_string(),
                ),
            };
            write_http_response(&mut stream, &resp);
        });
    }
    Ok(())
}
