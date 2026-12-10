use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use torn_note_adapter::http::{
    error_response, json_response, read_http_request, write_http_response, HttpRequest,
    HttpResponse, MAX_ADAPTER_BODY_BYTES,
};
use torn_note_mesh::discovery::{PeerDescriptor, XorRoutingTable};
use torn_note_nullifier_registry::surgical_decoy::LeafAddress;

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

/// Multi-tenant deployable Torn Note proxy server with:
/// - XOR-metric peer routing & `Psi_t` mesh readiness gating (`/readyz`)
/// - Zero-downtime `KeyRing` rotation per tenant
/// - Klein Bottle RFC 8693 / RFC 7662 / RFC 9964 endpoints
/// - Authenticated SRE surgical decoy injection (`POST /admin/v1/decoy-leaf`)
/// - Prometheus `/metrics` & structured JSON `TrustLog` SIEM exporter (`/admin/v1/siem`)
pub struct TornNoteServer {
    pub local_peer: PeerDescriptor,
    pub routing_table: XorRoutingTable,
    pub tenants: BTreeMap<String, TenantContext>,
    pub default_tenant: String,
    admin_token: String,
    pub siem: SiemExporter,
}

impl TornNoteServer {
    pub fn new(
        local_peer: PeerDescriptor,
        admin_token: impl Into<String>,
        default_tenant: impl Into<String>,
    ) -> Self {
        let routing_table = XorRoutingTable::new(local_peer.node_id);
        Self {
            local_peer,
            routing_table,
            tenants: BTreeMap::new(),
            default_tenant: default_tenant.into(),
            admin_token: admin_token.into(),
            siem: SiemExporter::default(),
        }
    }

    pub fn insert_tenant(&mut self, ctx: TenantContext) {
        self.tenants.insert(ctx.tenant_id.clone(), ctx);
    }

    pub fn is_cluster_ready(&self) -> bool {
        !self.tenants.is_empty() && self.tenants.values().all(|t| t.mesh_ready)
    }

    pub fn hydrate_tenant_from_peer(
        &mut self,
        tenant_id: &str,
        peer: &mut TornNoteServer,
    ) -> Result<usize, String> {
        let local_t = self
            .tenants
            .get_mut(tenant_id)
            .ok_or_else(|| format!("unknown local tenant '{tenant_id}'"))?;
        let peer_t = peer
            .tenants
            .get_mut(tenant_id)
            .ok_or_else(|| format!("unknown peer tenant '{tenant_id}'"))?;
        let bytes = local_t
            .hydrate_from_peer(peer_t)
            .map_err(|e| e.to_string())?;
        self.routing_table.insert(peer.local_peer.clone());
        peer.routing_table.insert(self.local_peer.clone());
        Ok(bytes)
    }

    /// SRE surgical decoy injection + immediate 1-RTT mesh push across connected `peers`.
    pub fn admin_decoy_and_broadcast(
        &mut self,
        tenant_id: &str,
        leaf_addr: LeafAddress,
        epoch_t: u64,
        now_ms: u64,
        peers: &mut [&mut TornNoteServer],
    ) -> Result<AdminDecoyLeafResponse, String> {
        let tenant = self
            .tenants
            .get_mut(tenant_id)
            .ok_or_else(|| format!("unknown tenant '{tenant_id}'"))?;
        tenant.adapter.decoy_leaf(leaf_addr, epoch_t);
        let psi = tenant.current_psi();
        let ev = self.siem.emit(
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
        );

        for peer_srv in peers.iter_mut() {
            if let Some(peer_tenant) = peer_srv.tenants.get_mut(tenant_id) {
                tenant
                    .sync_epoch_with(peer_tenant, epoch_t)
                    .map_err(|e| e.to_string())?;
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
        self.siem.events()
    }

    pub fn prometheus_metrics(&self) -> String {
        let samples: Vec<TenantMetricSample> =
            self.tenants.values().map(TenantContext::metric_sample).collect();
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

    pub fn handle_http_request(&mut self, req: &HttpRequest, now_ms: u64) -> HttpResponse {
        if req.body.len() > MAX_ADAPTER_BODY_BYTES {
            return error_response(
                413,
                "Payload Too Large",
                "payload_too_large",
                format!("body exceeds {MAX_ADAPTER_BODY_BYTES} bytes"),
            );
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => json_response(
                200,
                "OK",
                &HealthResponse {
                    status: "ok",
                    service: "torn-note-server",
                    version: env!("CARGO_PKG_VERSION"),
                    node_id_hex: hex::encode(self.local_peer.node_id.0),
                },
            ),
            ("GET", "/readyz") => {
                if let Some(tid) = header_get(&req.headers, "x-tenant-id") {
                    if let Some(t) = self.tenants.get(tid) {
                        if t.mesh_ready {
                            return json_response(
                                200,
                                "OK",
                                &serde_json::json!({"status":"ready","tenant":tid,"psi_t_hex":hex::encode(t.current_psi())}),
                            );
                        }
                    }
                    return json_response(
                        503,
                        "Service Unavailable",
                        &serde_json::json!({"status":"not_ready","tenant":tid,"reason":"mesh_hydration_pending"}),
                    );
                }
                if self.is_cluster_ready() {
                    json_response(
                        200,
                        "OK",
                        &serde_json::json!({"status":"ready","tenants":self.tenants.len()}),
                    )
                } else {
                    json_response(
                        503,
                        "Service Unavailable",
                        &serde_json::json!({"status":"not_ready","reason":"mesh_hydration_pending"}),
                    )
                }
            }
            ("GET", "/metrics") => HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                body: self.prometheus_metrics().into_bytes(),
            },
            ("POST", "/admin/v1/decoy-leaf") => {
                if !self.verify_admin_auth(req) {
                    return error_response(
                        401,
                        "Unauthorized",
                        "unauthorized_admin",
                        "valid admin bearer token required".to_string(),
                    );
                }
                let parsed: AdminDecoyLeafRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
                };
                let tid = parsed
                    .tenant_id
                    .as_deref()
                    .or_else(|| header_get(&req.headers, "x-tenant-id"))
                    .unwrap_or(&self.default_tenant)
                    .to_string();
                let Some(tenant) = self.tenants.get(&tid) else {
                    return error_response(404, "Not Found", "unknown_tenant", format!("unknown tenant '{tid}'"));
                };
                let epoch_t = parsed.epoch_t.unwrap_or_else(|| tenant.active_epoch());
                let leaf_addr = if let Some(hex_str) = &parsed.leaf_addr_hex {
                    match decode_hex_32(hex_str) {
                        Ok(b) => LeafAddress(b),
                        Err(e) => return error_response(400, "Bad Request", "invalid_leaf_addr", e),
                    }
                } else if let (Some(aud), Some(route), Some(idx)) =
                    (&parsed.aud, &parsed.route_scope, parsed.leaf_idx)
                {
                    LeafAddress::derive(aud, route, epoch_t, idx)
                } else {
                    return error_response(
                        400,
                        "Bad Request",
                        "invalid_request",
                        "provide leaf_addr_hex or (aud, route_scope, leaf_idx)".to_string(),
                    );
                };

                match self.admin_decoy_and_broadcast(&tid, leaf_addr, epoch_t, now_ms, &mut []) {
                    Ok(res) => json_response(200, "OK", &res),
                    Err(e) => error_response(400, "Bad Request", "decoy_failed", e),
                }
            }
            ("GET", "/admin/v1/siem") => {
                if !self.verify_admin_auth(req) {
                    return error_response(
                        401,
                        "Unauthorized",
                        "unauthorized_admin",
                        "valid admin bearer token required".to_string(),
                    );
                }
                json_response(200, "OK", &self.siem.events())
            }
            _ => {
                let tid = header_get(&req.headers, "x-tenant-id")
                    .unwrap_or(&self.default_tenant)
                    .to_string();
                let Some(tenant) = self.tenants.get_mut(&tid) else {
                    return error_response(
                        404,
                        "Not Found",
                        "unknown_tenant",
                        format!("unknown tenant '{tid}'"),
                    );
                };
                tenant.handle_adapter_http(req, now_ms, &mut self.siem)
            }
        }
    }
}

/// Serve `TornNoteServer` concurrently over a bound `TcpListener`.
pub fn serve_proxy(
    listener: TcpListener,
    server: Arc<Mutex<TornNoteServer>>,
    now_ms: u64,
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let srv = Arc::clone(&server);
        std::thread::spawn(move || {
            let resp = match read_http_request(&mut stream) {
                Ok(req) => {
                    let mut guard = srv.lock().expect("server mutex poisoned");
                    guard.handle_http_request(&req, now_ms)
                }
                Err((status, reason, msg)) => error_response(status, reason, "invalid_request", msg),
            };
            write_http_response(&mut stream, &resp);
        });
    }
    Ok(())
}
