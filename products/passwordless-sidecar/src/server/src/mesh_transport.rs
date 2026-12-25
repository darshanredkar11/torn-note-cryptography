use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::mpsc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::shard::SpendReceipt;

pub const MESH_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
pub const MESH_CLAIM_TIMEOUT: Duration = Duration::from_secs(1);
pub const HEADER_MESH_AUTH: &str = "x-tornnote-mesh-auth";

const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_COMPRESSION_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshReconcileRequest {
    pub tenant_id: String,
    pub epochs: Vec<u64>,
    pub peer_psi: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshEpochDelta {
    pub epoch_t: u64,
    pub psi_t_hex: String,
    pub identical: bool,
    pub receipts: Vec<SpendReceipt>,
    pub decoys_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshReconcileResponse {
    pub tenant_id: String,
    pub epochs: Vec<MeshEpochDelta>,
    pub crl_commitments_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshDecoySyncRequest {
    pub tenant_id: String,
    pub leaf_addr_hex: String,
    pub epoch_t: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshNullifierSyncRequest {
    pub tenant_id: String,
    pub note_epoch: u64,
    pub receipt: SpendReceipt,
}

/// Answer to `POST /mesh/v1/note-claim`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshNoteClaimResponse {
    /// True only if this node had never seen the note spent and has now durably recorded it.
    pub granted: bool,
    /// Random per-process id, so one node reached through two addresses is counted once.
    pub instance_id: String,
}

#[derive(Debug, Clone)]
pub enum OutboundMeshPush {
    DecoySync(MeshDecoySyncRequest),
    NullifierSync(MeshNullifierSyncRequest),
}

pub fn compute_mesh_auth_mac(
    mesh_auth_key: &[u8; 32],
    method: &str,
    path: &str,
    body: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mesh_auth_key);
    h.update(b"TORN-MESH-HTTP-MAC/v1\0");
    h.update(&(method.len() as u32).to_be_bytes());
    h.update(method.as_bytes());
    h.update(&(path.len() as u32).to_be_bytes());
    h.update(path.as_bytes());
    h.update(&(body.len() as u64).to_be_bytes());
    h.update(body);
    *h.finalize().as_bytes()
}

pub fn verify_mesh_auth_mac(
    mesh_auth_key: &[u8; 32],
    method: &str,
    path: &str,
    body: &[u8],
    header_hex: Option<&str>,
) -> bool {
    let Some(raw_hex) = header_hex else {
        return false;
    };
    let Ok(provided) = hex::decode(raw_hex.trim()) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let expected = compute_mesh_auth_mac(mesh_auth_key, method, path, body);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Build an RFC 1035 / RFC 2782 DNS query packet for `QTYPE = 33 (SRV)`, `QCLASS = 1 (IN)`.
pub fn build_srv_query(id: u16, srv_name: &str) -> Result<Vec<u8>, String> {
    let trimmed = srv_name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("SRV name must not be empty".to_string());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(format!("invalid DNS label '{label}'"));
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(pkt)
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        let len_byte = *packet
            .get(pos)
            .ok_or_else(|| "truncated DNS name".to_string())?;
        if (len_byte & 0xC0) == 0xC0 {
            let next_byte = *packet
                .get(pos + 1)
                .ok_or_else(|| "truncated DNS compression pointer".to_string())?;
            let offset = (((len_byte & 0x3F) as usize) << 8) | (next_byte as usize);
            if offset >= packet.len() {
                return Err("out-of-bounds DNS compression pointer".to_string());
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_DNS_COMPRESSION_JUMPS {
                return Err("DNS compression pointer loop".to_string());
            }
            pos = offset;
        } else if (len_byte & 0xC0) != 0 {
            return Err("unsupported DNS label bits".to_string());
        } else if len_byte == 0 {
            let next = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), next));
        } else {
            let label_len = len_byte as usize;
            let l_start = pos + 1;
            let l_end = l_start + label_len;
            let slice = packet
                .get(l_start..l_end)
                .ok_or_else(|| "truncated DNS label".to_string())?;
            let label = std::str::from_utf8(slice)
                .map_err(|_| "non-UTF8 DNS label".to_string())?
                .to_string();
            labels.push(label);
            pos = l_end;
        }
    }
}

/// Parse an RFC 2782 DNS response packet and return SRV (`RR type 33`) records sorted by
/// `priority` ascending, `weight` descending.
pub fn parse_srv_response(packet: &[u8], expected_id: u16) -> Result<Vec<SrvRecord>, String> {
    if packet.len() < 12 {
        return Err("DNS response shorter than 12-byte header".to_string());
    }
    let resp_id = u16::from_be_bytes([packet[0], packet[1]]);
    if resp_id != expected_id {
        return Err(format!("DNS transaction ID mismatch: expected {expected_id}, got {resp_id}"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS response error RCODE={rcode}"));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, pos)?;
        pos = next + 4;
        if pos > packet.len() {
            return Err("truncated DNS question section".to_string());
        }
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        let (_, after_name) = read_dns_name(packet, pos)?;
        if after_name + 10 > packet.len() {
            return Err("truncated DNS resource record header".to_string());
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let _rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let _ttl = u32::from_be_bytes([
            packet[after_name + 4],
            packet[after_name + 5],
            packet[after_name + 6],
            packet[after_name + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > packet.len() {
            return Err("truncated DNS RDATA".to_string());
        }
        if rtype == DNS_TYPE_SRV && rdlength >= 6 {
            let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
            let weight = u16::from_be_bytes([packet[rdata_start + 2], packet[rdata_start + 3]]);
            let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
            let (target, _) = read_dns_name(packet, rdata_start + 6)?;
            if !target.is_empty() && port > 0 {
                out.push(SrvRecord {
                    priority,
                    weight,
                    port,
                    target,
                });
            }
        }
        pos = rdata_end;
    }

    out.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.weight.cmp(&a.weight))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.port.cmp(&b.port))
    });
    Ok(out)
}

pub fn default_dns_server() -> SocketAddr {
    if let Ok(raw) = std::env::var("TORN_DNS_SERVER") {
        let trimmed = raw.trim();
        if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            return sa;
        }
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            return SocketAddr::new(ip, 53);
        }
    }
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0] == "nameserver" {
                if let Ok(ip) = parts[1].parse::<std::net::IpAddr>() {
                    return SocketAddr::new(ip, 53);
                }
            }
        }
    }
    "127.0.0.1:53".parse().expect("valid loopback DNS addr")
}

pub fn query_dns_srv(
    srv_name: &str,
    dns_server: SocketAddr,
    timeout: Duration,
) -> Result<Vec<SrvRecord>, String> {
    let bind_addr = if dns_server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    let mut rand_bytes = [0u8; 2];
    let _ = getrandom::getrandom(&mut rand_bytes);
    let tx_id = u16::from_be_bytes(rand_bytes).max(1);

    let query = build_srv_query(tx_id, srv_name)?;
    sock.send_to(&query, dns_server).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    parse_srv_response(&buf[..n], tx_id)
}

/// Discover mesh peers from static `TORN_MESH_PEERS` entries and optional `TORN_MESH_HEADLESS_SRV`
/// (via RFC 2782 UDP SRV lookup, falling back to `ToSocketAddrs` for plain `host:port` targets).
pub fn discover_mesh_peers(
    static_peers: &[String],
    headless_srv: Option<&str>,
    dns_override: Option<SocketAddr>,
) -> Vec<String> {
    let mut peers = Vec::new();
    for p in static_peers {
        let t = p.trim();
        if !t.is_empty() && !peers.iter().any(|existing| existing == t) {
            peers.push(t.to_string());
        }
    }

    if let Some(srv_name) = headless_srv.map(str::trim).filter(|s| !s.is_empty()) {
        let dns_addr = dns_override.unwrap_or_else(default_dns_server);
        let mut added_from_srv = false;
        if let Ok(records) = query_dns_srv(srv_name, dns_addr, MESH_HTTP_TIMEOUT) {
            for rec in records {
                let candidate = format!("{}:{}", rec.target, rec.port);
                if !peers.iter().any(|existing| existing == &candidate) {
                    peers.push(candidate);
                }
                added_from_srv = true;
            }
        }
        if !added_from_srv {
            if let Ok(addrs) = srv_name.to_socket_addrs() {
                for addr in addrs {
                    let s = addr.to_string();
                    if !peers.iter().any(|existing| existing == &s) {
                        peers.push(s);
                    }
                }
            }
        }
    }
    peers
}

pub fn normalize_peer_host_port(peer: &str) -> &str {
    let trimmed = peer.trim();
    trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/')
}

/// Send an authenticated `POST` JSON request to an internal `/mesh/v1/*` endpoint with bounded
/// connect, read, and write timeouts.
pub fn post_mesh_json<T: Serialize>(
    peer: &str,
    path: &str,
    payload: &T,
    mesh_auth_key: &[u8; 32],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let host_port = normalize_peer_host_port(peer);
    let mut addrs = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve peer '{host_port}': {e}"))?;
    let sock_addr = addrs
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{host_port}'"))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("connect peer '{host_port}': {e}"))?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mac = compute_mesh_auth_mac(mesh_auth_key, "POST", path, &body);
    let mac_hex = hex::encode(mac);

    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nX-TornNote-Mesh-Auth: {mac_hex}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from mesh peer".to_string())?;
    let header_str = std::str::from_utf8(&raw[..split_pos])
        .map_err(|_| "non-UTF8 HTTP response headers from mesh peer".to_string())?;
    let status = header_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "missing HTTP status code from mesh peer".to_string())?;
    let resp_body = raw[split_pos + 4..].to_vec();
    Ok((status, resp_body))
}

/// Ask every peer to claim a note this node has just spent, returning true once `needed` distinct
/// peers granted it. Any two majorities share a node, and a node grants a note once, so at most one
/// of several simultaneous spends across the cluster can succeed.
///
/// Every peer is contacted even after the outcome is known, so all of them learn the spend.
pub fn claim_note_with_peers(
    peers: &[String],
    own_instance_id: &str,
    mesh_auth_key: &[u8; 32],
    claim: &MeshNullifierSyncRequest,
    needed: usize,
) -> bool {
    let (tx, rx) = mpsc::channel();
    for peer in peers {
        let (tx, peer, key, claim) = (tx.clone(), peer.clone(), *mesh_auth_key, claim.clone());
        std::thread::spawn(move || {
            let answer = post_mesh_json(
                &peer,
                "/mesh/v1/note-claim",
                &claim,
                &key,
                MESH_CLAIM_TIMEOUT,
            )
            .ok()
            .filter(|(status, _)| *status == 200)
            .and_then(|(_, body)| serde_json::from_slice::<MeshNoteClaimResponse>(&body).ok());
            let _ = tx.send(answer);
        });
    }
    drop(tx);

    let mut granted = BTreeSet::new();
    while granted.len() < needed {
        match rx.recv() {
            Ok(Some(a)) if a.granted && a.instance_id != own_instance_id => {
                granted.insert(a.instance_id);
            }
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    true
}

pub fn dispatch_mesh_pushes(
    peers: &[String],
    self_host_port: Option<&str>,
    mesh_auth_key: &[u8; 32],
    pushes: &[OutboundMeshPush],
) {
    if peers.is_empty() || pushes.is_empty() {
        return;
    }
    for peer in peers {
        let norm_peer = normalize_peer_host_port(peer);
        if let Some(self_ep) = self_host_port {
            if norm_peer == normalize_peer_host_port(self_ep) {
                continue;
            }
        }
        for push in pushes {
            match push {
                OutboundMeshPush::DecoySync(req) => {
                    let _ = post_mesh_json(
                        norm_peer,
                        "/mesh/v1/decoy-sync",
                        req,
                        mesh_auth_key,
                        MESH_HTTP_TIMEOUT,
                    );
                }
                OutboundMeshPush::NullifierSync(req) => {
                    let _ = post_mesh_json(
                        norm_peer,
                        "/mesh/v1/nullifier-sync",
                        req,
                        mesh_auth_key,
                        MESH_HTTP_TIMEOUT,
                    );
                }
            }
        }
    }
}
