use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::shard::SpendReceipt;

pub const MESH_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
pub const MESH_CLAIM_TIMEOUT: Duration = Duration::from_secs(1);
pub const HEADER_MESH_AUTH: &str = "x-tornnote-mesh-auth";

const MAX_MESH_ANSWER_BYTES: u64 = 256 << 20;
/// Kept well under the 1 MiB request limit of the receiving node.
const STATE_MERGE_BYTES: usize = 512 << 10;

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
}

#[derive(Debug, Clone)]
pub enum OutboundMeshPush {
    DecoySync(MeshDecoySyncRequest),
    NullifierSync(MeshNullifierSyncRequest),
    /// Spends, decoys and revocations the receiver may be missing (`POST /mesh/v1/state-merge`).
    StateMerge(MeshReconcileResponse),
}

/// What one node proves about itself in every request and every answer.
///
/// The shared key shows the sender belongs to the cluster. The node's own Ed25519 key shows which
/// member it is, so that no holder of the shared key can speak, or vote, as another node.
pub struct MeshIdentity {
    auth_key: [u8; 32],
    node: SigningKey,
    /// Public keys of the cluster's nodes. When empty, any node holding the shared key is accepted.
    members: BTreeSet<[u8; 32]>,
}

/// A verified sender: the fresh id of its request, and its public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshSender {
    pub request_id: [u8; 32],
    pub node_pk: [u8; 32],
}

impl MeshIdentity {
    pub fn new(auth_key: [u8; 32], node: SigningKey, members: BTreeSet<[u8; 32]>) -> Self {
        Self { auth_key, node, members }
    }

    pub fn node_pk(&self) -> [u8; 32] {
        self.node.verifying_key().to_bytes()
    }

    fn mac(&self, request_id: &[u8; 32], node_pk: &[u8; 32], parts: &[&[u8]]) -> blake3::Hash {
        let mut h = blake3::Hasher::new_keyed(&self.auth_key);
        h.update(b"TORN-MESH-HTTP-MAC/v2\0");
        h.update(request_id);
        h.update(node_pk);
        for part in parts {
            h.update(&(part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.finalize()
    }

    fn seal(&self, request_id: [u8; 32], parts: &[&[u8]]) -> String {
        let node_pk = self.node_pk();
        let mac = self.mac(&request_id, &node_pk, parts);
        let signature = self.node.sign(&signed_bytes(&mac)).to_bytes();
        let mut out = Vec::with_capacity(160);
        for field in [&request_id[..], &node_pk, mac.as_bytes(), &signature] {
            out.extend_from_slice(field);
        }
        hex::encode(out)
    }

    fn open(&self, header: Option<&str>, parts: &[&[u8]]) -> Option<MeshSender> {
        let raw = hex::decode(header?.trim()).ok()?;
        if raw.len() != 160 {
            return None;
        }
        let field = |at: usize| <[u8; 32]>::try_from(&raw[at..at + 32]).expect("32 bytes");
        let (request_id, node_pk) = (field(0), field(32));
        let mac = self.mac(&request_id, &node_pk, parts);
        // `blake3::Hash` compares in constant time.
        if mac != blake3::Hash::from(field(64)) {
            return None;
        }
        if !self.members.is_empty() && !self.members.contains(&node_pk) {
            return None;
        }
        let signature = Signature::from_slice(&raw[96..]).ok()?;
        VerifyingKey::from_bytes(&node_pk)
            .ok()?
            .verify_strict(&signed_bytes(&mac), &signature)
            .ok()?;
        Some(MeshSender { request_id, node_pk })
    }

    /// Authenticate a request. Returns its fresh id and the header to send.
    pub fn seal_request(&self, method: &str, path: &str, body: &[u8]) -> Result<([u8; 32], String), String> {
        let request_id = crate::bootstrap::csprng_32().map_err(|e| e.to_string())?;
        let parts = [&b"request"[..], method.as_bytes(), path.as_bytes(), body];
        Ok((request_id, self.seal(request_id, &parts)))
    }

    pub fn open_request(&self, method: &str, path: &str, body: &[u8], header: Option<&str>) -> Option<MeshSender> {
        self.open(header, &[b"request", method.as_bytes(), path.as_bytes(), body])
    }

    /// Authenticate an answer to exactly one request.
    pub fn seal_answer(&self, request_id: [u8; 32], path: &str, status: u16, body: &[u8]) -> String {
        self.seal(request_id, &[b"answer", path.as_bytes(), &status.to_be_bytes(), body])
    }

    /// The public key of the node that answered, if this is a genuine answer to `request_id`.
    pub fn open_answer(
        &self,
        request_id: [u8; 32],
        path: &str,
        status: u16,
        body: &[u8],
        header: Option<&str>,
    ) -> Option<[u8; 32]> {
        self.open(header, &[b"answer", path.as_bytes(), &status.to_be_bytes(), body])
            .filter(|sender| sender.request_id == request_id)
            .map(|sender| sender.node_pk)
    }
}

fn signed_bytes(mac: &blake3::Hash) -> Vec<u8> {
    [&b"TORN-MESH/node-signature/v2\0"[..], mac.as_bytes()].concat()
}

/// A genuine answer from a cluster member.
pub struct MeshAnswer {
    pub node_pk: [u8; 32],
    pub status: u16,
    pub body: Vec<u8>,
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
/// connect, read, and write timeouts. Fails unless a cluster member authenticated the answer.
pub fn post_mesh_json<T: Serialize>(
    peer: &str,
    path: &str,
    payload: &T,
    identity: &MeshIdentity,
    timeout: Duration,
) -> Result<MeshAnswer, String> {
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
    let (request_id, auth) = identity.seal_request("POST", path, &body)?;

    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nX-TornNote-Mesh-Auth: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream.take(MAX_MESH_ANSWER_BYTES).read_to_end(&mut raw).map_err(|e| e.to_string())?;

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
    let auth = header_str.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case(HEADER_MESH_AUTH).then_some(value)
    });
    let body = raw[split_pos + 4..].to_vec();
    let node_pk = identity
        .open_answer(request_id, path, status, &body, auth)
        .ok_or_else(|| format!("answer from '{host_port}' (HTTP {status}) is not from a cluster member"))?;
    Ok(MeshAnswer { node_pk, status, body })
}

/// Split what a peer is missing into requests it will accept.
pub fn split_state(state: MeshReconcileResponse) -> Vec<MeshReconcileResponse> {
    let empty = || MeshReconcileResponse {
        tenant_id: state.tenant_id.clone(),
        epochs: Vec::new(),
        crl_commitments_hex: Vec::new(),
    };
    let mut out: Vec<MeshReconcileResponse> = Vec::new();
    for commitments in state.crl_commitments_hex.chunks(STATE_MERGE_BYTES / 70) {
        out.push(MeshReconcileResponse { crl_commitments_hex: commitments.to_vec(), ..empty() });
    }
    let epoch = |epoch_t| MeshEpochDelta {
        epoch_t,
        psi_t_hex: String::new(),
        identical: false,
        receipts: Vec::new(),
        decoys_hex: Vec::new(),
    };
    for delta in &state.epochs {
        for decoys in delta.decoys_hex.chunks(STATE_MERGE_BYTES / 70) {
            let part = MeshEpochDelta { decoys_hex: decoys.to_vec(), ..epoch(delta.epoch_t) };
            out.push(MeshReconcileResponse { epochs: vec![part], ..empty() });
        }
        let mut part = epoch(delta.epoch_t);
        let mut size = 0;
        for receipt in &delta.receipts {
            let bytes = serde_json::to_vec(receipt).map_or(0, |v| v.len());
            if size + bytes > STATE_MERGE_BYTES && !part.receipts.is_empty() {
                let full = std::mem::replace(&mut part, epoch(delta.epoch_t));
                out.push(MeshReconcileResponse { epochs: vec![full], ..empty() });
                size = 0;
            }
            size += bytes;
            part.receipts.push(receipt.clone());
        }
        if !part.receipts.is_empty() {
            out.push(MeshReconcileResponse { epochs: vec![part], ..empty() });
        }
    }
    out
}

/// Ask every peer to claim a note this node has just spent, returning true once `needed` distinct
/// peers granted it. Any two majorities share a node, and a node grants a note once, so at most one
/// of several simultaneous spends across the cluster can succeed.
///
/// Every peer is contacted even after the outcome is known, so all of them learn the spend.
pub fn claim_note_with_peers(
    peers: &[String],
    identity: &Arc<MeshIdentity>,
    claim: &MeshNullifierSyncRequest,
    needed: usize,
) -> bool {
    let (tx, rx) = mpsc::channel();
    for peer in peers {
        let (tx, peer, identity, claim) = (tx.clone(), peer.clone(), Arc::clone(identity), claim.clone());
        std::thread::spawn(move || {
            let answer = post_mesh_json(
                &peer,
                "/mesh/v1/note-claim",
                &claim,
                &identity,
                MESH_CLAIM_TIMEOUT,
            )
            .ok()
            .filter(|answer| {
                answer.status == 200
                    && serde_json::from_slice::<MeshNoteClaimResponse>(&answer.body)
                        .is_ok_and(|claim| claim.granted)
            });
            let _ = tx.send(answer.map(|answer| answer.node_pk));
        });
    }
    drop(tx);

    let mut granted = BTreeSet::new();
    while granted.len() < needed {
        match rx.recv() {
            // Counted per node key, so a node reached through two addresses votes once.
            Ok(Some(node_pk)) if node_pk != identity.node_pk() => {
                granted.insert(node_pk);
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
    identity: &MeshIdentity,
    pushes: &[OutboundMeshPush],
) {
    let own = self_host_port.map(normalize_peer_host_port);
    for peer in peers.iter().map(|p| normalize_peer_host_port(p)).filter(|p| Some(*p) != own) {
        for push in pushes {
            let sent = match push {
                OutboundMeshPush::DecoySync(req) => {
                    post_mesh_json(peer, "/mesh/v1/decoy-sync", req, identity, MESH_HTTP_TIMEOUT)
                }
                OutboundMeshPush::NullifierSync(req) => {
                    post_mesh_json(peer, "/mesh/v1/nullifier-sync", req, identity, MESH_HTTP_TIMEOUT)
                }
                OutboundMeshPush::StateMerge(req) => {
                    post_mesh_json(peer, "/mesh/v1/state-merge", req, identity, MESH_HTTP_TIMEOUT)
                }
            };
            // The next refresh repeats anything lost here.
            if let Err(e) = sent {
                eprintln!("mesh push failed: {e}");
                break;
            }
        }
    }
}
