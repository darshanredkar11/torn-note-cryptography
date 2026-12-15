use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_REQUEST_LINE_BYTES: usize = 4_096;
const MAX_HEADERS: usize = 64;
const MAX_TOTAL_HEADER_BYTES: usize = 16_384;
const MAX_REGISTRY_BODY_BYTES: usize = 1024 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

use serde::{Deserialize, Serialize};
use torn_note_trust_log::server::SharedLogState;
use torn_note_trust_log::witness::Witness;

use crate::registry::NullifierRegistry;
use crate::shard::{RegistryError, SpendReceipt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendHttpRequest {
    pub eta_hex: String,
    pub tx_digest_hex: String,
    pub batch_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorHttpRequest {
    pub now_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorHttpResponse {
    pub shard_id: u32,
    pub epoch: u64,
    pub nullifier_count: u64,
    pub nullifier_root_hex: String,
    pub leaf_index: usize,
    pub receipt_cbor_hex: String,
    pub statement_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorBody {
    error: String,
}

pub struct SharedRegistryState {
    pub registry: NullifierRegistry,
    pub log_state: Arc<Mutex<SharedLogState>>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
}

fn json_response<T: Serialize>(status: u16, reason: &'static str, body: &T) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        body: serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str).map_err(|e| e.to_string())?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| "expected 32-byte hex value".to_string())
}

enum LineReadErr {
    TooLong,
    TimedOut,
    Eof,
    Io(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, LineReadErr> {
    let mut line = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                return Err(LineReadErr::TimedOut);
            }
            Err(e) => return Err(LineReadErr::Io(e.to_string())),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Err(LineReadErr::Eof);
            }
            return String::from_utf8(line)
                .map_err(|_| LineReadErr::Io("invalid UTF-8 header".to_string()));
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if line.len() + take > max_bytes {
                return Err(LineReadErr::TooLong);
            }
            line.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return String::from_utf8(line)
                .map_err(|_| LineReadErr::Io("invalid UTF-8 header".to_string()));
        }
        if line.len() + avail.len() > max_bytes {
            return Err(LineReadErr::TooLong);
        }
        line.extend_from_slice(avail);
        let n = avail.len();
        reader.consume(n);
    }
}

fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, Vec<u8>), (u16, &'static str, String)> {
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| (500u16, "Internal Server Error", e.to_string()))?,
    );
    let request_line = match read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES) {
        Ok(l) => l,
        Err(LineReadErr::TooLong) => {
            return Err((
                431,
                "Request Header Fields Too Large",
                "request line too large".to_string(),
            ))
        }
        Err(LineReadErr::TimedOut) => {
            return Err((408, "Request Timeout", "request timed out".to_string()))
        }
        Err(LineReadErr::Eof) => return Err((400, "Bad Request", "empty request".to_string())),
        Err(LineReadErr::Io(e)) => return Err((400, "Bad Request", e)),
    };
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or((400u16, "Bad Request", "missing method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or((400u16, "Bad Request", "missing path".to_string()))?
        .to_string();

    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    loop {
        let rem = MAX_TOTAL_HEADER_BYTES.saturating_sub(total_header_bytes);
        if rem == 0 {
            return Err((
                431,
                "Request Header Fields Too Large",
                "headers exceed limit".to_string(),
            ));
        }
        let line = match read_bounded_line(&mut reader, rem) {
            Ok(l) => l,
            Err(LineReadErr::TooLong) => {
                return Err((
                    431,
                    "Request Header Fields Too Large",
                    "headers exceed limit".to_string(),
                ))
            }
            Err(LineReadErr::TimedOut) => {
                return Err((408, "Request Timeout", "header read timed out".to_string()))
            }
            Err(LineReadErr::Eof) => {
                return Err((400, "Bad Request", "unexpected EOF in headers".to_string()))
            }
            Err(LineReadErr::Io(e)) => return Err((400, "Bad Request", e)),
        };
        total_header_bytes += line.len();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err((
                431,
                "Request Header Fields Too Large",
                "too many headers".to_string(),
            ));
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err((400, "Bad Request", "malformed header".to_string()));
        };
        if k.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err((
                400,
                "Bad Request",
                "Transfer-Encoding not allowed".to_string(),
            ));
        }
        if k.trim().eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((
                    400,
                    "Bad Request",
                    "duplicate Content-Length".to_string(),
                ));
            }
            let val = v.trim();
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request", "invalid content-length".to_string()));
            }
            content_length = Some(
                val.parse()
                    .map_err(|_| (400u16, "Bad Request", "invalid content-length".to_string()))?,
            );
        }
    }
    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_REGISTRY_BODY_BYTES {
        return Err((
            413,
            "Payload Too Large",
            "request body too large".to_string(),
        ));
    }
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).map_err(|e| {
            if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock {
                (408u16, "Request Timeout", "body read timed out".to_string())
            } else {
                (400u16, "Bad Request", e.to_string())
            }
        })?;
    }
    Ok((method, target, body))
}

fn route_request(
    state: &Arc<Mutex<SharedRegistryState>>,
    method: &str,
    url: &str,
    body: &[u8],
) -> HttpResponse {
    let path = url.split('?').next().unwrap_or(url);
    match (method, path) {
        ("POST", "/spend") => match serde_json::from_slice::<SpendHttpRequest>(body) {
            Err(e) => json_response(400, "Bad Request", &ErrorBody { error: e.to_string() }),
            Ok(req) => match (decode_32(&req.eta_hex), decode_32(&req.tx_digest_hex)) {
                (Ok(eta), Ok(tx_digest)) => {
                    let mut guard = state.lock().expect("registry lock");
                    match guard.registry.commit(eta, tx_digest, &req.batch_id) {
                        Ok(receipt) => json_response::<SpendReceipt>(200, "OK", &receipt),
                        Err(err @ RegistryError::DoubleSpendConflict { .. }) => {
                            json_response(409, "Conflict", &ErrorBody { error: err.to_string() })
                        }
                        Err(e) => {
                            json_response(400, "Bad Request", &ErrorBody { error: e.to_string() })
                        }
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    json_response(400, "Bad Request", &ErrorBody { error: e })
                }
            },
        },
        ("GET", p) if p.starts_with("/nullifiers/") => {
            let eta_hex = &p["/nullifiers/".len()..];
            match decode_32(eta_hex) {
                Err(e) => json_response(400, "Bad Request", &ErrorBody { error: e }),
                Ok(eta) => {
                    let guard = state.lock().expect("registry lock");
                    match guard.registry.get_record(&eta) {
                        Some(rec) => json_response(200, "OK", &rec.receipt),
                        None => json_response(
                            404,
                            "Not Found",
                            &ErrorBody {
                                error: "nullifier unspent".to_string(),
                            },
                        ),
                    }
                }
            }
        }
        ("POST", p) if p.starts_with("/shards/") && p.ends_with("/anchor") => {
            let mid = &p["/shards/".len()..p.len() - "/anchor".len()];
            match (
                mid.parse::<u32>(),
                serde_json::from_slice::<AnchorHttpRequest>(body),
            ) {
                (Ok(shard_id), Ok(req)) => {
                    let mut guard = state.lock().expect("registry lock");
                    let SharedRegistryState {
                        registry,
                        log_state,
                    } = &mut *guard;
                    let mut log_guard = log_state.lock().expect("log lock");
                    let SharedLogState { log, witnesses } = &mut *log_guard;
                    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
                    match registry.anchor_spend_batch(shard_id, log, &mut wrefs, req.now_ms) {
                        Ok(anchored) => json_response(
                            200,
                            "OK",
                            &AnchorHttpResponse {
                                shard_id: anchored.anchor.shard_id,
                                epoch: anchored.anchor.epoch,
                                nullifier_count: anchored.anchor.nullifier_count,
                                nullifier_root_hex: hex::encode(anchored.anchor.nullifier_root),
                                leaf_index: anchored.leaf_index,
                                receipt_cbor_hex: hex::encode(anchored.receipt_cbor),
                                statement_hex: hex::encode(anchored.statement_bytes),
                            },
                        ),
                        Err(e) => {
                            json_response(400, "Bad Request", &ErrorBody { error: e.to_string() })
                        }
                    }
                }
                (Err(_), _) => json_response(
                    400,
                    "Bad Request",
                    &ErrorBody {
                        error: "invalid shard id".to_string(),
                    },
                ),
                (_, Err(e)) => json_response(400, "Bad Request", &ErrorBody { error: e.to_string() }),
            }
        }
        _ => json_response(
            404,
            "Not Found",
            &ErrorBody {
                error: "route not found".to_string(),
            },
        ),
    }
}

pub fn handle_connection(state: &Arc<Mutex<SharedRegistryState>>, mut stream: TcpStream) {
    let resp = match read_http_request(&mut stream) {
        Ok((method, target, body)) => route_request(state, &method, &target, &body),
        Err((status, reason, msg)) => json_response(status, reason, &ErrorBody { error: msg }),
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

pub fn bind_and_serve_once_handle(
    addr: &str,
    state: Arc<Mutex<SharedRegistryState>>,
) -> Result<(String, std::thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
    let bound_addr = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let handle = std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            handle_connection(&state, conn);
        }
    });
    Ok((bound_addr, handle))
}
