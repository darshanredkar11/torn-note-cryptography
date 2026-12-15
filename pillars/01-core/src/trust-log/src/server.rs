use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_REQUEST_LINE_BYTES: usize = 4_096;
const MAX_HEADERS: usize = 64;
const MAX_TOTAL_HEADER_BYTES: usize = 16_384;
const MAX_TRUSTLOG_BODY_BYTES: usize = 1024 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

use serde::{Deserialize, Serialize};

use crate::policy::TrustLogEvent;
use crate::service::TrustLog;
use crate::witness::{Checkpoint, Witness, WitnessError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCheckpointHttpRequest {
    pub checkpoint: Checkpoint,
    pub log_signature_hex: String,
    pub old_size: usize,
    pub consistency_proof_hex: Vec<String>,
    pub now_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntryHttpRequest {
    pub event: TrustLogEvent,
    pub now_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntryHttpResponse {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub root_hex: String,
    pub receipt_cbor_hex: String,
    pub statement_hex: String,
    pub checkpoint: Checkpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorBody {
    error: String,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

fn json_response<T: Serialize>(status: u16, reason: &'static str, body: &T) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        content_type: "application/json",
        body: serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn bytes_response(status: u16, reason: &'static str, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        content_type: "application/octet-stream",
        body,
    }
}

pub struct SharedLogState {
    pub log: TrustLog,
    pub witnesses: Vec<Witness>,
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
    if body_len > MAX_TRUSTLOG_BODY_BYTES {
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
    state: &Arc<Mutex<SharedLogState>>,
    method: &str,
    url: &str,
    body: &[u8],
) -> HttpResponse {
    let path = url.split('?').next().unwrap_or(url);

    match (method, path) {
        ("GET", "/checkpoint") => {
            let guard = state.lock().expect("state lock");
            match guard.log.latest_checkpoint() {
                Some(bundle) => json_response(200, "OK", bundle),
                None => json_response(
                    404,
                    "Not Found",
                    &ErrorBody {
                        error: "empty log has no checkpoint".to_string(),
                    },
                ),
            }
        }
        ("POST", "/entries") => match serde_json::from_slice::<AppendEntryHttpRequest>(body) {
            Err(e) => json_response(400, "Bad Request", &ErrorBody { error: e.to_string() }),
            Ok(payload) => {
                let mut guard = state.lock().expect("state lock");
                let SharedLogState { log, witnesses } = &mut *guard;
                let mut refs: Vec<&mut Witness> = witnesses.iter_mut().collect();
                match log.append_with_witnesses(payload.event, &mut refs, payload.now_ms) {
                    Ok(appended) => json_response(
                        200,
                        "OK",
                        &AppendEntryHttpResponse {
                            leaf_index: appended.leaf_index,
                            tree_size: appended.checkpoint_bundle.checkpoint.tree_size,
                            root_hex: hex::encode(appended.checkpoint_bundle.checkpoint.root_hash),
                            receipt_cbor_hex: hex::encode(appended.receipt_cbor),
                            statement_hex: hex::encode(appended.statement_bytes),
                            checkpoint: appended.checkpoint_bundle.checkpoint,
                        },
                    ),
                    Err(e) => json_response(403, "Forbidden", &ErrorBody { error: e.to_string() }),
                }
            }
        },
        ("GET", p) if p.starts_with("/receipt/") => {
            let idx_str = &p["/receipt/".len()..];
            match idx_str.parse::<usize>() {
                Ok(idx) => {
                    let guard = state.lock().expect("state lock");
                    match guard.log.receipt_for_index(idx) {
                        Ok(cbor) => bytes_response(200, "OK", cbor),
                        Err(e) => json_response(404, "Not Found", &ErrorBody { error: e.to_string() }),
                    }
                }
                Err(_) => json_response(
                    400,
                    "Bad Request",
                    &ErrorBody {
                        error: "invalid leaf index".to_string(),
                    },
                ),
            }
        }
        ("GET", p) if p.starts_with("/tile/") => {
            let rest = &p["/tile/".len()..];
            let segments: Vec<&str> = rest.split('/').collect();
            let parsed = match segments.as_slice() {
                [lvl, idx] => match (lvl.parse::<usize>(), idx.parse::<usize>()) {
                    (Ok(l), Ok(i)) => Ok((l, i, None)),
                    _ => Err("invalid tile coordinates"),
                },
                [lvl, idx_part, width_str] if idx_part.ends_with(".p") => {
                    let idx_clean = &idx_part[..idx_part.len() - 2];
                    match (
                        lvl.parse::<usize>(),
                        idx_clean.parse::<usize>(),
                        width_str.parse::<usize>(),
                    ) {
                        (Ok(l), Ok(i), Ok(w)) => Ok((l, i, Some(w))),
                        _ => Err("invalid partial tile coordinates"),
                    }
                }
                _ => Err("invalid tile path"),
            };
            match parsed {
                Err(msg) => json_response(
                    400,
                    "Bad Request",
                    &ErrorBody {
                        error: msg.to_string(),
                    },
                ),
                Ok((l, i, partial)) => {
                    let guard = state.lock().expect("state lock");
                    match guard.log.tile(l, i, partial) {
                        Ok(hashes) => {
                            let mut raw = Vec::with_capacity(hashes.len() * 32);
                            for h in hashes {
                                raw.extend_from_slice(&h);
                            }
                            bytes_response(200, "OK", raw)
                        }
                        Err(e) => json_response(404, "Not Found", &ErrorBody { error: e.to_string() }),
                    }
                }
            }
        }
        ("POST", p) if p.starts_with("/witness/") && p.ends_with("/add-checkpoint") => {
            let mid = &p["/witness/".len()..p.len() - "/add-checkpoint".len()];
            match mid.parse::<usize>() {
                Err(_) => json_response(
                    400,
                    "Bad Request",
                    &ErrorBody {
                        error: "invalid witness index".to_string(),
                    },
                ),
                Ok(w_idx) => match serde_json::from_slice::<AddCheckpointHttpRequest>(body) {
                    Err(e) => json_response(400, "Bad Request", &ErrorBody { error: e.to_string() }),
                    Ok(req_body) => {
                        let sig_res = hex::decode(&req_body.log_signature_hex).map_err(|e| e.to_string());
                        let proof_res: Result<Vec<[u8; 32]>, String> = req_body
                            .consistency_proof_hex
                            .iter()
                            .map(|h| {
                                let raw = hex::decode(h).map_err(|e| e.to_string())?;
                                <[u8; 32]>::try_from(raw.as_slice())
                                    .map_err(|_| "hash must be 32 bytes".to_string())
                            })
                            .collect();
                        match (sig_res, proof_res) {
                            (Ok(sig), Ok(proof)) => {
                                let mut guard = state.lock().expect("state lock");
                                match guard.witnesses.get_mut(w_idx) {
                                    None => json_response(
                                        404,
                                        "Not Found",
                                        &ErrorBody {
                                            error: "witness not found".to_string(),
                                        },
                                    ),
                                    Some(witness) => match witness.add_checkpoint(
                                        &req_body.checkpoint,
                                        &sig,
                                        req_body.old_size,
                                        &proof,
                                        req_body.now_ms,
                                    ) {
                                        Ok(cosig) => json_response(200, "OK", &cosig),
                                        Err(WitnessError::Conflict409(msg)) => json_response(
                                            409,
                                            "Conflict",
                                            &ErrorBody { error: msg },
                                        ),
                                        Err(e) => json_response(
                                            400,
                                            "Bad Request",
                                            &ErrorBody { error: e.to_string() },
                                        ),
                                    },
                                }
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                json_response(400, "Bad Request", &ErrorBody { error: e })
                            }
                        }
                    }
                },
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

pub fn handle_connection(state: &Arc<Mutex<SharedLogState>>, mut stream: TcpStream) {
    let resp = match read_http_request(&mut stream) {
        Ok((method, target, body)) => route_request(state, &method, &target, &body),
        Err((status, reason, msg)) => json_response(status, reason, &ErrorBody { error: msg }),
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

pub fn serve_blocking(addr: &str, state: Arc<Mutex<SharedLogState>>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    for conn in listener.incoming().flatten() {
        handle_connection(&state, conn);
    }
    Ok(())
}

pub fn bind_and_serve_once_handle(
    addr: &str,
    state: Arc<Mutex<SharedLogState>>,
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
