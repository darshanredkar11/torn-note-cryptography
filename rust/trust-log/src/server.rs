use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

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

fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| e.to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let target = parts.next().ok_or("missing path")?.to_string();

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().map_err(|_| "invalid content-length")?;
            }
        }
    }
    if content_length > 1024 * 1024 {
        return Err("request body too large".to_string());
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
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
        Err(msg) => json_response(400, "Bad Request", &ErrorBody { error: msg }),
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
