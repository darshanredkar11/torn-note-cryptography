use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SINGLE_PASS_TTL,
};

use crate::codec::{b64url_decode, parse_channel_binding_32, parse_form_urlencoded};
use crate::service::{
    AdapterError, ChallengeRequest, IntrospectInput, TornNoteAdapter, TokenExchangeInput,
    GRANT_TYPE_TOKEN_EXCHANGE, SUBJECT_TOKEN_TYPE_COSE_VP,
};

/// Strict 512 KiB HTTP body limit for COSE AuthorizationVp binary ingress (91-151 KB target range).
pub const MAX_ADAPTER_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    error_description: String,
}

#[derive(Deserialize)]
struct JsonIntrospectBody {
    token: String,
}

pub fn json_response<T: Serialize>(status: u16, reason: &'static str, body: &T) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        content_type: "application/json",
        body: serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

pub fn jwks_response<T: Serialize>(body: &T) -> HttpResponse {
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/jwk-set+json",
        body: serde_json::to_vec(body).unwrap_or_else(|_| b"{\"keys\":[]}".to_vec()),
    }
}

pub fn error_response(status: u16, reason: &'static str, code: &'static str, desc: String) -> HttpResponse {
    json_response(
        status,
        reason,
        &ErrorBody {
            error: code,
            error_description: desc,
        },
    )
}

fn query_has_forbidden_vp_param(query: &str) -> bool {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        if k.eq_ignore_ascii_case("subject_token")
            || k.eq_ignore_ascii_case("vp")
            || k.eq_ignore_ascii_case("cose_vp")
        {
            return true;
        }
    }
    false
}

fn header_get<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers.get(&lower).map(String::as_str)
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(input.trim()).map_err(|e| e.to_string())?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| "expected 32-byte hex digest".to_string())
}

/// Core HTTP router for `torn-note-adapter`.
/// Enforces POST-body binary ingress (`application/cose` or `application/x-www-form-urlencoded`)
/// strictly rejecting `subject_token` / `AuthorizationVp` in query strings, cookies, or headers.
pub fn handle_http_request(adapter: &mut TornNoteAdapter, req: &HttpRequest, now_ms: u64) -> HttpResponse {
    handle_http_request_with_fallback(adapter, &[], req, now_ms)
}

pub fn handle_http_request_with_fallback(
    adapter: &mut TornNoteAdapter,
    previous_kleins: &[&torn_note_vc_envelope::klein_manifold::KleinBottleStateMachine],
    req: &HttpRequest,
    now_ms: u64,
) -> HttpResponse {
    if req.body.len() > MAX_ADAPTER_BODY_BYTES {
        return error_response(
            413,
            "Payload Too Large",
            "payload_too_large",
            format!("body exceeds MAX_ADAPTER_BODY_BYTES ({MAX_ADAPTER_BODY_BYTES})"),
        );
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/.well-known/jwks.json") => jwks_response(adapter.legacy_jwks()),
        ("GET", "/.well-known/jwks-pqc.json") => jwks_response(adapter.pqc_jwks()),

        ("POST", "/v1/auth/challenge") => {
            let parsed: ChallengeRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(400, "Bad Request", "invalid_request", e.to_string())
                }
            };
            match adapter.issue_challenge(parsed) {
                Ok(res) => json_response(200, "OK", &res),
                Err(e) => error_response(400, "Bad Request", "invalid_request", e.to_string()),
            }
        }

        ("POST", "/v1/oauth/token") => handle_oauth_token_post(adapter, req, now_ms),
        (_, "/v1/oauth/token") => error_response(
            405,
            "Method Not Allowed",
            "post_body_required",
            "POST-body ingress required for /v1/oauth/token; GET/query ingress is forbidden".to_string(),
        ),

        ("POST", "/v1/oauth/introspect") => {
            handle_introspect_post_with_fallback(adapter, previous_kleins, req, now_ms)
        }

        _ => error_response(404, "Not Found", "not_found", "unknown adapter endpoint".to_string()),
    }
}

fn handle_oauth_token_post(
    adapter: &mut TornNoteAdapter,
    req: &HttpRequest,
    now_ms: u64,
) -> HttpResponse {
    // Rule 2 & Gate A2: reject COSE/subject_token in query strings, cookies, or Authorization headers.
    if query_has_forbidden_vp_param(&req.query) {
        return error_response(
            400,
            "Bad Request",
            "forbidden_query_ingress",
            "AuthorizationVp/subject_token must never appear in query parameters".to_string(),
        );
    }
    if header_get(&req.headers, "cookie").is_some()
        || header_get(&req.headers, "authorization").is_some()
        || header_get(&req.headers, "x-tornnote-subject-token").is_some()
    {
        return error_response(
            400,
            "Bad Request",
            "forbidden_header_or_cookie_ingress",
            "AuthorizationVp/subject_token must never appear in Cookie or Authorization headers".to_string(),
        );
    }

    let content_type = header_get(&req.headers, "content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let token_input = match content_type.as_str() {
        "application/cose" => {
            let audience = match header_get(&req.headers, "x-tornnote-audience") {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    return error_response(
                        400,
                        "Bad Request",
                        "invalid_request",
                        "missing X-TornNote-Audience for application/cose ingress".to_string(),
                    )
                }
            };
            let nonce = match header_get(&req.headers, "x-tornnote-nonce") {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    return error_response(
                        400,
                        "Bad Request",
                        "invalid_request",
                        "missing X-TornNote-Nonce for application/cose ingress".to_string(),
                    )
                }
            };
            let cb_raw = match header_get(&req.headers, "x-tornnote-channel-binding") {
                Some(v) => v,
                None => {
                    return error_response(
                        400,
                        "Bad Request",
                        "invalid_request",
                        "missing X-TornNote-Channel-Binding header".to_string(),
                    )
                }
            };
            let channel_binding = match parse_channel_binding_32(cb_raw) {
                Ok(cb) => cb,
                Err(e) => return error_response(400, "Bad Request", "invalid_request", e),
            };
            let base_action_digest = header_get(&req.headers, "x-tornnote-base-action")
                .and_then(|h| decode_hex_32(h).ok());
            let epoch_t = header_get(&req.headers, "x-tornnote-epoch")
                .and_then(|s| s.parse::<u64>().ok());
            let pqc_profile = header_get(&req.headers, "x-tornnote-pqc-profile")
                .unwrap_or("plonky3-blake3")
                .to_string();

            let leaf_context = header_get(&req.headers, "x-tornnote-leaf-addr")
                .and_then(|h| decode_hex_32(h).ok())
                .map(|bytes| {
                    let idx = header_get(&req.headers, "x-tornnote-leaf-idx")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let ttl = header_get(&req.headers, "x-tornnote-leaf-ttl")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(SINGLE_PASS_TTL);
                    AddressBlindLeafContext {
                        leaf_addr: LeafAddress(bytes),
                        epoch_t: epoch_t.unwrap_or(adapter.config.epoch_window.active_epoch),
                        leaf_idx: idx,
                        single_pass_ttl: ttl,
                        local_witness: Vec::new(),
                    }
                });

            TokenExchangeInput {
                grant_type: GRANT_TYPE_TOKEN_EXCHANGE.to_string(),
                subject_token_type: SUBJECT_TOKEN_TYPE_COSE_VP.to_string(),
                subject_token_cose: req.body.clone(),
                audience,
                nonce,
                channel_binding,
                base_action_digest,
                epoch_t,
                pqc_profile,
                scope: "openid profile".to_string(),
                now_ms,
                leaf_context,
            }
        }
        "application/x-www-form-urlencoded" => {
            let params = match parse_form_urlencoded(&req.body) {
                Ok(p) => p,
                Err(e) => return error_response(400, "Bad Request", "invalid_request", e),
            };
            let grant_type = params.get("grant_type").cloned().unwrap_or_default();
            let subject_token_type = params.get("subject_token_type").cloned().unwrap_or_default();
            let raw_subject = params.get("subject_token").cloned().unwrap_or_default();
            // Even malformed base64url subject_token enters the Klein manifold instead of failing as a signature oracle.
            let subject_token_cose =
                b64url_decode(&raw_subject).unwrap_or_else(|_| raw_subject.as_bytes().to_vec());
            let audience = params.get("audience").cloned().unwrap_or_default();
            let nonce = params.get("nonce").cloned().unwrap_or_default();
            let cb_str = params
                .get("channel_binding")
                .map(String::as_str)
                .or_else(|| header_get(&req.headers, "x-tornnote-channel-binding"))
                .unwrap_or("");
            let channel_binding = match parse_channel_binding_32(cb_str) {
                Ok(cb) => cb,
                Err(_) => [0u8; 32],
            };
            let base_action_digest = params
                .get("base_action_digest")
                .and_then(|h| decode_hex_32(h).ok());
            let epoch_t = params.get("epoch_t").and_then(|s| s.parse::<u64>().ok());
            let pqc_profile = params
                .get("pqc_profile")
                .cloned()
                .unwrap_or_else(|| "plonky3-blake3".to_string());
            let scope = params
                .get("scope")
                .cloned()
                .unwrap_or_else(|| "openid profile".to_string());

            let leaf_context = params
                .get("leaf_addr")
                .and_then(|h| decode_hex_32(h).ok())
                .map(|bytes| {
                    let idx = params
                        .get("leaf_idx")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let ttl = params
                        .get("leaf_ttl")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(SINGLE_PASS_TTL);
                    AddressBlindLeafContext {
                        leaf_addr: LeafAddress(bytes),
                        epoch_t: epoch_t.unwrap_or(adapter.config.epoch_window.active_epoch),
                        leaf_idx: idx,
                        single_pass_ttl: ttl,
                        local_witness: Vec::new(),
                    }
                });

            TokenExchangeInput {
                grant_type,
                subject_token_type,
                subject_token_cose,
                audience,
                nonce,
                channel_binding,
                base_action_digest,
                epoch_t,
                pqc_profile,
                scope,
                now_ms,
                leaf_context,
            }
        }
        _ => {
            return error_response(
                415,
                "Unsupported Media Type",
                "unsupported_media_type",
                "POST body must be application/cose or application/x-www-form-urlencoded".to_string(),
            )
        }
    };

    match adapter.exchange_token(token_input) {
        Ok(res) => json_response(200, "OK", &res),
        Err(AdapterError::InvalidTokenRequest(msg)) => {
            error_response(400, "Bad Request", "invalid_request", msg)
        }
        Err(e) => error_response(500, "Internal Server Error", "server_error", e.to_string()),
    }
}

fn handle_introspect_post_with_fallback(
    adapter: &mut TornNoteAdapter,
    previous_kleins: &[&torn_note_vc_envelope::klein_manifold::KleinBottleStateMachine],
    req: &HttpRequest,
    now_ms: u64,
) -> HttpResponse {
    let rp_secret = header_get(&req.headers, "x-tornnote-rp-auth")
        .map(str::to_string)
        .or_else(|| {
            header_get(&req.headers, "authorization")
                .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                .map(str::to_string)
        });

    let content_type = header_get(&req.headers, "content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let token = if content_type == "application/json" {
        match serde_json::from_slice::<JsonIntrospectBody>(&req.body) {
            Ok(v) => v.token,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e.to_string()),
        }
    } else {
        let params = match parse_form_urlencoded(&req.body) {
            Ok(p) => p,
            Err(e) => return error_response(400, "Bad Request", "invalid_request", e),
        };
        params.get("token").cloned().unwrap_or_default()
    };

    match adapter.introspect_token_with_key_fallback(
        previous_kleins,
        IntrospectInput {
            token,
            rp_secret,
            probe_payload: req.body.clone(),
            now_ms,
        },
    ) {
        Ok(res) => json_response(200, "OK", &res),
        Err(e) => error_response(500, "Internal Server Error", "server_error", e.to_string()),
    }
}

pub fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str, String)> {
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| (500u16, "Internal Server Error", e.to_string()))?,
    );
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| (400u16, "Bad Request", e.to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or((400u16, "Bad Request", "missing HTTP method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or((400u16, "Bad Request", "missing HTTP target".to_string()))?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| (400u16, "Bad Request", e.to_string()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_trim = v.trim().to_string();
            if key_lower == "content-length" {
                content_length = val_trim
                    .parse()
                    .map_err(|_| (400u16, "Bad Request", "invalid Content-Length".to_string()))?;
            }
            headers.insert(key_lower, val_trim);
        }
    }

    if content_length > MAX_ADAPTER_BODY_BYTES {
        return Err((
            413,
            "Payload Too Large",
            format!("Content-Length {content_length} exceeds limit {MAX_ADAPTER_BODY_BYTES}"),
        ));
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|e| (400u16, "Bad Request", e.to_string()))?;
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

pub fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

/// Minimal single-connection-per-request blocking HTTP/1.1 server for `TornNoteAdapter`.
pub fn serve_adapter(
    listener: TcpListener,
    state: Arc<Mutex<TornNoteAdapter>>,
    now_ms: u64,
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let resp = match read_http_request(&mut stream) {
            Ok(req) => {
                let mut guard = state.lock().expect("adapter mutex poisoned");
                handle_http_request(&mut guard, &req, now_ms)
            }
            Err((status, reason, msg)) => error_response(status, reason, "invalid_request", msg),
        };
        write_http_response(&mut stream, &resp);
    }
    Ok(())
}
