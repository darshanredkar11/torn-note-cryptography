use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::surgical_decoy::{
    AddressBlindLeafContext, LeafAddress, SINGLE_PASS_TTL,
};

use crate::codec::{b64url_decode, parse_channel_binding_32, parse_form_urlencoded};
use crate::service::{
    AdapterError, ChallengeRequest, IntrospectInput, TornNoteAdapter, TokenExchangeInput,
    GRANT_TYPE_TOKEN_EXCHANGE, SUBJECT_TOKEN_TYPE_COSE_VP,
};

/// Strict 1 MiB HTTP body limit accommodating Plonky3FoldedSpend VPs (about 630 KB) in RFC 8693 base64url.
pub const MAX_ADAPTER_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_REQUEST_LINE_BYTES: usize = 4_096;
pub const MAX_HEADERS: usize = 64;
pub const MAX_TOTAL_HEADER_BYTES: usize = 16_384;
pub const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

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
    pub headers: BTreeMap<String, String>,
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
        headers: BTreeMap::new(),
        body: serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

pub fn jwks_response<T: Serialize>(body: &T) -> HttpResponse {
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/jwk-set+json",
        headers: BTreeMap::new(),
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
            match adapter.issue_challenge_at(parsed, now_ms) {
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

        (_, p) if p == "/v1/envoy/ext-authz" || p.starts_with("/v1/envoy/ext-authz/") => {
            handle_envoy_ext_authz(adapter, previous_kleins, req, now_ms)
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

            let hw_epoch_token = header_get(&req.headers, "x-tornnote-hw-epoch-token")
                .and_then(|h| hex::decode(h.trim()).ok());

            let pq_proof = header_get(&req.headers, "x-tornnote-pq-proof")
                .and_then(|h| b64url_decode(h.trim()).ok());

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
                hw_epoch_token,
                pq_proof,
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
                .or_else(|| header_get(&req.headers, "x-tornnote-channel-binding"));
            let channel_binding = match cb_str {
                Some(raw) => match parse_channel_binding_32(raw) {
                    Ok(cb) => cb,
                    Err(e) => return error_response(400, "Bad Request", "invalid_request", e),
                },
                None => {
                    return error_response(
                        400,
                        "Bad Request",
                        "invalid_request",
                        "missing channel_binding parameter".to_string(),
                    )
                }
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

            let hw_epoch_token = params
                .get("hw_epoch_token")
                .and_then(|h| hex::decode(h.trim()).ok());

            let pq_proof = params.get("pq_proof").and_then(|p| b64url_decode(p).ok());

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
                hw_epoch_token,
                pq_proof,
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

enum BoundedLineError {
    TooLong,
    TimedOut,
    Eof,
    Io(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, BoundedLineError> {
    let mut line = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                return Err(BoundedLineError::TimedOut);
            }
            Err(e) => return Err(BoundedLineError::Io(e.to_string())),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Err(BoundedLineError::Eof);
            }
            return String::from_utf8(line)
                .map_err(|_| BoundedLineError::Io("invalid UTF-8 in HTTP header".to_string()));
        }
        if let Some(nl_idx) = avail.iter().position(|&b| b == b'\n') {
            let take = nl_idx + 1;
            if line.len() + take > max_bytes {
                return Err(BoundedLineError::TooLong);
            }
            line.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return String::from_utf8(line)
                .map_err(|_| BoundedLineError::Io("invalid UTF-8 in HTTP header".to_string()));
        }
        if line.len() + avail.len() > max_bytes {
            return Err(BoundedLineError::TooLong);
        }
        line.extend_from_slice(avail);
        let n = avail.len();
        reader.consume(n);
    }
}

pub fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str, String)> {
    read_http_request_with_timeout(stream, DEFAULT_HTTP_IO_TIMEOUT)
}

pub fn read_http_request_with_timeout(
    stream: &mut TcpStream,
    io_timeout: Duration,
) -> Result<HttpRequest, (u16, &'static str, String)> {
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| (500u16, "Internal Server Error", e.to_string()))?,
    );
    let request_line = match read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES) {
        Ok(line) => line,
        Err(BoundedLineError::TooLong) => {
            return Err((
                431,
                "Request Header Fields Too Large",
                format!("request line exceeds {MAX_REQUEST_LINE_BYTES} bytes"),
            ))
        }
        Err(BoundedLineError::TimedOut) => {
            return Err((408, "Request Timeout", "timed out reading request line".to_string()))
        }
        Err(BoundedLineError::Eof) => {
            return Err((400, "Bad Request", "empty HTTP request".to_string()))
        }
        Err(BoundedLineError::Io(e)) => return Err((400, "Bad Request", e)),
    };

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
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    loop {
        let remaining_budget = MAX_TOTAL_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining_budget == 0 {
            return Err((
                431,
                "Request Header Fields Too Large",
                format!("total header bytes exceed {MAX_TOTAL_HEADER_BYTES}"),
            ));
        }
        let line = match read_bounded_line(&mut reader, remaining_budget) {
            Ok(line) => line,
            Err(BoundedLineError::TooLong) => {
                return Err((
                    431,
                    "Request Header Fields Too Large",
                    format!("total header bytes exceed {MAX_TOTAL_HEADER_BYTES}"),
                ))
            }
            Err(BoundedLineError::TimedOut) => {
                return Err((408, "Request Timeout", "timed out reading HTTP headers".to_string()))
            }
            Err(BoundedLineError::Eof) => {
                return Err((400, "Bad Request", "unexpected EOF in HTTP headers".to_string()))
            }
            Err(BoundedLineError::Io(e)) => return Err((400, "Bad Request", e)),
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
                format!("header count exceeds {MAX_HEADERS}"),
            ));
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err((400, "Bad Request", "malformed HTTP header line".to_string()));
        };
        let key_lower = k.trim().to_ascii_lowercase();
        let val_trim = v.trim().to_string();
        if key_lower == "transfer-encoding" {
            return Err((
                400,
                "Bad Request",
                "Transfer-Encoding header is forbidden (anti-smuggling)".to_string(),
            ));
        }
        if key_lower == "content-length" {
            if content_length.is_some() {
                return Err((
                    400,
                    "Bad Request",
                    "duplicate Content-Length header forbidden".to_string(),
                ));
            }
            if val_trim.is_empty() || !val_trim.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request", "invalid Content-Length".to_string()));
            }
            let parsed_len = val_trim
                .parse::<usize>()
                .map_err(|_| (400u16, "Bad Request", "invalid Content-Length".to_string()))?;
            content_length = Some(parsed_len);
        }
        headers.insert(key_lower, val_trim);
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_ADAPTER_BODY_BYTES {
        return Err((
            413,
            "Payload Too Large",
            format!("Content-Length {body_len} exceeds limit {MAX_ADAPTER_BODY_BYTES}"),
        ));
    }

    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).map_err(|e| {
            if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock {
                (408u16, "Request Timeout", "timed out reading request body".to_string())
            } else {
                (400u16, "Bad Request", e.to_string())
            }
        })?;
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn handle_envoy_ext_authz(
    adapter: &mut TornNoteAdapter,
    previous_kleins: &[&torn_note_vc_envelope::klein_manifold::KleinBottleStateMachine],
    req: &HttpRequest,
    now_ms: u64,
) -> HttpResponse {
    let bearer_token = header_get(&req.headers, "authorization")
        .and_then(|h| {
            let trimmed = h.trim();
            // `get`, because byte 7 of an untrusted header may fall inside a character.
            if trimmed.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) {
                Some(trimmed[7..].trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    if bearer_token.is_empty() {
        return error_response(
            401,
            "Unauthorized",
            "unauthorized",
            "missing Bearer access token".to_string(),
        );
    }

    let rp_secret = header_get(&req.headers, "x-tornnote-rp-auth").map(str::to_string);
    match adapter.introspect_token_with_key_fallback(
        previous_kleins,
        IntrospectInput {
            token: bearer_token,
            rp_secret,
            probe_payload: Vec::new(),
            now_ms,
        },
    ) {
        Ok(res) if res.active => {
            let mut headers = BTreeMap::new();
            if let Some(sub) = &res.sub {
                headers.insert("X-TornNote-Sub".to_string(), sub.clone());
            }
            if let Some(aud) = &res.aud {
                headers.insert("X-TornNote-Aud".to_string(), aud.clone());
            }
            if let Some(scope) = &res.scope {
                headers.insert("X-TornNote-Scope".to_string(), scope.clone());
            }
            if let Some(epoch_t) = res.epoch_t {
                headers.insert("X-TornNote-Epoch".to_string(), epoch_t.to_string());
            }
            let mut http_res = json_response(200, "OK", &res);
            http_res.headers = headers;
            http_res
        }
        _ => error_response(
            401,
            "Unauthorized",
            "invalid_token",
            "token inactive or shadow-twisted".to_string(),
        ),
    }
}

pub fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        let clean_k = k.replace(['\r', '\n'], "");
        let clean_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    head.push_str("\r\n");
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
