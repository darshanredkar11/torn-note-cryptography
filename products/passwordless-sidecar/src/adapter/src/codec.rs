use std::collections::BTreeMap;

use sha2::{Digest as _, Sha256};

const OIDC_ACTION_DOMAIN: &[u8] = b"TORN-ADAPTER/oidc-login-action/v1\0";

/// RFC 4648 unpadded base64url encoder.
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

/// RFC 4648 unpadded (or optionally padded) base64url decoder.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("invalid base64url length".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = val(bytes[i]).ok_or("invalid base64url char")?;
        let b = val(bytes[i + 1]).ok_or("invalid base64url char")?;
        let c = val(bytes[i + 2]).ok_or("invalid base64url char")?;
        let d = val(bytes[i + 3]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = val(bytes[i]).ok_or("invalid base64url char")?;
        let b = val(bytes[i + 1]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = val(bytes[i]).ok_or("invalid base64url char")?;
        let b = val(bytes[i + 1]).ok_or("invalid base64url char")?;
        let c = val(bytes[i + 2]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Ok(out)
}

fn pct_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent escape".to_string());
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or("bad hex escape")?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or("bad hex escape")?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8 in form parameter".to_string())
}

pub fn parse_form_urlencoded(body: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "form body is not valid UTF-8".to_string())?;
    let mut map = BTreeMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(pct_decode(k)?, pct_decode(v)?);
    }
    Ok(map)
}

pub fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> String {
    fn push_esc(out: &mut String, s: &str) {
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                b' ' => out.push('+'),
                _ => {
                    out.push('%');
                    let hex_chars = b"0123456789ABCDEF";
                    out.push(hex_chars[(b >> 4) as usize] as char);
                    out.push(hex_chars[(b & 0x0f) as usize] as char);
                }
            }
        }
    }
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_esc(&mut out, k);
        out.push('=');
        push_esc(&mut out, v);
    }
    out
}

/// Parse 32-byte channel binding token formatted as 64-char hex or base64url.
pub fn parse_channel_binding_32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.len() == 64 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
        }
    }
    let bytes = b64url_decode(trimmed)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| "expected 32-byte channel_binding token".to_string())
}

/// Deterministic base login action digest bound into RFC 8693 passwordless authentication exchanges.
pub fn derive_oidc_login_action_digest(aud: &str, nonce: &str, cb: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(OIDC_ACTION_DOMAIN);
    h.update(&(aud.len() as u32).to_be_bytes());
    h.update(aud.as_bytes());
    h.update(&(nonce.len() as u32).to_be_bytes());
    h.update(nonce.as_bytes());
    h.update(cb);
    h.finalize().into()
}
