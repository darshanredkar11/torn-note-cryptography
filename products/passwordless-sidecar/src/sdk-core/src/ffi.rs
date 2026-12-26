use core::slice;
use core::sync::atomic::{compiler_fence, Ordering};

use torn_note_adapter::codec::b64url_encode;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::surgical_decoy::AddressBlindLeafContext;
use zeroize::Zeroize;

use crate::{
    advance_epoch_with_hw_gate, build_rfc8693_token_exchange_body_with_hw,
    derive_fido2_channel_binding, sign_pq_login_proof, enroll_device, enroll_device_with_hw_gate,
    hardware_epoch_signing_key_from_seed, mint_single_pass_vp, DeviceState, HashProfile,
};

pub const MAX_FFI_INPUT_BYTES: usize = 1_048_576;

#[repr(C)]
pub struct TornBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub status: i32,
}

fn ok_buf(mut bytes: Vec<u8>) -> TornBuffer {
    let ptr = bytes.as_mut_ptr();
    let len = bytes.len();
    let cap = bytes.capacity();
    core::mem::forget(bytes);
    TornBuffer {
        ptr,
        len,
        cap,
        status: 0,
    }
}

fn err_buf(code: i32, msg: &str) -> TornBuffer {
    let json = serde_json::json!({ "error": msg }).to_string();
    let mut bytes = json.into_bytes();
    let ptr = bytes.as_mut_ptr();
    let len = bytes.len();
    let cap = bytes.capacity();
    core::mem::forget(bytes);
    TornBuffer {
        ptr,
        len,
        cap,
        status: code,
    }
}

/// Catch any Rust panic across an `extern "C"` boundary and convert it into an owned
/// structured error `TornBuffer` (`status = -1`) so panics never unwind into foreign callers.
pub fn ffi_catch_unwind<F: FnOnce() -> TornBuffer>(f: F) -> TornBuffer {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(buf) => buf,
        Err(_) => err_buf(-1, "internal_panic"),
    }
}

/// Scrub every byte in `0..cap` using volatile zero writes + `SeqCst` compiler fence.
///
/// # Safety
/// Caller must ensure `ptr` is valid for writes up to `cap` bytes.
pub unsafe fn zeroize_ffi_buffer_in_place(ptr: *mut u8, cap: usize) {
    if ptr.is_null() || cap == 0 {
        return;
    }
    for i in 0..cap {
        core::ptr::write_volatile(ptr.add(i), 0u8);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Validate a caller-supplied pointer and byte length against nullity, empty slices,
/// `MAX_FFI_INPUT_BYTES` bounds, and UTF-8 validity before decoding JSON inputs.
///
/// # Safety
/// If `ptr` is non-null and `0 < len <= MAX_FFI_INPUT_BYTES`, caller must ensure `ptr`
/// points to at least `len` readable bytes for the returned borrow `'a`.
pub unsafe fn read_ffi_utf8_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a str, TornBuffer> {
    if ptr.is_null() {
        return Err(err_buf(1, "null FFI input pointer"));
    }
    if len == 0 {
        return Err(err_buf(1, "empty FFI input"));
    }
    if len > MAX_FFI_INPUT_BYTES {
        return Err(err_buf(
            1,
            "FFI input exceeds MAX_FFI_INPUT_BYTES (1048576 bytes)",
        ));
    }
    let raw = slice::from_raw_parts(ptr, len);
    core::str::from_utf8(raw).map_err(|_| err_buf(2, "invalid UTF-8 in FFI input"))
}

/// Free a buffer allocated by any `torn_note_sdk_*` FFI call, zeroizing all `0..cap`
/// heap bytes prior to deallocation and catching any panic before returning to foreign code.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_free_buffer(buf: TornBuffer) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 {
            zeroize_ffi_buffer_in_place(buf.ptr, buf.cap);
            drop(Vec::from_raw_parts(buf.ptr, 0, buf.cap));
        }
    }));
}

/// Give the module at least 32 random bytes for the masks that keep secrets out of proofs.
///
/// A WebAssembly build has no random source, so its host must call this once before enrolling a
/// device, and proving fails until it does. Native builds use the operating system and need not
/// call it.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_add_entropy(ptr: *const u8, len: usize) -> TornBuffer {
    ffi_catch_unwind(|| {
        if ptr.is_null() || !(32..=1024).contains(&len) {
            return err_buf(1, "entropy must be 32 to 1024 bytes");
        }
        match torn_note_zk_stark::entropy::add_host_entropy(slice::from_raw_parts(ptr, len)) {
            Ok(()) => ok_buf(Vec::new()),
            Err(e) => err_buf(1, &e.to_string()),
        }
    })
}

/// C-ABI / UniFFI enrollment boundary (`hash_profile`: 0 = BLAKE3, 1 = SHAKE256).
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_enroll_device(
    seed_ptr: *const u8,
    seed_len: usize,
    t_max: u32,
    max_k: u32,
    hash_profile: u8,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        if seed_ptr.is_null() || seed_len != 32 {
            return err_buf(1, "seed must be 32 bytes");
        }
        let seed_slice = slice::from_raw_parts(seed_ptr, 32);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(seed_slice);
        let prof = match hash_profile {
            0 => HashProfile::Blake3,
            1 => HashProfile::Shake256,
            _ => {
                seed.zeroize();
                return err_buf(2, "unsupported hash_profile (0=BLAKE3, 1=SHAKE256)");
            }
        };
        let res = enroll_device(seed, t_max, max_k, prof);
        seed.zeroize();
        match res {
            Ok(state) => match serde_json::to_vec(&state) {
                Ok(bytes) => ok_buf(bytes),
                Err(e) => err_buf(3, &e.to_string()),
            },
            Err(e) => err_buf(4, &e.to_string()),
        }
    })
}

#[derive(Deserialize)]
struct EnrollWithHwFfiInput {
    seed_hex: String,
    t_max: u32,
    max_k: u32,
    hash_profile: u8,
    #[serde(default)]
    hw_signing_key_hex: Option<String>,
    #[serde(default)]
    hw_epoch_token_hex: Option<String>,
}

#[derive(Serialize)]
struct EnrollWithHwFfiResponse {
    state: DeviceState,
    holder_pk_hex: String,
    holder_pq_pk_hex: String,
    hw_signing_key_hex: String,
    hw_verifying_key_hex: String,
}

/// C-ABI enrollment invoking `enroll_device_with_hw_gate` directly and returning the derived
/// holder and hardware verifying public keys for server registration.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_enroll_device_with_hw_gate(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        let json_str = match read_ffi_utf8_slice(req_json_ptr, req_json_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let mut req: EnrollWithHwFfiInput = match serde_json::from_str(json_str) {
            Ok(r) => r,
            Err(e) => return err_buf(2, &e.to_string()),
        };
        let Ok(mut raw_seed) = hex::decode(req.seed_hex.trim()) else {
            req.seed_hex.zeroize();
            return err_buf(3, "invalid seed_hex");
        };
        req.seed_hex.zeroize();
        let Ok(mut seed) = <[u8; 32]>::try_from(raw_seed.as_slice()) else {
            raw_seed.zeroize();
            return err_buf(3, "seed_hex must decode to 32 bytes");
        };
        raw_seed.zeroize();

        let prof = match req.hash_profile {
            0 => HashProfile::Blake3,
            1 => HashProfile::Shake256,
            _ => {
                seed.zeroize();
                return err_buf(4, "unsupported hash_profile (0=BLAKE3, 1=SHAKE256)");
            }
        };

        let hw_sk = match req.hw_signing_key_hex {
            Some(ref mut sk_hex) => {
                let Ok(mut raw_sk) = hex::decode(sk_hex.trim()) else {
                    sk_hex.zeroize();
                    seed.zeroize();
                    return err_buf(5, "invalid hw_signing_key_hex");
                };
                sk_hex.zeroize();
                let Ok(mut arr) = <[u8; 32]>::try_from(raw_sk.as_slice()) else {
                    raw_sk.zeroize();
                    seed.zeroize();
                    return err_buf(5, "hw_signing_key must be 32 bytes");
                };
                raw_sk.zeroize();
                let sk = SigningKey::from_bytes(&arr);
                arr.zeroize();
                sk
            }
            None => hardware_epoch_signing_key_from_seed(&seed),
        };
        let pre_tok = match req.hw_epoch_token_hex {
            Some(ref tok_hex) => match hex::decode(tok_hex.trim()) {
                Ok(b) => Some(b),
                Err(_) => {
                    seed.zeroize();
                    return err_buf(5, "invalid hw_epoch_token_hex");
                }
            },
            None => None,
        };

        let mut hw_sk_bytes = hw_sk.to_bytes();
        let hw_signing_key_hex = hex::encode(hw_sk_bytes);
        hw_sk_bytes.zeroize();
        let hw_verifying_key_hex = hex::encode(hw_sk.verifying_key().to_bytes());

        let state = match enroll_device_with_hw_gate(
            seed,
            req.t_max,
            req.max_k,
            prof,
            Some(&hw_sk),
            pre_tok,
        ) {
            Ok(s) => s,
            Err(e) => {
                seed.zeroize();
                return err_buf(6, &e.to_string());
            }
        };
        seed.zeroize();
        let holder_pk_hex = hex::encode(state.holder_signing_key().verifying_key().to_bytes());
        let holder_pq_pk_hex = hex::encode(state.holder_pq_signing_key().public_key_bytes());
        let out = EnrollWithHwFfiResponse {
            state,
            holder_pk_hex,
            holder_pq_pk_hex,
            hw_signing_key_hex,
            hw_verifying_key_hex,
        };
        match serde_json::to_vec(&out) {
            Ok(bytes) => ok_buf(bytes),
            Err(e) => err_buf(7, &e.to_string()),
        }
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AdvanceEpochFfiInput {
    WithHw {
        state: DeviceState,
        #[serde(default)]
        hw_signing_key_hex: Option<String>,
        #[serde(default)]
        hw_epoch_token_hex: Option<String>,
    },
    PlainState(DeviceState),
}

/// C-ABI / UniFFI epoch advance with volatile secret zeroization.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_advance_epoch(
    state_json_ptr: *const u8,
    state_json_len: usize,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        let json_str = match read_ffi_utf8_slice(state_json_ptr, state_json_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let parsed: AdvanceEpochFfiInput = match serde_json::from_str(json_str) {
            Ok(v) => v,
            Err(e) => return err_buf(2, &e.to_string()),
        };

        let (mut state, mut hw_sk_hex, hw_tok_hex) = match parsed {
            AdvanceEpochFfiInput::WithHw {
                state,
                hw_signing_key_hex,
                hw_epoch_token_hex,
            } => (state, hw_signing_key_hex, hw_epoch_token_hex),
            AdvanceEpochFfiInput::PlainState(state) => (state, None, None),
        };

        let mut parsed_sk: Option<SigningKey> = None;
        if let Some(ref sk_hex) = hw_sk_hex {
            let Ok(mut raw_sk) = hex::decode(sk_hex.trim()) else {
                hw_sk_hex.zeroize();
                return err_buf(3, "invalid hw_signing_key_hex");
            };
            let Ok(arr) = <[u8; 32]>::try_from(raw_sk.as_slice()) else {
                raw_sk.zeroize();
                hw_sk_hex.zeroize();
                return err_buf(3, "hw_signing_key must be 32 bytes");
            };
            let mut key_arr = arr;
            parsed_sk = Some(SigningKey::from_bytes(&key_arr));
            key_arr.zeroize();
            raw_sk.zeroize();
        }
        hw_sk_hex.zeroize();

        let parsed_tok = match hw_tok_hex {
            Some(tok_hex) => match hex::decode(tok_hex.trim()) {
                Ok(b) => Some(b),
                Err(_) => return err_buf(3, "invalid hw_epoch_token_hex"),
            },
            None => None,
        };

        if let Err(e) =
            advance_epoch_with_hw_gate(&mut state, parsed_sk.as_ref(), parsed_tok.as_deref())
        {
            return err_buf(3, &e.to_string());
        }
        match serde_json::to_vec(&state) {
            Ok(bytes) => ok_buf(bytes),
            Err(e) => err_buf(4, &e.to_string()),
        }
    })
}

#[derive(Deserialize)]
struct MintFfiRequest {
    state: DeviceState,
    delegation_vc_hex: String,
    batch_manifest_vc_hex: String,
    batch_id: String,
    aud: String,
    route_scope: String,
    nonce: String,
    channel_binding_hex: String,
    /// Certificate returned at enrollment. When present, the response carries `pq_proof_hex`.
    #[serde(default)]
    pq_enrollment_cert_hex: Option<String>,
}

#[derive(Serialize)]
struct MintFfiResponse {
    updated_state: DeviceState,
    authorization_vp_hex: String,
    tx_digest_hex: String,
    nullifier_hex: String,
    leaf_context: AddressBlindLeafContext,
    pqc_profile: String,
    hw_epoch_token_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_proof_hex: Option<String>,
}

/// C-ABI / UniFFI minting boundary taking JSON `MintFfiRequest` and returning updated `DeviceState` + COSE VP hex.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_mint_single_pass_vp(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        let json_str = match read_ffi_utf8_slice(req_json_ptr, req_json_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let mut req: MintFfiRequest = match serde_json::from_str(json_str) {
            Ok(r) => r,
            Err(e) => return err_buf(2, &e.to_string()),
        };
        let Ok(del_vc) = hex::decode(req.delegation_vc_hex.trim()) else {
            return err_buf(3, "invalid delegation_vc_hex");
        };
        let Ok(batch_vc) = hex::decode(req.batch_manifest_vc_hex.trim()) else {
            return err_buf(4, "invalid batch_manifest_vc_hex");
        };
        let Ok(cb_raw) = hex::decode(req.channel_binding_hex.trim()) else {
            return err_buf(5, "invalid channel_binding_hex");
        };
        let Ok(cb) = <[u8; 32]>::try_from(cb_raw.as_slice()) else {
            return err_buf(6, "channel_binding must be 32 bytes");
        };

        match mint_single_pass_vp(
            &mut req.state,
            &del_vc,
            &batch_vc,
            &req.batch_id,
            &req.aud,
            &req.route_scope,
            &req.nonce,
            cb,
        ) {
            Ok(minted) => {
                let pq_proof_hex = match req.pq_enrollment_cert_hex.as_deref() {
                    None => None,
                    Some(cert_hex) => {
                        let Ok(cert) = hex::decode(cert_hex.trim()) else {
                            return err_buf(9, "invalid pq_enrollment_cert_hex");
                        };
                        match sign_pq_login_proof(&req.state, &minted, &cert, &req.aud, &req.nonce, &cb) {
                            Ok(proof) => Some(hex::encode(proof)),
                            Err(e) => return err_buf(9, &e.to_string()),
                        }
                    }
                };
                let out = MintFfiResponse {
                    pq_proof_hex,
                    updated_state: req.state,
                    authorization_vp_hex: hex::encode(minted.authorization_vp_cose),
                    tx_digest_hex: hex::encode(minted.tx_digest),
                    nullifier_hex: hex::encode(minted.nullifier),
                    leaf_context: minted.leaf_context,
                    pqc_profile: minted.pqc_profile,
                    hw_epoch_token_hex: hex::encode(minted.hw_epoch_token),
                };
                match serde_json::to_vec(&out) {
                    Ok(bytes) => ok_buf(bytes),
                    Err(e) => err_buf(7, &e.to_string()),
                }
            }
            Err(e) => err_buf(8, &e.to_string()),
        }
    })
}

#[derive(Deserialize)]
struct BuildBodyFfiRequest {
    vp_cose_hex: String,
    aud: String,
    nonce: String,
    channel_binding_hex: String,
    pqc_profile: String,
    leaf_context: Option<AddressBlindLeafContext>,
    #[serde(default)]
    hw_epoch_token_hex: Option<String>,
    #[serde(default)]
    pq_proof_hex: Option<String>,
}

/// C-ABI / UniFFI RFC 8693 POST body formatter.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_build_rfc8693_token_exchange_body(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        let json_str = match read_ffi_utf8_slice(req_json_ptr, req_json_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let req: BuildBodyFfiRequest = match serde_json::from_str(json_str) {
            Ok(r) => r,
            Err(e) => return err_buf(2, &e.to_string()),
        };
        let Ok(vp) = hex::decode(req.vp_cose_hex.trim()) else {
            return err_buf(3, "invalid vp_cose_hex");
        };
        let Ok(cb_raw) = hex::decode(req.channel_binding_hex.trim()) else {
            return err_buf(4, "invalid channel_binding_hex");
        };
        let Ok(cb) = <[u8; 32]>::try_from(cb_raw.as_slice()) else {
            return err_buf(5, "channel_binding must be 32 bytes");
        };
        let hw_tok = match req.hw_epoch_token_hex {
            Some(ref h) if !h.trim().is_empty() => match hex::decode(h.trim()) {
                Ok(b) => Some(b),
                Err(_) => return err_buf(6, "invalid hw_epoch_token_hex"),
            },
            _ => None,
        };
        let mut body = build_rfc8693_token_exchange_body_with_hw(
            &vp,
            &req.aud,
            &req.nonce,
            cb,
            &req.pqc_profile,
            req.leaf_context.as_ref(),
            hw_tok.as_deref(),
        );
        if let Some(proof_hex) = req.pq_proof_hex.as_deref().filter(|h| !h.trim().is_empty()) {
            let Ok(proof) = hex::decode(proof_hex.trim()) else {
                return err_buf(7, "invalid pq_proof_hex");
            };
            body.extend_from_slice(b"&pq_proof=");
            body.extend_from_slice(b64url_encode(&proof).as_bytes());
        }
        ok_buf(body)
    })
}

#[derive(Deserialize)]
struct Fido2BindFfiRequest {
    rp_id: String,
    auth_data_hex: String,
    client_data_hash_hex: String,
}

/// C-ABI helper mapping a FIDO2/WebAuthn assertion (`authData || clientDataHash`) into a 32-byte `channel_binding` hex string.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_derive_fido2_channel_binding(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    ffi_catch_unwind(|| {
        let json_str = match read_ffi_utf8_slice(req_json_ptr, req_json_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let req: Fido2BindFfiRequest = match serde_json::from_str(json_str) {
            Ok(r) => r,
            Err(e) => return err_buf(2, &e.to_string()),
        };
        if req.rp_id.trim().is_empty() {
            return err_buf(3, "rp_id must be non-empty");
        }
        let Ok(auth_data) = hex::decode(req.auth_data_hex.trim()) else {
            return err_buf(4, "invalid auth_data_hex");
        };
        if auth_data.len() < 37 {
            return err_buf(5, "auth_data must be at least 37 bytes (WebAuthn spec)");
        }
        let Ok(cdh_raw) = hex::decode(req.client_data_hash_hex.trim()) else {
            return err_buf(6, "invalid client_data_hash_hex");
        };
        let Ok(cdh) = <[u8; 32]>::try_from(cdh_raw.as_slice()) else {
            return err_buf(7, "client_data_hash must be 32 bytes");
        };
        let cb = derive_fido2_channel_binding(&req.rp_id, &auth_data, &cdh);
        match serde_json::to_vec(&serde_json::json!({ "channel_binding_hex": hex::encode(cb) })) {
            Ok(bytes) => ok_buf(bytes),
            Err(e) => err_buf(8, &e.to_string()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_017_ffi_guards_null_pointers_catches_panics_and_zeroizes_freed_buffers() {
        unsafe {
            // 1. Null pointers & oversized lengths rejected cleanly with status != 0 and safe cleanup
            let b1 = torn_note_sdk_enroll_device(core::ptr::null(), 32, 365, 16, 0);
            assert_ne!(b1.status, 0);
            torn_note_sdk_free_buffer(b1);

            let dummy = [0u8; 8];
            let b1b = torn_note_sdk_enroll_device(dummy.as_ptr(), usize::MAX, 365, 16, 0);
            assert_ne!(b1b.status, 0);
            torn_note_sdk_free_buffer(b1b);

            let b2 = torn_note_sdk_advance_epoch(core::ptr::null(), 100);
            assert_ne!(b2.status, 0);
            torn_note_sdk_free_buffer(b2);

            let b2b = torn_note_sdk_advance_epoch(dummy.as_ptr(), MAX_FFI_INPUT_BYTES + 1);
            assert_ne!(b2b.status, 0);
            torn_note_sdk_free_buffer(b2b);

            let bad_utf8 = [0xFFu8, 0xFE, 0xFD];
            let b2c = torn_note_sdk_advance_epoch(bad_utf8.as_ptr(), bad_utf8.len());
            assert_ne!(b2c.status, 0);
            torn_note_sdk_free_buffer(b2c);

            let b3 = torn_note_sdk_mint_single_pass_vp(core::ptr::null(), 0);
            assert_ne!(b3.status, 0);
            torn_note_sdk_free_buffer(b3);

            let b3b = torn_note_sdk_mint_single_pass_vp(dummy.as_ptr(), usize::MAX);
            assert_ne!(b3b.status, 0);
            torn_note_sdk_free_buffer(b3b);

            let bad_json = b"{not-valid-json";
            let b3c = torn_note_sdk_mint_single_pass_vp(bad_json.as_ptr(), bad_json.len());
            assert_ne!(b3c.status, 0);
            torn_note_sdk_free_buffer(b3c);

            let b4 = torn_note_sdk_build_rfc8693_token_exchange_body(core::ptr::null(), 10);
            assert_ne!(b4.status, 0);
            torn_note_sdk_free_buffer(b4);

            let b4b = torn_note_sdk_build_rfc8693_token_exchange_body(dummy.as_ptr(), usize::MAX);
            assert_ne!(b4b.status, 0);
            torn_note_sdk_free_buffer(b4b);

            // Freeing null buffer must be a safe no-op
            torn_note_sdk_free_buffer(TornBuffer {
                ptr: core::ptr::null_mut(),
                len: 0,
                cap: 0,
                status: 0,
            });
        }

        // 2. Panic containment across FFI wrapper helper
        let panicked = ffi_catch_unwind(|| {
            panic!("simulated ffi panic");
        });
        assert_eq!(panicked.status, -1);
        unsafe {
            let msg = core::str::from_utf8(slice::from_raw_parts(panicked.ptr, panicked.len))
                .expect("utf8 error json");
            assert!(msg.contains("internal_panic"), "unexpected panic payload: {msg}");
            torn_note_sdk_free_buffer(panicked);
        }

        // 3. Heap buffer zeroization across full capacity 0..cap prior to drop
        let mut backing = Vec::with_capacity(96);
        backing.extend_from_slice(b"{\"epoch_secret_raw\":[42,42,42,42]}");
        let cap = backing.capacity();
        let ptr = backing.as_mut_ptr();
        unsafe {
            // Also seed spare tail bytes to prove full 0..cap scrub
            core::ptr::write_bytes(ptr.add(backing.len()), 0xAA, cap - backing.len());
            zeroize_ffi_buffer_in_place(ptr, cap);
            let wiped = slice::from_raw_parts(ptr, cap);
            assert!(
                wiped.iter().all(|&b| b == 0),
                "every byte in 0..cap must be zeroed prior to drop"
            );
        }
        drop(backing);
    }
}

/// Allocate `size` bytes of linear memory for a WebAssembly host to write a request into.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn torn_note_wasm_alloc(size: usize) -> *mut u8 {
    match std::alloc::Layout::from_size_align(size.max(1), 8) {
        Ok(layout) => unsafe { std::alloc::alloc_zeroed(layout) },
        Err(_) => std::ptr::null_mut(),
    }
}

/// Wipe and release memory returned by `torn_note_wasm_alloc(size)`.
///
/// # Safety
/// `ptr` must come from `torn_note_wasm_alloc` with the same `size` and not be used afterwards.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn torn_note_wasm_dealloc(ptr: *mut u8, size: usize) {
    if ptr.is_null() {
        return;
    }
    if let Ok(layout) = std::alloc::Layout::from_size_align(size.max(1), 8) {
        std::slice::from_raw_parts_mut(ptr, size).zeroize();
        std::alloc::dealloc(ptr, layout);
    }
}
