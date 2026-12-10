use core::slice;

use serde::{Deserialize, Serialize};
use torn_note_nullifier_registry::surgical_decoy::AddressBlindLeafContext;

use crate::{
    advance_epoch, build_rfc8693_token_exchange_body, enroll_device, mint_single_pass_vp,
    DeviceState, HashProfile,
};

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

/// Free a buffer allocated by any `torn_note_sdk_*` FFI call.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_free_buffer(buf: TornBuffer) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
    }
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
    if seed_ptr.is_null() || seed_len != 32 {
        return err_buf(1, "seed must be 32 bytes");
    }
    let seed_slice = slice::from_raw_parts(seed_ptr, 32);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_slice);
    let prof = match hash_profile {
        0 => HashProfile::Blake3,
        1 => HashProfile::Shake256,
        _ => return err_buf(2, "unsupported hash_profile (0=BLAKE3, 1=SHAKE256)"),
    };
    match enroll_device(seed, t_max, max_k, prof) {
        Ok(state) => match serde_json::to_vec(&state) {
            Ok(bytes) => ok_buf(bytes),
            Err(e) => err_buf(3, &e.to_string()),
        },
        Err(e) => err_buf(4, &e.to_string()),
    }
}

/// C-ABI / UniFFI epoch advance with volatile secret zeroization.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_advance_epoch(
    state_json_ptr: *const u8,
    state_json_len: usize,
) -> TornBuffer {
    if state_json_ptr.is_null() || state_json_len == 0 {
        return err_buf(1, "empty state JSON");
    }
    let raw = slice::from_raw_parts(state_json_ptr, state_json_len);
    let mut state: DeviceState = match serde_json::from_slice(raw) {
        Ok(s) => s,
        Err(e) => return err_buf(2, &e.to_string()),
    };
    if let Err(e) = advance_epoch(&mut state) {
        return err_buf(3, &e.to_string());
    }
    match serde_json::to_vec(&state) {
        Ok(bytes) => ok_buf(bytes),
        Err(e) => err_buf(4, &e.to_string()),
    }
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
}

#[derive(Serialize)]
struct MintFfiResponse {
    updated_state: DeviceState,
    authorization_vp_hex: String,
    tx_digest_hex: String,
    nullifier_hex: String,
    leaf_context: AddressBlindLeafContext,
    pqc_profile: String,
}

/// C-ABI / UniFFI minting boundary taking JSON `MintFfiRequest` and returning updated `DeviceState` + COSE VP hex.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_mint_single_pass_vp(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    if req_json_ptr.is_null() || req_json_len == 0 {
        return err_buf(1, "empty request JSON");
    }
    let raw = slice::from_raw_parts(req_json_ptr, req_json_len);
    let mut req: MintFfiRequest = match serde_json::from_slice(raw) {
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
            let out = MintFfiResponse {
                updated_state: req.state,
                authorization_vp_hex: hex::encode(minted.authorization_vp_cose),
                tx_digest_hex: hex::encode(minted.tx_digest),
                nullifier_hex: hex::encode(minted.nullifier),
                leaf_context: minted.leaf_context,
                pqc_profile: minted.pqc_profile,
            };
            match serde_json::to_vec(&out) {
                Ok(bytes) => ok_buf(bytes),
                Err(e) => err_buf(7, &e.to_string()),
            }
        }
        Err(e) => err_buf(8, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct BuildBodyFfiRequest {
    vp_cose_hex: String,
    aud: String,
    nonce: String,
    channel_binding_hex: String,
    pqc_profile: String,
    leaf_context: Option<AddressBlindLeafContext>,
}

/// C-ABI / UniFFI RFC 8693 POST body formatter.
#[no_mangle]
pub unsafe extern "C" fn torn_note_sdk_build_rfc8693_token_exchange_body(
    req_json_ptr: *const u8,
    req_json_len: usize,
) -> TornBuffer {
    if req_json_ptr.is_null() || req_json_len == 0 {
        return err_buf(1, "empty request JSON");
    }
    let raw = slice::from_raw_parts(req_json_ptr, req_json_len);
    let req: BuildBodyFfiRequest = match serde_json::from_slice(raw) {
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
    ok_buf(build_rfc8693_token_exchange_body(
        &vp,
        &req.aud,
        &req.nonce,
        cb,
        &req.pqc_profile,
        req.leaf_context.as_ref(),
    ))
}
