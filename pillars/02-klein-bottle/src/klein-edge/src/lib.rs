use core::sync::atomic::{compiler_fence, Ordering};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

const KLEIN_NONCE_DOMAIN: &[u8] = b"TORN-KLEIN/nonce/v1\0";
pub const SESSION_ENC_KEY_CONTEXT: &str = "TORN-SESSION-ENC/v1";
pub const SESSION_MAC_KEY_CONTEXT: &str = "TORN-SESSION-MAC/v1";
const KLEIN_SHADOW_DOMAIN: &[u8] = b"TORN-KLEIN/shadow/v1\0";
const KLEIN_REAL_DOMAIN: &[u8] = b"TORN-KLEIN/real/v1\0";
const KLEIN_CHAN_FP_DOMAIN: &[u8] = b"TORN-KLEIN/chan-fp/v1\0";
const KLEIN_SCOPE_DOMAIN: &[u8] = b"TORN-KLEIN/scope/v1\0";
const KLEIN_JITTER_DOMAIN: &[u8] = b"TORN-KLEIN/jitter/v1\0";
const KLEIN_TRACK_DOMAIN: &[u8] = b"TORN-KLEIN/track-mux/v1\0";

pub const KLEIN_PLAINTEXT_LEN: usize = 128;
pub const INITIAL_SCOPE_BLOB_LEN: usize = 256;
pub const DEFAULT_D_NECK: u32 = 4;
pub const DEFAULT_MAX_LABYRINTH_BYTES: usize = 262_144;
pub const DEFAULT_SESSION_TTL_MS: u64 = 300_000;

pub const FLAG_C0_PROVENANCE_VERIFIED: u8 = 0x01;
pub const FLAG_PQC_PROFILE_SHAKE256: u8 = 0x02;
pub const FLAG_HAS_SEALED_CLAIMS: u8 = 0x04;
const SEALED_CLAIMS_BUF_LEN: usize = 66;

fn encode_sealed_claims_buf(
    pqc_profile: &str,
    scope: &str,
    aud: &str,
) -> Option<[u8; SEALED_CLAIMS_BUF_LEN]> {
    let mut out = Vec::with_capacity(SEALED_CLAIMS_BUF_LEN);
    match pqc_profile {
        "plonky3-blake3" => out.push(0x01),
        "plonky3-shake256" => out.push(0x02),
        "blake3" => out.push(0x03),
        "shake256" => out.push(0x04),
        "BLAKE3" => out.push(0x05),
        "SHAKE256" => out.push(0x06),
        "hash-native" => out.push(0x07),
        custom => {
            let b = custom.as_bytes();
            if b.len() > u8::MAX as usize {
                return None;
            }
            out.push(0x00);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    match scope {
        "openid profile" => out.push(0x01),
        "openid" => out.push(0x02),
        "" => out.push(0x03),
        custom => {
            let b = custom.as_bytes();
            if b.len() > u8::MAX as usize {
                return None;
            }
            out.push(0x00);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    let aud_b = aud.as_bytes();
    if aud_b.len() > u8::MAX as usize {
        return None;
    }
    out.push(aud_b.len() as u8);
    out.extend_from_slice(aud_b);
    if out.len() > SEALED_CLAIMS_BUF_LEN {
        return None;
    }
    let mut buf = [0u8; SEALED_CLAIMS_BUF_LEN];
    buf[..out.len()].copy_from_slice(&out);
    Some(buf)
}

fn decode_sealed_claims_buf(buf: &[u8; SEALED_CLAIMS_BUF_LEN]) -> Option<(String, String, String)> {
    let mut pos = 0usize;
    let pqc = match *buf.get(pos)? {
        0x01 => {
            pos += 1;
            "plonky3-blake3".to_string()
        }
        0x02 => {
            pos += 1;
            "plonky3-shake256".to_string()
        }
        0x03 => {
            pos += 1;
            "blake3".to_string()
        }
        0x04 => {
            pos += 1;
            "shake256".to_string()
        }
        0x05 => {
            pos += 1;
            "BLAKE3".to_string()
        }
        0x06 => {
            pos += 1;
            "SHAKE256".to_string()
        }
        0x07 => {
            pos += 1;
            "hash-native".to_string()
        }
        0x00 => {
            pos += 1;
            let len = *buf.get(pos)? as usize;
            pos += 1;
            let end = pos.checked_add(len)?;
            let slice = buf.get(pos..end)?;
            pos = end;
            String::from_utf8(slice.to_vec()).ok()?
        }
        _ => return None,
    };
    let scope = match *buf.get(pos)? {
        0x01 => {
            pos += 1;
            "openid profile".to_string()
        }
        0x02 => {
            pos += 1;
            "openid".to_string()
        }
        0x03 => {
            pos += 1;
            String::new()
        }
        0x00 => {
            pos += 1;
            let len = *buf.get(pos)? as usize;
            pos += 1;
            let end = pos.checked_add(len)?;
            let slice = buf.get(pos..end)?;
            pos = end;
            String::from_utf8(slice.to_vec()).ok()?
        }
        _ => return None,
    };
    let aud_len = *buf.get(pos)? as usize;
    pos += 1;
    let aud_end = pos.checked_add(aud_len)?;
    let aud_slice = buf.get(pos..aud_end)?;
    let aud = String::from_utf8(aud_slice.to_vec()).ok()?;
    Some((pqc, scope, aud))
}

mod fixed_bytes_serde {
    use serde::{Deserializer, Serializer};

    pub fn ser_vec<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(bytes)
    }

    pub fn de_vec<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
        }
        de.deserialize_byte_buf(V)
    }

    pub fn ser_16<S: Serializer>(b: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }
    pub fn de_16<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let v = de_vec(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 16 bytes"))
    }

    pub fn ser_32<S: Serializer>(b: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }
    pub fn de_32<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v = de_vec(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }

    pub fn ser_128<S: Serializer>(b: &[u8; 128], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }
    pub fn de_128<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 128], D::Error> {
        let v = de_vec(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 128 bytes"))
    }
}

#[derive(Debug, Error)]
pub enum KleinError {
    #[error("CBOR encoding/decoding error: {0}")]
    Codec(String),
    #[error("token authentication tag verification failed")]
    InvalidTokenMac,
    #[error("TrustLog telemetry append failed: {0}")]
    TelemetryLog(String),
}

/// Orientation bit on the Klein Bottle non-orientable manifold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Orientation {
    RealPlusOne,
    ShadowMinusOne,
}

impl Orientation {
    pub fn to_byte(self) -> u8 {
        match self {
            Orientation::RealPlusOne => 0x01,
            Orientation::ShadowMinusOne => 0xFF,
        }
    }

    pub fn from_byte(b: u8) -> Self {
        if b == 0x01 {
            Orientation::RealPlusOne
        } else {
            Orientation::ShadowMinusOne
        }
    }
}

/// 4-Track deterministic shadow manifold multiplexing modes for `sigma = -1`.
/// All tracks emit strictly passive protocol metadata synthesized in `O(1)` server RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShadowTrack {
    /// Track 0: Nested RBAC / W3C VCDM schema dependency metadata.
    RbacVcdmGraph = 0,
    /// Track 1: OIDC / JWKS key rotation & discovery metadata mirror.
    OidcJwksMirror = 1,
    /// Track 2: MCP / AI Agent read-only JSON-Schema tool descriptor mirror.
    McpToolSchemaMirror = 2,
    /// Track 3: Sliding-window mesh shard routing / epoch hint table mirror.
    MeshTopologyMirror = 3,
}

impl ShadowTrack {
    pub fn from_index(idx: u8) -> Self {
        match idx % 4 {
            0 => ShadowTrack::RbacVcdmGraph,
            1 => ShadowTrack::OidcJwksMirror,
            2 => ShadowTrack::McpToolSchemaMirror,
            _ => ShadowTrack::MeshTopologyMirror,
        }
    }

    pub fn track_name(self) -> &'static str {
        match self {
            ShadowTrack::RbacVcdmGraph => "track-0-rbac-vcdm",
            ShadowTrack::OidcJwksMirror => "track-1-oidc-jwks",
            ShadowTrack::McpToolSchemaMirror => "track-2-mcp-schema",
            ShadowTrack::MeshTopologyMirror => "track-3-mesh-shard",
        }
    }
}

/// Polymorphic shadow mirror descriptor (passive metadata only, zero executable code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolymorphicMirrorMeta {
    pub track: ShadowTrack,
    pub depth: u32,
    pub template_permutation: u8,
    pub passive_data_only: bool,
    pub synthetic_len: usize,
}

/// Fixed-size authenticated CBOR session token (`203 B` raw CBOR / `271 B` base64url).
/// Wire bytes are completely indistinguishable between `sigma = +1` and `sigma = -1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueSessionToken {
    #[serde(serialize_with = "fixed_bytes_serde::ser_16", deserialize_with = "fixed_bytes_serde::de_16")]
    pub nonce: [u8; 16],
    #[serde(serialize_with = "fixed_bytes_serde::ser_128", deserialize_with = "fixed_bytes_serde::de_128")]
    pub ciphertext: [u8; KLEIN_PLAINTEXT_LEN],
    #[serde(serialize_with = "fixed_bytes_serde::ser_32", deserialize_with = "fixed_bytes_serde::de_32")]
    pub tag: [u8; 32],
}

/// Structurally identical next-step challenge envelope returned regardless of orientation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextChallengeEnvelope {
    pub protocol_version: u16,
    pub next_epoch_hint: u64,
    #[serde(serialize_with = "fixed_bytes_serde::ser_32", deserialize_with = "fixed_bytes_serde::de_32")]
    pub challenge_nonce: [u8; 32],
    #[serde(serialize_with = "fixed_bytes_serde::ser_32", deserialize_with = "fixed_bytes_serde::de_32")]
    pub context_salt: [u8; 32],
    #[serde(serialize_with = "fixed_bytes_serde::ser_vec", deserialize_with = "fixed_bytes_serde::de_vec")]
    pub delegation_scope_blob: Vec<u8>,
}

/// External wire output of the Klein Bottle total transition function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KleinTransitionOutput {
    pub http_status: u16,
    #[serde(serialize_with = "fixed_bytes_serde::ser_vec", deserialize_with = "fixed_bytes_serde::de_vec")]
    pub opaque_token_cbor: Vec<u8>,
    #[serde(serialize_with = "fixed_bytes_serde::ser_vec", deserialize_with = "fixed_bytes_serde::de_vec")]
    pub next_challenge_cbor: Vec<u8>,
}

/// Unsealed internal session claims extracted from `OpaqueSessionToken`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsealedTokenClaims {
    pub orientation: Orientation,
    pub depth: u32,
    pub claimed_c0: [u8; 32],
    pub claimed_eta: [u8; 32],
    pub channel_fp: [u8; 32],
    pub c0_provenance_verified: bool,
    pub pqc_profile_shake256: bool,
    pub has_sealed_claims: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub epoch_t: u64,
    pub aud: String,
    pub scope: String,
    pub pqc_profile: String,
}

/// Supported upstream authentication protocols fronted by Klein Edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeProtocol {
    LegacyJwt,
    OAuth2Token,
    Fido2Passkey,
    McpToolCall,
    TornNoteCapability,
    Custom,
}

/// Protocol-agnostic authentication evaluation request passed to `UpstreamAuthEvaluator`.
#[derive(Debug, Clone)]
pub struct EdgeEvalRequest<'a> {
    pub protocol: EdgeProtocol,
    pub credential_bytes: &'a [u8],
    pub expected_aud: &'a str,
    pub expected_nonce: &'a str,
    pub channel_binding: &'a [u8; 32],
    pub now_ms: u64,
    pub epoch_t: u64,
    pub scope: &'a str,
    pub profile: &'a str,
}

/// Evaluation outcome returned by any pluggable `UpstreamAuthEvaluator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeEvalDecision {
    pub authenticated: bool,
    pub subject_commitment: [u8; 32],
    pub session_nullifier: [u8; 32],
    /// `GAP-007`: `true` only when cryptographic issuer/origin provenance actually verified
    /// (protecting honest victim subjects from 4-probe unauthenticated `D_neck` DoS).
    pub provenance_verified: bool,
    pub next_epoch_hint: u64,
}

/// Pluggable upstream authenticator trait making `klein-edge` completely independent
/// of any specific credential format (JWT, OAuth 2.0, FIDO2, MCP, or Torn Note capabilities).
pub trait UpstreamAuthEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision;
}

/// Stateless neck event metadata returned by protocol-agnostic labyrinth steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatelessLabyrinthStep {
    pub output: KleinTransitionOutput,
    pub mirror: PolymorphicMirrorMeta,
    pub next_depth: u32,
    pub orientation: Orientation,
    pub claimed_c0: [u8; 32],
    pub claimed_eta: [u8; 32],
    pub channel_fp: [u8; 32],
    pub c0_provenance_verified: bool,
    pub neck_triggered: bool,
    pub verified_c0_eligible_for_revocation: bool,
}

/// Calibrated constant-time padder eliminating fast-fail timing oracles on `sigma = -1`.
#[derive(Debug, Clone)]
pub struct ConstantTimeTwistPadder {
    pub enabled: bool,
    pub target_floor_ns: u64,
    pub jitter_span_ns: u64,
}

impl ConstantTimeTwistPadder {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            target_floor_ns: 0,
            jitter_span_ns: 0,
        }
    }

    pub fn fixed_floor(floor: Duration) -> Self {
        let floor_ns = floor.as_nanos().min(u64::MAX as u128) as u64;
        Self {
            enabled: floor_ns > 0,
            target_floor_ns: floor_ns,
            jitter_span_ns: floor_ns / 10,
        }
    }

    pub fn calibrated_with_samples(samples: usize, sample_work: impl FnMut()) -> Self {
        let mut f = sample_work;
        let mut timings = Vec::with_capacity(samples.max(3));
        for _ in 0..samples.max(3) {
            let t0 = Instant::now();
            f();
            timings.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        }
        timings.sort_unstable();
        let p95_idx = ((timings.len() * 95) / 100).min(timings.len() - 1);
        let p95 = timings[p95_idx].max(100_000);
        let floor_ns = p95.saturating_mul(130) / 100;
        Self {
            enabled: true,
            target_floor_ns: floor_ns,
            jitter_span_ns: floor_ns / 12,
        }
    }

    pub fn pad_since(&self, start: Instant, k_trap: &[u8; 32], context_salt: &[u8; 32]) {
        if !self.enabled {
            return;
        }
        let jitter_ns = if self.jitter_span_ns == 0 {
            0
        } else {
            let mut h = blake3::Hasher::new();
            h.update(KLEIN_JITTER_DOMAIN);
            h.update(k_trap);
            h.update(context_salt);
            let bytes = *h.finalize().as_bytes();
            let raw = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            raw % (self.jitter_span_ns + 1)
        };
        let deadline_ns = self.target_floor_ns.saturating_add(jitter_ns);
        let mut spin_acc = [0u8; 32];
        spin_acc.copy_from_slice(context_salt);
        while (start.elapsed().as_nanos() as u64) < deadline_ns {
            spin_acc = *blake3::hash(&spin_acc).as_bytes();
            compiler_fence(Ordering::SeqCst);
        }
    }
}

/// Protocol-agnostic non-orientable Klein Edge engine enforcing fixed `203 B` tokens,
/// `ConstantTimeTwistPadder`, and 4-Track Keyed Polymorphic Shadow Mirroring.
#[derive(Debug, Clone)]
pub struct KleinEdgeEngine {
    pub k_trap: [u8; 32],
    pub d_neck: u32,
    pub max_labyrinth_payload_bytes: usize,
    pub padder: ConstantTimeTwistPadder,
}

impl KleinEdgeEngine {
    pub fn new(k_trap: [u8; 32], padder: ConstantTimeTwistPadder) -> Self {
        Self {
            k_trap,
            d_neck: DEFAULT_D_NECK,
            max_labyrinth_payload_bytes: DEFAULT_MAX_LABYRINTH_BYTES,
            padder,
        }
    }

    pub fn with_neck_depth(mut self, d_neck: u32) -> Self {
        self.d_neck = d_neck.max(1);
        self
    }

    pub fn channel_fingerprint(aud: &str, nonce: &str, channel_binding: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_CHAN_FP_DOMAIN);
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(&(nonce.len() as u32).to_be_bytes());
        h.update(nonce.as_bytes());
        h.update(channel_binding);
        *h.finalize().as_bytes()
    }

    pub fn derive_real_key(&self, eta: &[u8; 32], depth: u32) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_REAL_DOMAIN);
        h.update(&self.k_trap);
        h.update(eta);
        h.update(&depth.to_be_bytes());
        *h.finalize().as_bytes()
    }

    pub fn derive_shadow_key(&self, claimed_eta: &[u8; 32], depth: u32) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_SHADOW_DOMAIN);
        h.update(&self.k_trap);
        h.update(claimed_eta);
        h.update(&depth.to_be_bytes());
        *h.finalize().as_bytes()
    }

    pub fn select_shadow_track(&self, claimed_eta: &[u8; 32], depth: u32) -> (ShadowTrack, u8) {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_TRACK_DOMAIN);
        h.update(&self.k_trap);
        h.update(claimed_eta);
        let base_dig = *h.finalize().as_bytes();
        // Odd stride mod 4 guarantees any 4 consecutive depths multiplex across all 4 tracks
        // in a K_trap-keyed polymorphic order.
        let stride = (base_dig[2] & 0x02).wrapping_add(1);
        let track_idx = base_dig[0].wrapping_add((depth as u8).wrapping_mul(stride)) % 4;

        let mut ph = blake3::Hasher::new();
        ph.update(KLEIN_TRACK_DOMAIN);
        ph.update(&self.k_trap);
        ph.update(claimed_eta);
        ph.update(&depth.to_be_bytes());
        let perm = ph.finalize().as_bytes()[0];
        (ShadowTrack::from_index(track_idx), perm)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_token(
        &self,
        orientation: Orientation,
        depth: u32,
        claimed_c0: &[u8; 32],
        claimed_eta: &[u8; 32],
        channel_fp: &[u8; 32],
        session_key: &[u8; 32],
        entropy_salt: &[u8; 32],
        c0_provenance_verified: bool,
        pqc_profile_shake256: bool,
        has_sealed_claims: bool,
        issued_at_ms: u64,
        expires_at_ms: u64,
        epoch_t: u64,
        aud: &str,
        scope: &str,
        pqc_profile: &str,
    ) -> Result<Vec<u8>, KleinError> {
        let mut flags = 0u8;
        if c0_provenance_verified {
            flags |= FLAG_C0_PROVENANCE_VERIFIED;
        }
        if pqc_profile_shake256 {
            flags |= FLAG_PQC_PROFILE_SHAKE256;
        }

        let mut plaintext = [0u8; KLEIN_PLAINTEXT_LEN];
        plaintext[0] = orientation.to_byte();
        plaintext[1..5].copy_from_slice(&depth.to_be_bytes());
        plaintext[5..37].copy_from_slice(claimed_c0);

        let sealed_claims_buf = if orientation == Orientation::RealPlusOne && has_sealed_claims {
            encode_sealed_claims_buf(pqc_profile, scope, aud)
        } else {
            None
        };

        if let Some(buf) = sealed_claims_buf {
            flags |= FLAG_HAS_SEALED_CLAIMS;
            plaintext[37..101].copy_from_slice(&buf[0..64]);
            plaintext[126..128].copy_from_slice(&buf[64..66]);
        } else {
            plaintext[37..69].copy_from_slice(claimed_eta);
            plaintext[69..101].copy_from_slice(channel_fp);
            plaintext[126] = session_key[0] ^ entropy_salt[0];
            plaintext[127] = session_key[1] ^ entropy_salt[1];
        }

        plaintext[101] = flags;
        plaintext[102..110].copy_from_slice(&issued_at_ms.to_be_bytes());
        plaintext[110..118].copy_from_slice(&expires_at_ms.to_be_bytes());
        plaintext[118..126].copy_from_slice(&epoch_t.to_be_bytes());

        let mut nh = blake3::Hasher::new();
        nh.update(KLEIN_NONCE_DOMAIN);
        nh.update(&self.k_trap);
        nh.update(claimed_eta);
        nh.update(&depth.to_be_bytes());
        nh.update(entropy_salt);
        nh.update(&plaintext);
        let nonce_full = *nh.finalize().as_bytes();
        let nonce: [u8; 16] = nonce_full[0..16].try_into().unwrap();

        let k_enc = blake3::derive_key(SESSION_ENC_KEY_CONTEXT, &self.k_trap);
        let k_mac = blake3::derive_key(SESSION_MAC_KEY_CONTEXT, &self.k_trap);

        let mut xof = blake3::Hasher::new_keyed(&k_enc);
        xof.update(&nonce);
        let mut keystream = [0u8; KLEIN_PLAINTEXT_LEN];
        xof.finalize_xof().fill(&mut keystream);

        let mut ciphertext = [0u8; KLEIN_PLAINTEXT_LEN];
        for i in 0..KLEIN_PLAINTEXT_LEN {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }

        let mut mh = blake3::Hasher::new_keyed(&k_mac);
        mh.update(&nonce);
        mh.update(&ciphertext);
        let tag = *mh.finalize().as_bytes();

        let token = OpaqueSessionToken {
            nonce,
            ciphertext,
            tag,
        };
        let mut out = Vec::with_capacity(208);
        ciborium::ser::into_writer(&token, &mut out).map_err(|e| KleinError::Codec(e.to_string()))?;
        Ok(out)
    }

    pub fn unseal_token_claims(&self, token_cbor: &[u8]) -> Result<UnsealedTokenClaims, KleinError> {
        let token: OpaqueSessionToken =
            ciborium::de::from_reader(token_cbor).map_err(|e| KleinError::Codec(e.to_string()))?;

        let k_enc = blake3::derive_key(SESSION_ENC_KEY_CONTEXT, &self.k_trap);
        let k_mac = blake3::derive_key(SESSION_MAC_KEY_CONTEXT, &self.k_trap);

        let mut mh = blake3::Hasher::new_keyed(&k_mac);
        mh.update(&token.nonce);
        mh.update(&token.ciphertext);
        let expected_tag = *mh.finalize().as_bytes();

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= token.tag[i] ^ expected_tag[i];
        }
        if diff != 0 {
            return Err(KleinError::InvalidTokenMac);
        }

        let mut xof = blake3::Hasher::new_keyed(&k_enc);
        xof.update(&token.nonce);
        let mut keystream = [0u8; KLEIN_PLAINTEXT_LEN];
        xof.finalize_xof().fill(&mut keystream);

        let mut plaintext = [0u8; KLEIN_PLAINTEXT_LEN];
        for i in 0..KLEIN_PLAINTEXT_LEN {
            plaintext[i] = token.ciphertext[i] ^ keystream[i];
        }

        let orientation = Orientation::from_byte(plaintext[0]);
        let flags = plaintext[101];
        let pqc_profile_shake256 = (flags & FLAG_PQC_PROFILE_SHAKE256) != 0;
        let has_sealed_claims = (flags & FLAG_HAS_SEALED_CLAIMS) != 0;

        let (claimed_eta, channel_fp, aud, scope, pqc_profile) =
            if orientation == Orientation::RealPlusOne && has_sealed_claims {
                let mut buf = [0u8; SEALED_CLAIMS_BUF_LEN];
                buf[0..64].copy_from_slice(&plaintext[37..101]);
                buf[64..66].copy_from_slice(&plaintext[126..128]);
                let (pqc, scope, aud) = decode_sealed_claims_buf(&buf).unwrap_or_else(|| {
                    let fallback_pqc = if pqc_profile_shake256 {
                        "plonky3-shake256".to_string()
                    } else {
                        "plonky3-blake3".to_string()
                    };
                    (fallback_pqc, String::new(), String::new())
                });
                (*blake3::hash(&buf).as_bytes(), [0u8; 32], aud, scope, pqc)
            } else {
                let fallback_pqc = if pqc_profile_shake256 {
                    "plonky3-shake256".to_string()
                } else {
                    "plonky3-blake3".to_string()
                };
                (
                    plaintext[37..69].try_into().unwrap(),
                    plaintext[69..101].try_into().unwrap(),
                    String::new(),
                    String::new(),
                    fallback_pqc,
                )
            };

        Ok(UnsealedTokenClaims {
            orientation,
            depth: u32::from_be_bytes(plaintext[1..5].try_into().unwrap()),
            claimed_c0: plaintext[5..37].try_into().unwrap(),
            claimed_eta,
            channel_fp,
            c0_provenance_verified: (flags & FLAG_C0_PROVENANCE_VERIFIED) != 0,
            pqc_profile_shake256,
            has_sealed_claims,
            issued_at_ms: u64::from_be_bytes(plaintext[102..110].try_into().unwrap()),
            expires_at_ms: u64::from_be_bytes(plaintext[110..118].try_into().unwrap()),
            epoch_t: u64::from_be_bytes(plaintext[118..126].try_into().unwrap()),
            aud,
            scope,
            pqc_profile,
        })
    }

    pub fn build_challenge_envelope_with_mirror(
        &self,
        session_key: &[u8; 32],
        claimed_eta: &[u8; 32],
        next_epoch_hint: u64,
        scope_blob_len: usize,
        depth: u32,
        synthetic_mirror_mode: bool,
    ) -> Result<(Vec<u8>, PolymorphicMirrorMeta), KleinError> {
        let mut xof = blake3::Hasher::new();
        xof.update(KLEIN_SCOPE_DOMAIN);
        xof.update(session_key);
        xof.update(&next_epoch_hint.to_be_bytes());
        xof.update(&depth.to_be_bytes());
        let mut reader = xof.finalize_xof();

        let mut challenge_nonce = [0u8; 32];
        let mut context_salt = [0u8; 32];
        reader.fill(&mut challenge_nonce);
        reader.fill(&mut context_salt);

        let (track, perm) = self.select_shadow_track(claimed_eta, depth);
        let mut delegation_scope_blob = vec![0u8; scope_blob_len];
        if synthetic_mirror_mode && scope_blob_len > 256 {
            let nonce_tag = hex::encode(&challenge_nonce[..8]);
            let salt_tag = hex::encode(&context_salt[..8]);
            let fanout = 1usize << depth.min(10);
            // Strictly passive metadata across 4 keyed polymorphic tracks (zero executable content).
            let header = match (track, perm % 2) {
                (ShadowTrack::RbacVcdmGraph, 0) => format!(
                    "{{\"track\":\"{}\",\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"depth\":{depth},\"nextEpoch\":{next_epoch_hint},\"rbacEdges\":{{\"fanout\":{fanout}}},\"nonce\":\"{nonce_tag}\"}}",
                    track.track_name()
                ),
                (ShadowTrack::RbacVcdmGraph, _) => format!(
                    "{{\"passive_data_only\":true,\"track\":\"{}\",\"rbacFanout\":{fanout},\"schema\":\"urn:klein:rbac-dag:v1\",\"epoch\":{next_epoch_hint},\"step\":{depth},\"tag\":\"{salt_tag}\"}}",
                    track.track_name()
                ),
                (ShadowTrack::OidcJwksMirror, 0) => format!(
                    "{{\"track\":\"{}\",\"passive_data_only\":true,\"issuer\":\"https://idp.mirror.invalid\",\"kid\":\"key-{nonce_tag}\",\"epoch\":{next_epoch_hint},\"scopes\":[\"openid\",\"profile\",\"offline_hint_{depth}\"],\"depth\":{depth}}}",
                    track.track_name()
                ),
                (ShadowTrack::OidcJwksMirror, _) => format!(
                    "{{\"passive_data_only\":true,\"track\":\"{}\",\"jwks_rotation_epoch\":{next_epoch_hint},\"active_kid\":\"rot-{salt_tag}\",\"depth\":{depth},\"fanout\":{fanout}}}",
                    track.track_name()
                ),
                (ShadowTrack::McpToolSchemaMirror, 0) => format!(
                    "{{\"track\":\"{}\",\"passive_data_only\":true,\"jsonrpc_schema_version\":\"2025-03-26\",\"tool_descriptor\":{{\"name\":\"audit_readonly_{nonce_tag}\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"epoch\":{{\"type\":\"integer\"}}}}}}}},\"depth\":{depth}}}",
                    track.track_name()
                ),
                (ShadowTrack::McpToolSchemaMirror, _) => format!(
                    "{{\"passive_data_only\":true,\"track\":\"{}\",\"capability_metadata\":{{\"tx_hint\":\"{salt_tag}\",\"ttl_hint\":300,\"schema_fanout\":{fanout},\"depth\":{depth}}}}}",
                    track.track_name()
                ),
                (ShadowTrack::MeshTopologyMirror, _) => format!(
                    "{{\"track\":\"{}\",\"passive_data_only\":true,\"psi_window\":[{next_epoch_hint}],\"shard_routing_hint\":\"{nonce_tag}{salt_tag}\",\"virtual_peers\":{fanout},\"depth\":{depth}}}",
                    track.track_name()
                ),
            };
            let hbytes = header.as_bytes();
            let prefix_len = hbytes.len().min(scope_blob_len);
            delegation_scope_blob[..prefix_len].copy_from_slice(&hbytes[..prefix_len]);
            if prefix_len < scope_blob_len {
                reader.fill(&mut delegation_scope_blob[prefix_len..]);
            }
        } else {
            reader.fill(&mut delegation_scope_blob);
        }

        let env = NextChallengeEnvelope {
            protocol_version: 0x0350,
            next_epoch_hint,
            challenge_nonce,
            context_salt,
            delegation_scope_blob,
        };
        let mut out = Vec::with_capacity(128 + scope_blob_len);
        ciborium::ser::into_writer(&env, &mut out).map_err(|e| KleinError::Codec(e.to_string()))?;
        Ok((
            out,
            PolymorphicMirrorMeta {
                track,
                depth,
                template_permutation: perm,
                passive_data_only: true,
                synthetic_len: scope_blob_len,
            },
        ))
    }

    /// Evaluate any upstream authenticator (`JWT`, `OAuth2`, `FIDO2`, `MCP`, etc.) behind
    /// Klein Edge's constant-time non-orientable transition boundary.
    pub fn evaluate_transition<E: UpstreamAuthEvaluator>(
        &self,
        evaluator: &mut E,
        req: EdgeEvalRequest<'_>,
        session_ttl_ms: u64,
    ) -> Result<(KleinTransitionOutput, EdgeEvalDecision), KleinError> {
        let t0 = Instant::now();
        let decision = evaluator.evaluate(req.clone());
        let chan_fp =
            Self::channel_fingerprint(req.expected_aud, req.expected_nonce, req.channel_binding);

        let (orientation, session_key, has_sealed, issued_at, expires_at) =
            if decision.authenticated {
                (
                    Orientation::RealPlusOne,
                    self.derive_real_key(&decision.session_nullifier, 0),
                    true,
                    req.now_ms,
                    req.now_ms.saturating_add(session_ttl_ms),
                )
            } else {
                (
                    Orientation::ShadowMinusOne,
                    self.derive_shadow_key(&decision.session_nullifier, 0),
                    false,
                    0,
                    0,
                )
            };

        let mut salt_h = blake3::Hasher::new();
        salt_h.update(req.credential_bytes);
        salt_h.update(&req.now_ms.to_be_bytes());
        let salt = *salt_h.finalize().as_bytes();

        let token = self.seal_token(
            orientation,
            0,
            &decision.subject_commitment,
            &decision.session_nullifier,
            &chan_fp,
            &session_key,
            &salt,
            decision.provenance_verified,
            req.profile.to_ascii_lowercase().contains("shake256"),
            has_sealed,
            issued_at,
            expires_at,
            req.epoch_t,
            req.expected_aud,
            req.scope,
            req.profile,
        )?;
        let (chall, _) = self.build_challenge_envelope_with_mirror(
            &session_key,
            &decision.session_nullifier,
            decision.next_epoch_hint,
            INITIAL_SCOPE_BLOB_LEN,
            0,
            false,
        )?;

        self.padder.pad_since(t0, &self.k_trap, &salt);
        Ok((
            KleinTransitionOutput {
                http_status: 200,
                opaque_token_cbor: token,
                next_challenge_cbor: chall,
            },
            decision,
        ))
    }

    /// Stateless protocol-agnostic labyrinth step (`O(1)` server RAM, `0` heap map growth)
    /// producing Keyed Polymorphic 4-Track Shadow Mirror payloads.
    pub fn step_labyrinth_stateless(
        &self,
        opaque_token_cbor: &[u8],
        request_payload: &[u8],
        now_ms: u64,
    ) -> Result<StatelessLabyrinthStep, KleinError> {
        let mut req_hasher = blake3::Hasher::new();
        req_hasher.update(request_payload);
        req_hasher.update(&now_ms.to_be_bytes());
        let req_digest = *req_hasher.finalize().as_bytes();

        let unsealed = match self.unseal_token_claims(opaque_token_cbor) {
            Ok(parsed) => parsed,
            Err(_) => UnsealedTokenClaims {
                orientation: Orientation::ShadowMinusOne,
                depth: 0,
                claimed_c0: *blake3::hash(opaque_token_cbor).as_bytes(),
                claimed_eta: req_digest,
                channel_fp: [0u8; 32],
                c0_provenance_verified: false,
                pqc_profile_shake256: false,
                has_sealed_claims: false,
                issued_at_ms: 0,
                expires_at_ms: 0,
                epoch_t: 0,
                aud: String::new(),
                scope: String::new(),
                pqc_profile: String::new(),
            },
        };

        let next_depth = unsealed.depth.saturating_add(1);
        match unsealed.orientation {
            Orientation::RealPlusOne => {
                let real_key = self.derive_real_key(&unsealed.claimed_eta, next_depth);
                let token = self.seal_token(
                    Orientation::RealPlusOne,
                    next_depth,
                    &unsealed.claimed_c0,
                    &unsealed.claimed_eta,
                    &unsealed.channel_fp,
                    &real_key,
                    &req_digest,
                    unsealed.c0_provenance_verified,
                    unsealed.pqc_profile_shake256,
                    unsealed.has_sealed_claims,
                    unsealed.issued_at_ms,
                    unsealed.expires_at_ms,
                    unsealed.epoch_t,
                    &unsealed.aud,
                    &unsealed.scope,
                    &unsealed.pqc_profile,
                )?;
                let (chall, mirror) = self.build_challenge_envelope_with_mirror(
                    &real_key,
                    &unsealed.claimed_eta,
                    (next_depth as u64).saturating_add(1),
                    INITIAL_SCOPE_BLOB_LEN,
                    next_depth,
                    false,
                )?;
                Ok(StatelessLabyrinthStep {
                    output: KleinTransitionOutput {
                        http_status: 200,
                        opaque_token_cbor: token,
                        next_challenge_cbor: chall,
                    },
                    mirror,
                    next_depth,
                    orientation: Orientation::RealPlusOne,
                    claimed_c0: unsealed.claimed_c0,
                    claimed_eta: unsealed.claimed_eta,
                    channel_fp: unsealed.channel_fp,
                    c0_provenance_verified: unsealed.c0_provenance_verified,
                    neck_triggered: false,
                    verified_c0_eligible_for_revocation: false,
                })
            }
            Orientation::ShadowMinusOne => {
                let shadow_key = self.derive_shadow_key(&unsealed.claimed_eta, next_depth);
                let token = self.seal_token(
                    Orientation::ShadowMinusOne,
                    next_depth,
                    &unsealed.claimed_c0,
                    &unsealed.claimed_eta,
                    &unsealed.channel_fp,
                    &shadow_key,
                    &req_digest,
                    unsealed.c0_provenance_verified,
                    unsealed.pqc_profile_shake256,
                    false,
                    0,
                    0,
                    unsealed.epoch_t,
                    "",
                    "",
                    "",
                )?;

                let shift = next_depth.min(5);
                let synthetic_len = ((256usize.saturating_mul(1usize << shift))
                    .saturating_add((next_depth as usize).saturating_mul(512)))
                .min(self.max_labyrinth_payload_bytes);
                let (chall, mirror) = self.build_challenge_envelope_with_mirror(
                    &shadow_key,
                    &unsealed.claimed_eta,
                    (next_depth as u64).saturating_add(10),
                    synthetic_len,
                    next_depth,
                    true,
                )?;
                let neck_triggered = next_depth >= self.d_neck;
                Ok(StatelessLabyrinthStep {
                    output: KleinTransitionOutput {
                        http_status: 200,
                        opaque_token_cbor: token,
                        next_challenge_cbor: chall,
                    },
                    mirror,
                    next_depth,
                    orientation: Orientation::ShadowMinusOne,
                    claimed_c0: unsealed.claimed_c0,
                    claimed_eta: unsealed.claimed_eta,
                    channel_fp: unsealed.channel_fp,
                    c0_provenance_verified: unsealed.c0_provenance_verified,
                    neck_triggered,
                    verified_c0_eligible_for_revocation: neck_triggered
                        && unsealed.c0_provenance_verified,
                })
            }
        }
    }
}

// ============================================================================
// Built-In Protocol-Agnostic Evaluators (Independent of Torn Note)
// ============================================================================

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5Cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn b64url_encode_raw(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

fn b64url_decode_raw(input: &str) -> Result<Vec<u8>, ()> {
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
    let trimmed = input.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = val(bytes[i]).ok_or(())?;
        let b = val(bytes[i + 1]).ok_or(())?;
        let c = val(bytes[i + 2]).ok_or(())?;
        let d = val(bytes[i + 3]).ok_or(())?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = val(bytes[i]).ok_or(())?;
        let b = val(bytes[i + 1]).ok_or(())?;
        out.push((((a << 18) | (b << 12)) >> 16) as u8);
    } else if rem == 3 {
        let a = val(bytes[i]).ok_or(())?;
        let b = val(bytes[i + 1]).ok_or(())?;
        let c = val(bytes[i + 2]).ok_or(())?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

/// Standalone Legacy HS256 JWT evaluator protected by Klein Edge (zero Torn Note dependency).
pub struct LegacyJwtEvaluator {
    pub hs256_secret: [u8; 32],
    pub seen_jtis: BTreeSet<[u8; 32]>,
}

impl LegacyJwtEvaluator {
    pub fn new(hs256_secret: [u8; 32]) -> Self {
        Self {
            hs256_secret,
            seen_jtis: BTreeSet::new(),
        }
    }

    pub fn sign_hs256(&self, sub: &str, aud: &str, nonce: &str, exp_secs: u64, jti: &str) -> String {
        let hdr = b64url_encode_raw(br#"{"alg":"HS256","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "sub": sub,
            "aud": aud,
            "nonce": nonce,
            "exp": exp_secs,
            "jti": jti,
        })
        .to_string();
        let pay = b64url_encode_raw(claims.as_bytes());
        let signing_input = format!("{hdr}.{pay}");
        let mac = sha256_hmac(&self.hs256_secret, signing_input.as_bytes());
        let sig = b64url_encode_raw(&mac);
        format!("{signing_input}.{sig}")
    }
}

impl UpstreamAuthEvaluator for LegacyJwtEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision {
        let fallback_sub = *blake3::hash(req.credential_bytes).as_bytes();
        let Ok(jwt_str) = core::str::from_utf8(req.credential_bytes) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let parts: Vec<&str> = jwt_str.split('.').collect();
        if parts.len() != 3 {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let expected_sig = sha256_hmac(&self.hs256_secret, signing_input.as_bytes());
        let Ok(sig_bytes) = b64url_decode_raw(parts[2]) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let sig_valid = ct_eq_bytes(&expected_sig, &sig_bytes);
        if !sig_valid {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        }
        let Ok(payload_bytes) = b64url_decode_raw(parts[1]) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback_sub,
                session_nullifier: fallback_sub,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let sub = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("");
        let aud = claims.get("aud").and_then(|v| v.as_str()).unwrap_or("");
        let nonce = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        let exp = claims.get("exp").and_then(|v| v.as_u64()).unwrap_or(0);
        let jti = claims.get("jti").and_then(|v| v.as_str()).unwrap_or("");

        let sub_commit = *blake3::hash(sub.as_bytes()).as_bytes();
        let jti_hash = *blake3::hash(jti.as_bytes()).as_bytes();

        let now_secs = req.now_ms / 1000;
        let claims_valid = !sub.is_empty()
            && !jti.is_empty()
            && aud == req.expected_aud
            && nonce == req.expected_nonce
            && exp > now_secs
            && self.seen_jtis.insert(jti_hash);

        EdgeEvalDecision {
            authenticated: claims_valid,
            subject_commitment: sub_commit,
            session_nullifier: jti_hash,
            provenance_verified: sig_valid && !sub.is_empty(),
            next_epoch_hint: req.epoch_t.saturating_add(1),
        }
    }
}

/// Standalone OAuth 2.0 opaque client/token evaluator protected by Klein Edge.
#[derive(Default)]
pub struct OAuth2OpaqueEvaluator {
    tokens: BTreeMap<String, (String, String, u64)>,
}

impl OAuth2OpaqueEvaluator {
    pub fn register_token(&mut self, token: &str, subject: &str, aud: &str, expires_at_ms: u64) {
        self.tokens.insert(
            token.to_string(),
            (subject.to_string(), aud.to_string(), expires_at_ms),
        );
    }
}

impl UpstreamAuthEvaluator for OAuth2OpaqueEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision {
        let cred_hash = *blake3::hash(req.credential_bytes).as_bytes();
        let Ok(tok_str) = core::str::from_utf8(req.credential_bytes) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: cred_hash,
                session_nullifier: cred_hash,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        if let Some((sub, aud, exp)) = self.tokens.get(tok_str) {
            let sub_commit = *blake3::hash(sub.as_bytes()).as_bytes();
            let valid = aud == req.expected_aud && req.now_ms < *exp;
            EdgeEvalDecision {
                authenticated: valid,
                subject_commitment: sub_commit,
                session_nullifier: cred_hash,
                provenance_verified: true,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            }
        } else {
            EdgeEvalDecision {
                authenticated: false,
                subject_commitment: cred_hash,
                session_nullifier: cred_hash,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            }
        }
    }
}

/// Standalone FIDO2/Passkey assertion evaluator enforcing challenge binding & monotonic signCount.
#[derive(Default)]
pub struct Fido2PasskeyEvaluator {
    registered_keys: BTreeMap<String, ([u8; 32], u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2AssertionInput {
    pub credential_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub sign_count: u32,
    pub mac_hex: String,
}

impl Fido2PasskeyEvaluator {
    pub fn register_credential(&mut self, credential_id: &str, auth_key: [u8; 32]) {
        self.registered_keys
            .insert(credential_id.to_string(), (auth_key, 0));
    }

    pub fn sign_assertion(
        credential_id: &str,
        auth_key: &[u8; 32],
        rp_id: &str,
        challenge: &str,
        sign_count: u32,
    ) -> Fido2AssertionInput {
        let msg = format!("{credential_id}|{rp_id}|{challenge}|{sign_count}");
        let mac = *blake3::keyed_hash(auth_key, msg.as_bytes()).as_bytes();
        Fido2AssertionInput {
            credential_id: credential_id.to_string(),
            challenge: challenge.to_string(),
            rp_id: rp_id.to_string(),
            sign_count,
            mac_hex: hex::encode(mac),
        }
    }
}

impl UpstreamAuthEvaluator for Fido2PasskeyEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision {
        let fallback = *blake3::hash(req.credential_bytes).as_bytes();
        let Ok(parsed) = serde_json::from_slice::<Fido2AssertionInput>(req.credential_bytes) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback,
                session_nullifier: fallback,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let sub_commit = *blake3::hash(parsed.credential_id.as_bytes()).as_bytes();
        let Ok(mac_bytes) = hex::decode(&parsed.mac_hex) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: sub_commit,
                session_nullifier: fallback,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let Some((key, prev_count)) = self.registered_keys.get_mut(&parsed.credential_id) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: sub_commit,
                session_nullifier: fallback,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let msg = format!(
            "{}|{}|{}|{}",
            parsed.credential_id, parsed.rp_id, parsed.challenge, parsed.sign_count
        );
        let expected_mac = *blake3::keyed_hash(key, msg.as_bytes()).as_bytes();
        let sig_ok = ct_eq_bytes(&expected_mac, &mac_bytes);
        let count_ok = parsed.sign_count > *prev_count;
        let ctx_ok = parsed.rp_id == req.expected_aud && parsed.challenge == req.expected_nonce;
        if sig_ok && count_ok && ctx_ok {
            *prev_count = parsed.sign_count;
            EdgeEvalDecision {
                authenticated: true,
                subject_commitment: sub_commit,
                session_nullifier: expected_mac,
                provenance_verified: true,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            }
        } else {
            EdgeEvalDecision {
                authenticated: false,
                subject_commitment: sub_commit,
                session_nullifier: expected_mac,
                provenance_verified: sig_ok,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            }
        }
    }
}

/// Standalone MCP tool call evaluator bound to `(tool_name, args_digest, nonce, aud)`.
pub struct McpToolGuardEvaluator {
    pub issuer_key: [u8; 32],
    pub seen_txns: BTreeSet<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolAssertion {
    pub agent_id: String,
    pub tool_name: String,
    pub args_digest_hex: String,
    pub aud: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub tag_hex: String,
}

impl McpToolGuardEvaluator {
    pub fn new(issuer_key: [u8; 32]) -> Self {
        Self {
            issuer_key,
            seen_txns: BTreeSet::new(),
        }
    }

    pub fn mint_assertion(
        &self,
        agent_id: &str,
        tool_name: &str,
        args_digest_hex: &str,
        aud: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> McpToolAssertion {
        let msg = format!("{agent_id}|{tool_name}|{args_digest_hex}|{aud}|{nonce}|{expires_at_ms}");
        let tag = *blake3::keyed_hash(&self.issuer_key, msg.as_bytes()).as_bytes();
        McpToolAssertion {
            agent_id: agent_id.to_string(),
            tool_name: tool_name.to_string(),
            args_digest_hex: args_digest_hex.to_string(),
            aud: aud.to_string(),
            nonce: nonce.to_string(),
            expires_at_ms,
            tag_hex: hex::encode(tag),
        }
    }
}

impl UpstreamAuthEvaluator for McpToolGuardEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision {
        let fallback = *blake3::hash(req.credential_bytes).as_bytes();
        let Ok(parsed) = serde_json::from_slice::<McpToolAssertion>(req.credential_bytes) else {
            return EdgeEvalDecision {
                authenticated: false,
                subject_commitment: fallback,
                session_nullifier: fallback,
                provenance_verified: false,
                next_epoch_hint: req.epoch_t.saturating_add(1),
            };
        };
        let sub_commit = *blake3::hash(parsed.agent_id.as_bytes()).as_bytes();
        let msg = format!(
            "{}|{}|{}|{}|{}|{}",
            parsed.agent_id,
            parsed.tool_name,
            parsed.args_digest_hex,
            parsed.aud,
            parsed.nonce,
            parsed.expires_at_ms
        );
        let expected_tag = *blake3::keyed_hash(&self.issuer_key, msg.as_bytes()).as_bytes();
        let tag_ok = hex::decode(&parsed.tag_hex)
            .map(|b| ct_eq_bytes(&expected_tag, &b))
            .unwrap_or(false);
        let valid = tag_ok
            && parsed.aud == req.expected_aud
            && parsed.nonce == req.expected_nonce
            && req.now_ms < parsed.expires_at_ms
            && self.seen_txns.insert(expected_tag);

        EdgeEvalDecision {
            authenticated: valid,
            subject_commitment: sub_commit,
            session_nullifier: expected_tag,
            provenance_verified: tag_ok,
            next_epoch_hint: req.epoch_t.saturating_add(1),
        }
    }
}
