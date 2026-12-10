use core::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::{AddressBlindLeafContext, SurgicalDecoyTable};
use torn_note_trust_log::policy::{KleinTrapTelemetry, TrustLogEvent};
use torn_note_trust_log::service::{AppendedEntry, TrustLog};
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
};

use crate::cose_vcdm::{
    verify_and_spend_vp_channel_bound, EpochCheck, RevocationView,
};
use crate::models::AuthorizationVpPayload;
use coset::{CoseSign1, TaggedCborSerializable};

const KLEIN_NONCE_DOMAIN: &[u8] = b"TORN-KLEIN/nonce/v1\0";
const KLEIN_STREAM_DOMAIN: &[u8] = b"TORN-KLEIN/stream/v1\0";
const KLEIN_MAC_DOMAIN: &[u8] = b"TORN-KLEIN/mac/v1\0";
const KLEIN_SHADOW_DOMAIN: &[u8] = b"TORN-KLEIN/shadow/v1\0";
const KLEIN_REAL_DOMAIN: &[u8] = b"TORN-KLEIN/real/v1\0";
const KLEIN_CHAN_FP_DOMAIN: &[u8] = b"TORN-KLEIN/chan-fp/v1\0";
const KLEIN_SCOPE_DOMAIN: &[u8] = b"TORN-KLEIN/scope/v1\0";
const KLEIN_JITTER_DOMAIN: &[u8] = b"TORN-KLEIN/jitter/v1\0";

pub const KLEIN_PLAINTEXT_LEN: usize = 128;
pub const INITIAL_SCOPE_BLOB_LEN: usize = 256;
pub const DEFAULT_D_NECK: u32 = 4;
pub const DEFAULT_MAX_LABYRINTH_BYTES: usize = 262_144;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    /// Authenticated +1 manifold (valid STARK, channel binding, window, and consumed nullifier).
    RealPlusOne,
    /// Twisted -1 shadow manifold (indistinguishable labyrinth absorbing probing adversaries).
    ShadowMinusOne,
}

impl Orientation {
    fn to_byte(self) -> u8 {
        match self {
            Orientation::RealPlusOne => 0x01,
            Orientation::ShadowMinusOne => 0xFF,
        }
    }

    fn from_byte(b: u8) -> Self {
        if b == 0x01 {
            Orientation::RealPlusOne
        } else {
            Orientation::ShadowMinusOne
        }
    }
}

/// Fixed-size authenticated CBOR session token (`16B nonce + 128B ciphertext + 32B BLAKE3 MAC`).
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
/// Contains NO rejection flag, NO error enum, and NO visible orientation marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KleinTransitionOutput {
    pub http_status: u16,
    #[serde(serialize_with = "fixed_bytes_serde::ser_vec", deserialize_with = "fixed_bytes_serde::de_vec")]
    pub opaque_token_cbor: Vec<u8>,
    #[serde(serialize_with = "fixed_bytes_serde::ser_vec", deserialize_with = "fixed_bytes_serde::de_vec")]
    pub next_challenge_cbor: Vec<u8>,
}

/// Output of `advance_shadow_session` (the Labyrinth / Neck step).
#[derive(Debug, Clone)]
pub struct LabyrinthStepResponse {
    pub output: KleinTransitionOutput,
    pub neck_triggered: bool,
    pub telemetry_appended: Option<AppendedEntry>,
    pub telemetry_record: Option<KleinTrapTelemetry>,
}

pub struct SurgicalDecoyCheck<'a> {
    pub decoy_table: &'a SurgicalDecoyTable,
    pub leaf_ctx: &'a AddressBlindLeafContext,
    pub expected_route_scope: &'a str,
    pub window: &'a EpochWindow,
}

pub struct KleinExpectedContext<'a> {
    pub expected_nonce: &'a str,
    pub expected_aud: &'a str,
    pub expected_channel_binding: &'a [u8; 32],
    pub base_action_digest: &'a [u8; 32],
    pub base_nullifier: &'a [u8; 32],
    pub epoch_check: Option<EpochCheck<'a>>,
    pub trusted_root_pk: &'a [u8; 32],
    pub trusted_log_pk: &'a [u8; 32],
    pub trusted_log_origin: &'a str,
    pub witness_policy: &'a WitnessPolicy,
    pub revocation_view: &'a RevocationView,
    pub now_ms: u64,
    pub surgical_decoy: Option<SurgicalDecoyCheck<'a>>,
}

pub struct KleinNeckSink<'a, 'w> {
    pub trust_log: &'a mut TrustLog,
    pub witnesses: &'a mut [&'w mut Witness],
    pub revocation_filter: &'a mut RevocationDeltaFilter,
}

/// Calibrated constant-time padder eliminating fast-fail timing oracles on `sigma = -1` transitions.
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

    /// Fixed nanosecond budget calibrated to `target_floor_ns` with deterministic `jitter_span_ns`.
    pub fn with_budget_ns(target_floor_ns: u64, jitter_span_ns: u64) -> Self {
        Self {
            enabled: true,
            target_floor_ns,
            jitter_span_ns,
        }
    }

    /// Dynamically calibrate to the host CPU's real full `verify_and_spend_vp_channel_bound`
    /// pipeline latency (`Plonky3` + `COSE_Sign1` + RFC 9942 receipt + `NullifierRegistry` commit,
    /// `p95 * 1.15` margin) so `sigma = +1` and `sigma = -1` timing distributions overlap tightly.
    pub fn calibrated() -> Self {
        use crate::cose_vcdm::{
            issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc, SpendProofV2,
        };
        use crate::models::{
            aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
            BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
            TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
        };
        use torn_note_nullifier_registry::epoch::EpochWindow;
        use torn_note_trust_log::policy::{BatchManifest, DelegationCert};
        use torn_note_trust_log::witness::WitnessPolicy;

        let cal_origin = "torn-note.cal/padder";
        let now_ms = 1_780_000_000_000u64;
        let root_sk = SigningKey::from_bytes(&[0xC1u8; 32]);
        let root_pk = root_sk.verifying_key().to_bytes();
        let log_sk = SigningKey::from_bytes(&[0xC2u8; 32]);
        let log_pk = log_sk.verifying_key().to_bytes();
        let del_sk = SigningKey::from_bytes(&[0xC3u8; 32]);
        let holder_sk = SigningKey::from_bytes(&[0xC4u8; 32]);

        let mut witnesses: Vec<Witness> = [0xD1u8, 0xD2, 0xD3, 0xD4]
            .iter()
            .enumerate()
            .map(|(i, &s)| {
                let mut w = Witness::new(format!("cal-w{i}"), SigningKey::from_bytes(&[s; 32]));
                w.register_log(cal_origin, log_pk);
                w
            })
            .collect();
        let policy = WitnessPolicy {
            witnesses: witnesses.iter().map(Witness::info).collect(),
            quorum_k: 3,
            max_byzantine_f: 1,
            max_checkpoint_age_ms: 120_000,
        };
        let mut log = TrustLog::new(cal_origin, log_sk, root_pk, policy.clone()).expect("cal log");

        let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(500 + i as u32));
        let aud = "https://cal.example";
        let cb = [0x33u8; 32];
        let action = [0x44u8; 32];
        let aud_dig = aud_context_digest(aud);
        let (c0, _) = derive_channel_nullifier_bytes(
            &s0,
            1,
            1,
            365,
            8,
            &aud_dig,
            &nonce_context_digest("cal-0"),
            &cb,
        );
        let cert = DelegationCert::sign(
            &root_sk,
            "cal-del",
            del_sk.verifying_key().to_bytes(),
            16,
            4,
            "cal:scope",
            now_ms + 3_600_000,
            1,
        );
        let batch = BatchManifest::sign(&del_sk, "cal-del", "cal-batch", 0, 8, c0);
        let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
        let de = log
            .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
            .expect("cal del");
        let be = log
            .append_with_witnesses(TrustLogEvent::Batch(batch.clone()), &mut wrefs, now_ms + 1)
            .expect("cal batch");
        let dr = log.receipt_for_index(de.leaf_index).expect("cal receipt");
        drop(wrefs);

        let del_vc = issue_delegation_vc(
            &root_sk,
            now_ms,
            now_ms + 3_600_000,
            DelegationSubjectClaims {
                cert_id: "cal-cert".into(),
                delegate_id: cert.delegate_id,
                delegate_pk: cert.delegate_pk,
                max_note_count: 16,
                max_batches: 4,
                scope: cert.asset_scope,
                revocation_epoch: 1,
            },
            vec![TransparencyLogEvidence {
                kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
                origin: cal_origin.into(),
                receipt_cbor: dr,
                statement_bytes: de.statement_bytes,
            }],
        )
        .expect("cal del_vc");
        let batch_vc = issue_batch_manifest_vc(
            &del_sk,
            now_ms,
            now_ms + 3_600_000,
            BatchManifestSubjectClaims {
                batch_id: "cal-batch".into(),
                batch_seq: 0,
                merkle_root: c0,
                note_count: 8,
                delegation_cert_id: "cal-cert".into(),
                delegate_id: "cal-del".into(),
            },
            vec![TransparencyLogEvidence {
                kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
                origin: cal_origin.into(),
                receipt_cbor: be.receipt_cbor,
                statement_bytes: be.statement_bytes,
            }],
        )
        .expect("cal batch_vc");

        let rev_view = RevocationView::from_trust_log(&log, 1).expect("cal rev");
        let win = EpochWindow {
            active_epoch: 1,
            delta: 1,
        };
        let mut reg = NullifierRegistry::new(
            "cal-reg",
            vec![
                SigningKey::from_bytes(&[0xE1u8; 32]),
                SigningKey::from_bytes(&[0xE2u8; 32]),
            ],
        )
        .expect("cal reg");

        let mut samples_ns = Vec::with_capacity(6);
        for i in 0..6u32 {
            let n_str = format!("cal-n-{i}");
            let n_dig = nonce_context_digest(&n_str);
            let (_, eta_i) =
                derive_channel_nullifier_bytes(&s0, 1, (i % 8) + 1, 365, 8, &aud_dig, &n_dig, &cb);
            let proof: RatchetSpendProof = prove_ratchet_spend(
                &RatchetWitness {
                    s0,
                    note_j: (i % 8) + 1,
                },
                &RatchetPublicStatement {
                    c0,
                    epoch_t: 1,
                    t_max: 365,
                    max_k: 8,
                    aud_digest: aud_dig,
                    nonce_digest: n_dig,
                    channel_binding: cb,
                    nullifier: eta_i,
                },
                OuterHash::Blake3,
            )
            .expect("cal proof");
            let mut spend_cbor = Vec::new();
            let _ = ciborium::ser::into_writer(
                &SpendProofV2::Plonky3Ratchet {
                    proof,
                    epoch_t: 1,
                    t_max: 365,
                    max_k: 8,
                },
                &mut spend_cbor,
            );
            let vp = issue_channel_bound_vp(
                &holder_sk,
                &n_str,
                aud,
                cb,
                del_vc.clone(),
                batch_vc.clone(),
                InnerTornNoteProof {
                    tx_digest: derive_channel_bound_tx_digest(&action, aud, &n_str, &cb),
                    batch_id: "cal-batch".into(),
                    note_index: 1,
                    merkle_proof: vec![],
                    nullifier: eta_i,
                    spend_proof: spend_cbor,
                },
            )
            .expect("cal vp");
            let t0 = Instant::now();
            let _ = verify_and_spend_vp_channel_bound(
                &vp,
                &n_str,
                aud,
                &cb,
                &action,
                &eta_i,
                Some((1, &win, None)),
                &root_pk,
                &log_pk,
                cal_origin,
                &policy,
                &rev_view,
                &mut reg,
                now_ms + 5,
            );
            if i > 0 {
                // Skip warmup sample 0
                samples_ns.push(t0.elapsed().as_nanos() as u64);
            }
        }
        samples_ns.sort_unstable();
        let p95 = samples_ns[samples_ns.len() - 1];
        let target_floor_ns = p95.saturating_mul(130) / 100;
        let jitter_span_ns = (target_floor_ns / 12).max(100_000);
        Self {
            enabled: true,
            target_floor_ns,
            jitter_span_ns,
        }
    }

    fn pad_until(&self, start: Instant, k_trap: &[u8; 32], entropy: &[u8; 32]) {
        if !self.enabled {
            return;
        }
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_JITTER_DOMAIN);
        h.update(k_trap);
        h.update(entropy);
        let digest = *h.finalize().as_bytes();
        let jit_raw = u64::from_le_bytes(digest[0..8].try_into().unwrap());
        let jitter = if self.jitter_span_ns > 0 {
            jit_raw % self.jitter_span_ns
        } else {
            0
        };
        let deadline = Duration::from_nanos(self.target_floor_ns.saturating_add(jitter));

        let mut acc = digest;
        while start.elapsed() < deadline {
            let mut step = blake3::Hasher::new();
            step.update(&acc);
            acc = *step.finalize().as_bytes();
            compiler_fence(Ordering::SeqCst);
        }
        let _ = acc;
    }
}

/// Non-orientable Klein Bottle verification state machine (`v0.3.5`).
/// Holds ONLY fixed-size server configuration (`O(1)` memory) with zero per-client state.
pub struct KleinBottleStateMachine {
    k_trap: [u8; 32],
    reporter_key: SigningKey,
    d_neck: u32,
    max_labyrinth_payload_bytes: usize,
    padder: ConstantTimeTwistPadder,
}

impl KleinBottleStateMachine {
    pub fn new(k_trap: [u8; 32], reporter_key: SigningKey, padder: ConstantTimeTwistPadder) -> Self {
        Self {
            k_trap,
            reporter_key,
            d_neck: DEFAULT_D_NECK,
            max_labyrinth_payload_bytes: DEFAULT_MAX_LABYRINTH_BYTES,
            padder,
        }
    }

    pub fn with_neck_threshold(mut self, d_neck: u32) -> Self {
        self.d_neck = d_neck.max(1);
        self
    }

    pub fn d_neck(&self) -> u32 {
        self.d_neck
    }

    pub fn reporter_pk(&self) -> [u8; 32] {
        self.reporter_key.verifying_key().to_bytes()
    }

    fn channel_fingerprint(aud: &str, nonce: &str, cb: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_CHAN_FP_DOMAIN);
        h.update(&(aud.len() as u32).to_be_bytes());
        h.update(aud.as_bytes());
        h.update(&(nonce.len() as u32).to_be_bytes());
        h.update(nonce.as_bytes());
        h.update(cb);
        *h.finalize().as_bytes()
    }

    fn derive_shadow_key(&self, claimed_eta: &[u8; 32], depth: u32) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_SHADOW_DOMAIN);
        h.update(&self.k_trap);
        h.update(claimed_eta);
        h.update(&depth.to_be_bytes());
        *h.finalize().as_bytes()
    }

    fn derive_real_key(&self, real_eta: &[u8; 32], depth: u32) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(KLEIN_REAL_DOMAIN);
        h.update(&self.k_trap);
        h.update(real_eta);
        h.update(&depth.to_be_bytes());
        *h.finalize().as_bytes()
    }

    fn seal_token(
        &self,
        orientation: Orientation,
        depth: u32,
        claimed_c0: &[u8; 32],
        claimed_eta: &[u8; 32],
        channel_fp: &[u8; 32],
        session_key: &[u8; 32],
        entropy_salt: &[u8; 32],
    ) -> Result<Vec<u8>, KleinError> {
        let mut nh = blake3::Hasher::new();
        nh.update(KLEIN_NONCE_DOMAIN);
        nh.update(&self.k_trap);
        nh.update(claimed_eta);
        nh.update(&depth.to_be_bytes());
        nh.update(entropy_salt);
        let nonce_full = *nh.finalize().as_bytes();
        let nonce: [u8; 16] = nonce_full[0..16].try_into().unwrap();

        let mut plaintext = [0u8; KLEIN_PLAINTEXT_LEN];
        plaintext[0] = orientation.to_byte();
        plaintext[1..5].copy_from_slice(&depth.to_be_bytes());
        plaintext[5..37].copy_from_slice(claimed_c0);
        plaintext[37..69].copy_from_slice(claimed_eta);
        plaintext[69..101].copy_from_slice(channel_fp);
        plaintext[101..128].copy_from_slice(&session_key[0..27]);

        let mut xof = blake3::Hasher::new();
        xof.update(KLEIN_STREAM_DOMAIN);
        xof.update(&self.k_trap);
        xof.update(&nonce);
        let mut keystream = [0u8; KLEIN_PLAINTEXT_LEN];
        xof.finalize_xof().fill(&mut keystream);

        let mut ciphertext = [0u8; KLEIN_PLAINTEXT_LEN];
        for i in 0..KLEIN_PLAINTEXT_LEN {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }

        let mut mh = blake3::Hasher::new();
        mh.update(KLEIN_MAC_DOMAIN);
        mh.update(&self.k_trap);
        mh.update(&nonce);
        mh.update(&ciphertext);
        let tag = *mh.finalize().as_bytes();

        let token = OpaqueSessionToken {
            nonce,
            ciphertext,
            tag,
        };
        let mut out = Vec::with_capacity(200);
        ciborium::ser::into_writer(&token, &mut out).map_err(|e| KleinError::Codec(e.to_string()))?;
        Ok(out)
    }

    fn unseal_token(
        &self,
        token_cbor: &[u8],
    ) -> Result<(Orientation, u32, [u8; 32], [u8; 32], [u8; 32]), KleinError> {
        let token: OpaqueSessionToken =
            ciborium::de::from_reader(token_cbor).map_err(|e| KleinError::Codec(e.to_string()))?;

        let mut mh = blake3::Hasher::new();
        mh.update(KLEIN_MAC_DOMAIN);
        mh.update(&self.k_trap);
        mh.update(&token.nonce);
        mh.update(&token.ciphertext);
        let expected_tag = *mh.finalize().as_bytes();

        // Constant-time MAC verification
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= token.tag[i] ^ expected_tag[i];
        }
        if diff != 0 {
            return Err(KleinError::InvalidTokenMac);
        }

        let mut xof = blake3::Hasher::new();
        xof.update(KLEIN_STREAM_DOMAIN);
        xof.update(&self.k_trap);
        xof.update(&token.nonce);
        let mut keystream = [0u8; KLEIN_PLAINTEXT_LEN];
        xof.finalize_xof().fill(&mut keystream);

        let mut plaintext = [0u8; KLEIN_PLAINTEXT_LEN];
        for i in 0..KLEIN_PLAINTEXT_LEN {
            plaintext[i] = token.ciphertext[i] ^ keystream[i];
        }

        let orientation = Orientation::from_byte(plaintext[0]);
        let depth = u32::from_be_bytes(plaintext[1..5].try_into().unwrap());
        let claimed_c0: [u8; 32] = plaintext[5..37].try_into().unwrap();
        let claimed_eta: [u8; 32] = plaintext[37..69].try_into().unwrap();
        let channel_fp: [u8; 32] = plaintext[69..101].try_into().unwrap();
        Ok((orientation, depth, claimed_c0, claimed_eta, channel_fp))
    }

    /// Server-side internal diagnostic helper (never serialized on external wire).
    pub fn inspect_orientation_internal(
        &self,
        token_cbor: &[u8],
    ) -> Result<(Orientation, u32, [u8; 32]), KleinError> {
        let (orientation, depth, claimed_c0, _, _) = self.unseal_token(token_cbor)?;
        Ok((orientation, depth, claimed_c0))
    }

    fn build_challenge_envelope(
        &self,
        session_key: &[u8; 32],
        next_epoch_hint: u64,
        scope_blob_len: usize,
        depth: u32,
        synthetic_vc_mode: bool,
    ) -> Result<Vec<u8>, KleinError> {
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

        let mut delegation_scope_blob = vec![0u8; scope_blob_len];
        if synthetic_vc_mode && scope_blob_len > 256 {
            // Plausible nested W3C VCDM 2.0 labyrinth header + expanding RBAC delegation graph
            let header = format!(
                "{{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"depth\":{depth},\"nextEpoch\":{next_epoch_hint},\"rbacEdges\":{{\"fanout\":{}}},\"nonce\":\"{}\"}}",
                1usize << depth.min(10),
                hex::encode(&challenge_nonce[..8])
            );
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
        Ok(out)
    }

    fn extract_claimed_claims_best_effort(vp_bytes: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut fallback_c0_h = blake3::Hasher::new();
        fallback_c0_h.update(b"TORN-KLEIN/fallback-c0\0");
        fallback_c0_h.update(vp_bytes);
        let fallback_c0 = *fallback_c0_h.finalize().as_bytes();

        let mut fallback_eta_h = blake3::Hasher::new();
        fallback_eta_h.update(b"TORN-KLEIN/fallback-eta\0");
        fallback_eta_h.update(vp_bytes);
        let fallback_eta = *fallback_eta_h.finalize().as_bytes();

        if let Ok(sign1) = CoseSign1::from_tagged_slice(vp_bytes) {
            if let Some(payload) = &sign1.payload {
                if let Ok(vp) = ciborium::de::from_reader::<AuthorizationVpPayload, _>(payload.as_slice()) {
                    let eta = vp.torn_note_authorization.nullifier;
                    let c0 = vp
                        .verifiable_credential
                        .get(1)
                        .and_then(|b| CoseSign1::from_tagged_slice(b).ok())
                        .and_then(|s| s.payload)
                        .and_then(|p| {
                            ciborium::de::from_reader::<crate::models::BatchManifestVcPayload, _>(p.as_slice()).ok()
                        })
                        .map(|m| m.credential_subject.merkle_root)
                        .unwrap_or(fallback_c0);
                    return (c0, eta);
                }
            }
        }
        (fallback_c0, fallback_eta)
    }

    /// **Total Transition Function (Zero `401/403` Oracle):**
    /// Maps EVERY possible input `vp_bytes` into a wire-indistinguishable `KleinTransitionOutput`.
    /// - Valid proof -> `sigma = +1`, commits nullifier in `registry`.
    /// - Any invalid/forged/replayed/mutated proof -> `sigma = -1`, ZERO writes to `registry`,
    ///   stateless shadow key encoded in token, and padded via `ConstantTimeTwistPadder`.
    pub fn transition(
        &self,
        vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
        registry: &mut NullifierRegistry,
    ) -> Result<KleinTransitionOutput, KleinError> {
        let t0 = Instant::now();
        let chan_fp = Self::channel_fingerprint(
            ctx.expected_aud,
            ctx.expected_nonce,
            ctx.expected_channel_binding,
        );
        let next_epoch_hint = ctx
            .epoch_check
            .as_ref()
            .map(|(ep, _, _)| ep.saturating_add(1))
            .unwrap_or(1);

        let (best_c0, best_eta) = Self::extract_claimed_claims_best_effort(vp_bytes);

        // Pre-mutation surgical decoy, address-blind scoping, and single-pass pre-expiry guard.
        // Zero `nullifier-registry` writes happen on decoyed, mis-scoped, or stale leaves.
        let blocked_pre_mutation = match &ctx.surgical_decoy {
            Some(sc) => {
                sc.decoy_table.is_decoyed(sc.leaf_ctx.leaf_addr, sc.leaf_ctx.epoch_t)
                    || !sc.leaf_ctx.verify_scope_and_ttl(
                        ctx.expected_aud,
                        sc.expected_route_scope,
                        sc.window,
                        sc.decoy_table.min_retained_epoch(),
                    )
                    || registry.is_nullifier_spent(&best_eta)
            }
            None => false,
        };

        let (orientation, claimed_c0, claimed_eta, session_key) = if blocked_pre_mutation {
            let shadow_key = self.derive_shadow_key(&best_eta, 0);
            (Orientation::ShadowMinusOne, best_c0, best_eta, shadow_key)
        } else {
            let verify_res = verify_and_spend_vp_channel_bound(
                vp_bytes,
                ctx.expected_nonce,
                ctx.expected_aud,
                ctx.expected_channel_binding,
                ctx.base_action_digest,
                ctx.base_nullifier,
                ctx.epoch_check,
                ctx.trusted_root_pk,
                ctx.trusted_log_pk,
                ctx.trusted_log_origin,
                ctx.witness_policy,
                ctx.revocation_view,
                registry,
                ctx.now_ms,
            );

            match verify_res {
                Ok((receipt, _summary)) => {
                    let real_key = self.derive_real_key(&receipt.eta, 0);
                    (Orientation::RealPlusOne, best_c0, receipt.eta, real_key)
                }
                Err(_) => {
                    let shadow_key = self.derive_shadow_key(&best_eta, 0);
                    (Orientation::ShadowMinusOne, best_c0, best_eta, shadow_key)
                }
            }
        };

        let mut vp_salt_h = blake3::Hasher::new();
        vp_salt_h.update(vp_bytes);
        vp_salt_h.update(&ctx.now_ms.to_be_bytes());
        let vp_salt = *vp_salt_h.finalize().as_bytes();

        let opaque_token_cbor = self.seal_token(
            orientation,
            0,
            &claimed_c0,
            &claimed_eta,
            &chan_fp,
            &session_key,
            &vp_salt,
        )?;
        let next_challenge_cbor = self.build_challenge_envelope(
            &session_key,
            next_epoch_hint,
            INITIAL_SCOPE_BLOB_LEN,
            0,
            false,
        )?;

        // Equalize timing distribution across BOTH orientations
        self.padder.pad_until(t0, &self.k_trap, &vp_salt);

        Ok(KleinTransitionOutput {
            http_status: 200,
            opaque_token_cbor,
            next_challenge_cbor,
        })
    }

    /// **The Labyrinth Step + The Neck:**
    /// Advances an existing opaque token statelessly (`O(1)` server RAM, `0` registry writes).
    /// On `sigma = -1`, escalates synthetic payload size as `O(2^depth)` (capped at
    /// `max_labyrinth_payload_bytes`), and when `next_depth >= d_neck`, emits signed
    /// `KleinTrapTelemetry` to `TrustLog` and flags `claimed_c0` in `RevocationDeltaFilter`.
    pub fn advance_shadow_session(
        &self,
        opaque_token_cbor: &[u8],
        request_payload: &[u8],
        neck_sink: Option<KleinNeckSink<'_, '_>>,
        now_ms: u64,
    ) -> Result<LabyrinthStepResponse, KleinError> {
        let mut req_hasher = blake3::Hasher::new();
        req_hasher.update(request_payload);
        req_hasher.update(&now_ms.to_be_bytes());
        let req_digest = *req_hasher.finalize().as_bytes();

        let (orientation, depth, claimed_c0, claimed_eta, chan_fp) =
            match self.unseal_token(opaque_token_cbor) {
                Ok(parsed) => parsed,
                Err(_) => {
                    // Even a tampered/forged opaque token twists silently into -1 without oracle!
                    let fallback_c0 = *blake3::hash(opaque_token_cbor).as_bytes();
                    (
                        Orientation::ShadowMinusOne,
                        0,
                        fallback_c0,
                        req_digest,
                        [0u8; 32],
                    )
                }
            };

        let next_depth = depth.saturating_add(1);
        match orientation {
            Orientation::RealPlusOne => {
                let real_key = self.derive_real_key(&claimed_eta, next_depth);
                let token = self.seal_token(
                    Orientation::RealPlusOne,
                    next_depth,
                    &claimed_c0,
                    &claimed_eta,
                    &chan_fp,
                    &real_key,
                    &req_digest,
                )?;
                let chall = self.build_challenge_envelope(
                    &real_key,
                    (next_depth as u64).saturating_add(1),
                    INITIAL_SCOPE_BLOB_LEN,
                    next_depth,
                    false,
                )?;
                Ok(LabyrinthStepResponse {
                    output: KleinTransitionOutput {
                        http_status: 200,
                        opaque_token_cbor: token,
                        next_challenge_cbor: chall,
                    },
                    neck_triggered: false,
                    telemetry_appended: None,
                    telemetry_record: None,
                })
            }
            Orientation::ShadowMinusOne => {
                let shadow_key = self.derive_shadow_key(&claimed_eta, next_depth);
                let token = self.seal_token(
                    Orientation::ShadowMinusOne,
                    next_depth,
                    &claimed_c0,
                    &claimed_eta,
                    &chan_fp,
                    &shadow_key,
                    &req_digest,
                )?;

                // Escalating O(2^d) -> strictly monotonic O(N) labyrinth payload to exhaust bot heap/context
                let shift = next_depth.min(5);
                let synthetic_len = ((256usize.saturating_mul(1usize << shift))
                    .saturating_add((next_depth as usize).saturating_mul(512)))
                .min(self.max_labyrinth_payload_bytes);
                let chall = self.build_challenge_envelope(
                    &shadow_key,
                    (next_depth as u64).saturating_add(10),
                    synthetic_len,
                    next_depth,
                    true,
                )?;

                let neck_triggered = next_depth >= self.d_neck;
                let mut telemetry_record = None;
                let mut telemetry_appended = None;
                if neck_triggered {
                    let tel_id = format!(
                        "klein-neck-d{next_depth}-{}-{}",
                        hex::encode(&claimed_c0[..6]),
                        now_ms
                    );
                    let tel = KleinTrapTelemetry::sign(
                        &self.reporter_key,
                        tel_id,
                        claimed_c0,
                        claimed_eta,
                        chan_fp,
                        next_depth,
                        now_ms,
                    );
                    if let Some(sink) = neck_sink {
                        let appended = sink
                            .trust_log
                            .append_with_witnesses(
                                TrustLogEvent::KleinTrap(tel.clone()),
                                sink.witnesses,
                                now_ms,
                            )
                            .map_err(|e| KleinError::TelemetryLog(e.to_string()))?;
                        sink.revocation_filter.flag_klein_trap(
                            claimed_c0,
                            format!("klein-neck-depth-{next_depth}"),
                        );
                        telemetry_appended = Some(appended);
                    }
                    telemetry_record = Some(tel);
                }

                Ok(LabyrinthStepResponse {
                    output: KleinTransitionOutput {
                        http_status: 200,
                        opaque_token_cbor: token,
                        next_challenge_cbor: chall,
                    },
                    neck_triggered,
                    telemetry_appended,
                    telemetry_record,
                })
            }
        }
    }
}
