use std::time::Instant;

use coset::{CoseSign1, TaggedCborSerializable};
use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::gossip::RevocationDeltaFilter;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::SpendReceipt;
use torn_note_nullifier_registry::surgical_decoy::{AddressBlindLeafContext, SurgicalDecoyTable};
use torn_note_trust_log::policy::{KleinTrapTelemetry, TrustLogEvent};
use torn_note_trust_log::service::{AppendedEntry, TrustLog};
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
use torn_note_zk_stark::{
    derive_channel_nullifier_bytes, prove_ratchet_spend, KoalaBear, OuterHash,
    RatchetPublicStatement, RatchetSpendProof, RatchetWitness,
};

pub use torn_note_klein_edge::{
    ConstantTimeTwistPadder, KleinEdgeEngine, KleinError, KleinTransitionOutput,
    NextChallengeEnvelope, OpaqueSessionToken, Orientation, PolymorphicMirrorMeta, ShadowTrack,
    UnsealedTokenClaims, DEFAULT_D_NECK, DEFAULT_MAX_LABYRINTH_BYTES, DEFAULT_SESSION_TTL_MS,
    INITIAL_SCOPE_BLOB_LEN, KLEIN_PLAINTEXT_LEN,
};

use crate::cose_vcdm::SpendProofV2;
use crate::cose_vcdm::{
    verify_and_spend_vp_oauth_hardened, verify_vp_issuer_and_holder_provenance,
    AuthoritativeDecoyPolicy, EpochCheck, RevocationView,
};
use crate::models::AuthorizationVpPayload;

/// Output of `advance_shadow_session` (4-track polymorphic mirror step + optional TrustLog telemetry).
#[derive(Debug, Clone)]
pub struct LabyrinthStepResponse {
    pub output: KleinTransitionOutput,
    pub mirror: PolymorphicMirrorMeta,
    pub neck_triggered: bool,
    pub verified_c0_flagged: bool,
    pub rate_limit_signal: bool,
    pub telemetry_appended: Option<AppendedEntry>,
    pub telemetry_record: Option<KleinTrapTelemetry>,
}

pub struct SurgicalDecoyCheck<'a> {
    pub decoy_table: &'a SurgicalDecoyTable,
    pub leaf_ctx: Option<&'a AddressBlindLeafContext>,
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

/// Calibrate `ConstantTimeTwistPadder` against this host's real Plonky3 + COSE_Sign1 + RFC 9942
/// verification latency so `sigma = +1` and `sigma = -1` timing distributions overlap tightly.
pub fn calibrated_twist_padder() -> ConstantTimeTwistPadder {
    use crate::cose_vcdm::{
        issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc, SpendProofV2,
    };
    use crate::models::{
        aud_context_digest, derive_channel_bound_tx_digest, nonce_context_digest,
        BatchManifestSubjectClaims, DelegationSubjectClaims, InnerTornNoteProof,
        TransparencyLogEvidence, EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
    };
    use torn_note_trust_log::policy::{BatchManifest, DelegationCert};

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
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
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
                note_j: (i % 8) + 1,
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
                note_j: (i % 8) + 1,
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
        let _ = verify_and_spend_vp_oauth_hardened(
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
            None,
        );
        if i > 0 {
            samples_ns.push(t0.elapsed().as_nanos() as u64);
        }
    }
    samples_ns.sort_unstable();
    let p95 = samples_ns[samples_ns.len() - 1];
    let target_floor_ns = p95.saturating_mul(130) / 100;
    let jitter_span_ns = (target_floor_ns / 12).max(100_000);
    ConstantTimeTwistPadder {
        enabled: true,
        target_floor_ns,
        jitter_span_ns,
    }
}

/// Torn Note VCDM capability wrapper over the decoupled protocol-agnostic `KleinEdgeEngine`.
pub struct KleinBottleStateMachine {
    engine: KleinEdgeEngine,
    reporter_key: SigningKey,
}

impl KleinBottleStateMachine {
    pub fn new(k_trap: [u8; 32], reporter_key: SigningKey, padder: ConstantTimeTwistPadder) -> Self {
        Self {
            engine: KleinEdgeEngine::new(k_trap, padder),
            reporter_key,
        }
    }

    pub fn calibrated_padder() -> ConstantTimeTwistPadder {
        calibrated_twist_padder()
    }

    pub fn with_neck_threshold(mut self, d_neck: u32) -> Self {
        self.engine = self.engine.with_neck_depth(d_neck);
        self
    }

    pub fn d_neck(&self) -> u32 {
        self.engine.d_neck
    }

    pub fn padder(&self) -> &ConstantTimeTwistPadder {
        &self.engine.padder
    }

    pub fn reporter_pk(&self) -> [u8; 32] {
        self.reporter_key.verifying_key().to_bytes()
    }

    pub fn challenge_mac_key(&self) -> [u8; 32] {
        blake3::derive_key("TORN-CHALLENGE-MAC/v1", &self.engine.k_trap)
    }

    pub fn inspect_orientation_internal(
        &self,
        token_cbor: &[u8],
    ) -> Result<(Orientation, u32, [u8; 32]), KleinError> {
        let claims = self.engine.unseal_token_claims(token_cbor)?;
        Ok((claims.orientation, claims.depth, claims.claimed_c0))
    }

    pub fn inspect_session_claims_internal(
        &self,
        token_cbor: &[u8],
    ) -> Result<UnsealedTokenClaims, KleinError> {
        self.engine.unseal_token_claims(token_cbor)
    }

    /// Note root `C_0` that a presentation claims, before any verification. Full verification reads
    /// `C_0` from the same credential, so a check against this value covers the verified one.
    pub fn claimed_note_root(vp_bytes: &[u8]) -> [u8; 32] {
        Self::extract_claimed_claims_best_effort(vp_bytes).0
    }

    /// Note number that a presentation claims, under its holder's signature. As in full verification,
    /// the spend proof's own number comes before the one beside it.
    pub fn claimed_note_number(vp_bytes: &[u8]) -> Option<u64> {
        let payload = CoseSign1::from_tagged_slice(vp_bytes).ok()?.payload?;
        let vp: AuthorizationVpPayload = ciborium::de::from_reader(payload.as_slice()).ok()?;
        let note = vp.torn_note_authorization;
        Some(match ciborium::de::from_reader::<SpendProofV2, _>(note.spend_proof.as_slice()) {
            Ok(SpendProofV2::Plonky3Ratchet { note_j, .. } | SpendProofV2::Plonky3FoldedSpend { note_j, .. }) => {
                note_j.into()
            }
            Ok(SpendProofV2::HashNative(proof)) => proof.note_j.into(),
            Err(_) => note.note_index as u64,
        })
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
                if let Ok(vp) =
                    ciborium::de::from_reader::<AuthorizationVpPayload, _>(payload.as_slice())
                {
                    let eta = vp.torn_note_authorization.nullifier;
                    let c0 = vp
                        .verifiable_credential
                        .get(1)
                        .and_then(|b| CoseSign1::from_tagged_slice(b).ok())
                        .and_then(|s| s.payload)
                        .and_then(|p| {
                            ciborium::de::from_reader::<crate::models::BatchManifestVcPayload, _>(
                                p.as_slice(),
                            )
                            .ok()
                        })
                        .map(|m| m.credential_subject.merkle_root)
                        .unwrap_or(fallback_c0);
                    return (c0, eta);
                }
            }
        }
        (fallback_c0, fallback_eta)
    }

    pub fn transition(
        &self,
        vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
        registry: &mut NullifierRegistry,
    ) -> Result<KleinTransitionOutput, KleinError> {
        self.transition_with_session_claims(
            vp_bytes,
            ctx,
            registry,
            DEFAULT_SESSION_TTL_MS,
            false,
        )
    }

    pub fn transition_with_session_claims(
        &self,
        vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
        registry: &mut NullifierRegistry,
        session_ttl_ms: u64,
        pqc_profile_shake256: bool,
    ) -> Result<KleinTransitionOutput, KleinError> {
        let pqc_profile = if pqc_profile_shake256 {
            "plonky3-shake256"
        } else {
            "plonky3-blake3"
        };
        self.transition_with_session_metadata(
            vp_bytes,
            ctx,
            registry,
            session_ttl_ms,
            "openid profile",
            pqc_profile,
        )
    }

    pub fn transition_with_session_metadata(
        &self,
        vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
        registry: &mut NullifierRegistry,
        session_ttl_ms: u64,
        scope: &str,
        pqc_profile: &str,
    ) -> Result<KleinTransitionOutput, KleinError> {
        let (out, _) = self.transition_with_session_metadata_and_receipt(
            vp_bytes,
            ctx,
            registry,
            session_ttl_ms,
            scope,
            pqc_profile,
        )?;
        Ok(out)
    }

    pub fn transition_with_session_metadata_and_receipt(
        &self,
        vp_bytes: &[u8],
        ctx: KleinExpectedContext<'_>,
        registry: &mut NullifierRegistry,
        session_ttl_ms: u64,
        scope: &str,
        pqc_profile: &str,
    ) -> Result<(KleinTransitionOutput, Option<SpendReceipt>), KleinError> {
        let t0 = Instant::now();
        let pqc_profile_shake256 = pqc_profile.to_ascii_lowercase().contains("shake256");
        let chan_fp = KleinEdgeEngine::channel_fingerprint(
            ctx.expected_aud,
            ctx.expected_nonce,
            ctx.expected_channel_binding,
        );
        let session_epoch_t = ctx
            .epoch_check
            .as_ref()
            .map(|(ep, _, _)| *ep)
            .unwrap_or(1);
        let next_epoch_hint = ctx
            .epoch_check
            .as_ref()
            .map(|(ep, _, _)| ep.saturating_add(1))
            .unwrap_or(1);

        let (best_c0, best_eta) = Self::extract_claimed_claims_best_effort(vp_bytes);

        let blocked_pre_mutation = if registry.is_nullifier_spent(&best_eta) {
            true
        } else if let Some(sc) = &ctx.surgical_decoy {
            match sc.leaf_ctx {
                Some(lc) => {
                    sc.decoy_table.is_decoyed(lc.leaf_addr, lc.epoch_t)
                        || !lc.verify_scope_and_ttl(
                            ctx.expected_aud,
                            sc.expected_route_scope,
                            sc.window,
                            sc.decoy_table.min_retained_epoch(),
                        )
                }
                None => false,
            }
        } else {
            false
        };

        let (
            orientation,
            claimed_c0,
            claimed_eta,
            session_key,
            c0_provenance_verified,
            spend_receipt,
        ) = if blocked_pre_mutation {
            let verified_c0 = verify_vp_issuer_and_holder_provenance(
                vp_bytes,
                ctx.expected_nonce,
                ctx.expected_aud,
                ctx.expected_channel_binding,
                ctx.trusted_root_pk,
                ctx.trusted_log_pk,
                ctx.trusted_log_origin,
                ctx.witness_policy,
                ctx.now_ms,
            );
            let shadow_key = self.engine.derive_shadow_key(&best_eta, 0);
            (
                Orientation::ShadowMinusOne,
                verified_c0.unwrap_or(best_c0),
                best_eta,
                shadow_key,
                verified_c0.is_some(),
                None,
            )
        } else {
            let decoy_policy = ctx.surgical_decoy.as_ref().map(|sc| AuthoritativeDecoyPolicy {
                decoy_table: sc.decoy_table,
                expected_route_scope: sc.expected_route_scope,
                window: sc.window,
                client_leaf_context: sc.leaf_ctx,
            });
            let verify_res = verify_and_spend_vp_oauth_hardened(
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
                decoy_policy,
            );

            match verify_res {
                Ok((receipt, _summary)) => {
                    let real_key = self.engine.derive_real_key(&receipt.eta, 0);
                    let eta = receipt.eta;
                    (
                        Orientation::RealPlusOne,
                        best_c0,
                        eta,
                        real_key,
                        true,
                        Some(receipt),
                    )
                }
                Err(_) => {
                    let verified_c0 = verify_vp_issuer_and_holder_provenance(
                        vp_bytes,
                        ctx.expected_nonce,
                        ctx.expected_aud,
                        ctx.expected_channel_binding,
                        ctx.trusted_root_pk,
                        ctx.trusted_log_pk,
                        ctx.trusted_log_origin,
                        ctx.witness_policy,
                        ctx.now_ms,
                    );
                    let shadow_key = self.engine.derive_shadow_key(&best_eta, 0);
                    (
                        Orientation::ShadowMinusOne,
                        verified_c0.unwrap_or(best_c0),
                        best_eta,
                        shadow_key,
                        verified_c0.is_some(),
                        None,
                    )
                }
            }
        };

        let mut vp_salt_h = blake3::Hasher::new();
        vp_salt_h.update(vp_bytes);
        vp_salt_h.update(&ctx.now_ms.to_be_bytes());
        let vp_salt = *vp_salt_h.finalize().as_bytes();

        let (has_sealed_claims, issued_at_ms, expires_at_ms) = match orientation {
            Orientation::RealPlusOne => (true, ctx.now_ms, ctx.now_ms.saturating_add(session_ttl_ms)),
            Orientation::ShadowMinusOne => (false, 0, 0),
        };

        let opaque_token_cbor = self.engine.seal_token(
            orientation,
            0,
            &claimed_c0,
            &claimed_eta,
            &chan_fp,
            &session_key,
            &vp_salt,
            c0_provenance_verified,
            pqc_profile_shake256,
            has_sealed_claims,
            issued_at_ms,
            expires_at_ms,
            session_epoch_t,
            ctx.expected_aud,
            scope,
            pqc_profile,
        )?;
        let (next_challenge_cbor, _) = self.engine.build_challenge_envelope_with_mirror(
            &session_key,
            &claimed_eta,
            next_epoch_hint,
            INITIAL_SCOPE_BLOB_LEN,
            0,
            false,
        )?;

        self.engine.padder.pad_since(t0, &self.engine.k_trap, &vp_salt);

        Ok((
            KleinTransitionOutput {
                http_status: 200,
                opaque_token_cbor,
                next_challenge_cbor,
            },
            spend_receipt,
        ))
    }

    /// Delegate labyrinth progression + 4-track polymorphic mirroring to `KleinEdgeEngine`,
    /// preserving provenance-gated `TrustLog` & `RevocationDeltaFilter` telemetry at `D_neck`.
    pub fn advance_shadow_session(
        &self,
        opaque_token_cbor: &[u8],
        request_payload: &[u8],
        neck_sink: Option<KleinNeckSink<'_, '_>>,
        now_ms: u64,
    ) -> Result<LabyrinthStepResponse, KleinError> {
        let step = self
            .engine
            .step_labyrinth_stateless(opaque_token_cbor, request_payload, now_ms)?;

        let mut telemetry_record = None;
        let mut telemetry_appended = None;
        let mut verified_c0_flagged = false;
        if step.neck_triggered {
            let tel_id = format!(
                "klein-neck-d{}-{}-{}",
                step.next_depth,
                hex::encode(&step.claimed_c0[..6]),
                now_ms
            );
            let tel = KleinTrapTelemetry::sign(
                &self.reporter_key,
                tel_id,
                step.claimed_c0,
                step.claimed_eta,
                step.channel_fp,
                step.next_depth,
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
                if step.verified_c0_eligible_for_revocation {
                    sink.revocation_filter.flag_klein_trap(
                        step.claimed_c0,
                        format!("klein-neck-depth-{}", step.next_depth),
                    );
                    verified_c0_flagged = true;
                }
                telemetry_appended = Some(appended);
            }
            telemetry_record = Some(tel);
        }

        Ok(LabyrinthStepResponse {
            output: step.output,
            mirror: step.mirror,
            neck_triggered: step.neck_triggered,
            verified_c0_flagged,
            rate_limit_signal: step.neck_triggered,
            telemetry_appended,
            telemetry_record,
        })
    }
}
