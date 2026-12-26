use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest as _, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use torn_note_nullifier_registry::epoch::{EpochWindow, HardwareCounterEpochGate};
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::shard::RegistryError;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};
#[allow(deprecated)]
use torn_note_vc_envelope::cose_vcdm::{
    issue_authorization_vp, issue_batch_manifest_vc, issue_channel_bound_vp, issue_delegation_vc,
    verify_and_spend_vp_channel_bound, RevocationView, SpendProofV2, VcError,
};
use torn_note_vc_envelope::models::{
    aud_context_digest, derive_channel_bound_nullifier, derive_channel_bound_tx_digest,
    hash_core_leaf, hash_core_node, nonce_context_digest, BatchManifestSubjectClaims,
    CoreSpendProof, DelegationSubjectClaims, InnerTornNoteProof, TransparencyLogEvidence,
    EVIDENCE_TYPE_TRANSPARENCY_RECEIPT,
};
use torn_note_zk_stark::{
    advance_epoch_checkpoint, commit_epoch_state, derive_channel_nullifier_bytes,
    derive_channel_nullifier_kb, derive_note_secret, enroll_root_secret, init_epoch_checkpoint,
    kb8_to_bytes32, prove_ratchet_spend, prove_spend_step, verify_ratchet_spend, KoalaBear,
    OuterHash, RatchetPublicStatement, RatchetSpendProof, RatchetWitness, SpendStepStatement,
};

const SEED: u64 = 0x544F_524E_0000_0001;

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_be_bytes());
        }
        out
    }
}

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn ratchet_shake256(seed: &[u8; 32], steps: usize) -> [u8; 32] {
    let mut cur = *seed;
    for t in 1..=steps {
        let mut xof = Shake256::default();
        xof.update(b"epoch");
        xof.update(&cur);
        xof.update(&(t as u64).to_be_bytes());
        let mut reader = xof.finalize_xof();
        reader.read(&mut cur);
    }
    cur
}

fn ratchet_blake3(seed: &[u8; 32], steps: usize) -> [u8; 32] {
    let mut cur = *seed;
    for t in 1..=steps {
        let mut h = Blake3Hasher::new();
        h.update(b"epoch");
        h.update(&cur);
        h.update(&(t as u64).to_be_bytes());
        cur = *h.finalize().as_bytes();
    }
    cur
}

#[allow(dead_code)]
struct AuditTrustEnv {
    origin: String,
    root_sk: SigningKey,
    log_pk: [u8; 32],
    policy: WitnessPolicy,
    rev_view: RevocationView,
    del_vc: Vec<u8>,
    batch_vc: Vec<u8>,
    batch_id: String,
    merkle_root: [u8; 32],
    proof_note0: Vec<[u8; 32]>,
    note_id: Vec<u8>,
    a_sk: SigningKey,
    b_sk: SigningKey,
    holder_sk: SigningKey,
    base_nullifier: [u8; 32],
}

fn setup_audit_env(merkle_root_override: Option<[u8; 32]>) -> AuditTrustEnv {
    let origin = "torn-note.example/audit-gates".to_string();
    let now_ms = 1_765_000_100_000u64;
    let root_sk = sk(1);
    let del_sk = sk(2);
    let log_sk = sk(3);
    let holder_sk = sk(4);
    let a_sk = sk(11);
    let b_sk = sk(12);
    let w_sks = [sk(21), sk(22), sk(23), sk(24)];

    let log_pk = log_sk.verifying_key().to_bytes();
    let mut witnesses: Vec<Witness> = w_sks
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut w = Witness::new(format!("w{}", i + 1), s.clone());
            w.register_log(&origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 120_000,
    };
    let mut log = TrustLog::new(
        origin.clone(),
        log_sk.clone(),
        root_sk.verifying_key().to_bytes(),
        policy.clone(),
    )
    .unwrap();

    let cert = DelegationCert::sign(
        &root_sk,
        "del-audit",
        del_sk.verifying_key().to_bytes(),
        8,
        4,
        "payout:audit",
        now_ms + 3_600_000,
        1,
    );
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let app_del = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert.clone()), &mut wrefs, now_ms)
        .unwrap();
    let del_vc = issue_delegation_vc(
        &root_sk,
        now_ms - 1_000,
        now_ms + 3_600_000,
        DelegationSubjectClaims {
            cert_id: "cert-audit".into(),
            delegate_id: cert.delegate_id.clone(),
            delegate_pk: cert.delegate_pk,
            max_note_count: 8,
            max_batches: 4,
            scope: "payout:audit".into(),
            revocation_epoch: 1,
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.clone(),
            receipt_cbor: app_del.receipt_cbor,
            statement_bytes: app_del.statement_bytes,
        }],
    )
    .unwrap();

    let note_id = b"audit-note-00".to_vec();
    let n1_id = b"audit-note-01".to_vec();
    let l0 = hash_core_leaf(
        &note_id,
        &a_sk.verifying_key().to_bytes(),
        &b_sk.verifying_key().to_bytes(),
    );
    let l1 = hash_core_leaf(&n1_id, &[0x21; 32], &[0x22; 32]);
    let computed_root = hash_core_node(&l0, &l1);
    let merkle_root = merkle_root_override.unwrap_or(computed_root);
    let batch_id = "batch-audit-v2".to_string();

    let manifest = BatchManifest::sign(&del_sk, &cert.delegate_id, &batch_id, 0, 2, merkle_root);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    let app_b = log
        .append_with_witnesses(TrustLogEvent::Batch(manifest), &mut wrefs, now_ms + 10)
        .unwrap();
    let batch_vc = issue_batch_manifest_vc(
        &del_sk,
        now_ms - 1_000,
        now_ms + 3_600_000,
        BatchManifestSubjectClaims {
            batch_id: batch_id.clone(),
            batch_seq: 0,
            merkle_root,
            note_count: 2,
            delegation_cert_id: "cert-audit".into(),
            delegate_id: cert.delegate_id,
            holder_pk: Some(holder_sk.verifying_key().to_bytes()),
        },
        vec![TransparencyLogEvidence {
            kind: EVIDENCE_TYPE_TRANSPARENCY_RECEIPT.into(),
            origin: origin.clone(),
            receipt_cbor: app_b.receipt_cbor,
            statement_bytes: app_b.statement_bytes,
        }],
    )
    .unwrap();

    let rev_view = RevocationView::from_trust_log(&log, 1).unwrap();
    let base_nullifier: [u8; 32] = Sha256::new()
        .chain_update(b"TORN-AUDIT/base-eta\0")
        .chain_update(&note_id)
        .chain_update(batch_id.as_bytes())
        .finalize()
        .into();

    AuditTrustEnv {
        origin,
        root_sk,
        log_pk: log_sk.verifying_key().to_bytes(),
        policy,
        rev_view,
        del_vc,
        batch_vc,
        batch_id,
        merkle_root,
        proof_note0: vec![l1],
        note_id,
        a_sk,
        b_sk,
        holder_sk,
        base_nullifier,
    }
}

#[test]
fn gate1_vc_envelope_rejects_future_epoch_before_touching_nullifier_registry() {
    let env = setup_audit_env(None);
    let now_ms = 1_765_000_100_050u64;
    let action_digest = [0x42; 32];
    let aud = "https://target.example.com";
    let nonce = "nonce-gate1-deterministic";
    let cb = [0x77; 32];
    let bound_tx = derive_channel_bound_tx_digest(&action_digest, aud, nonce, &cb);
    let bound_eta = derive_channel_bound_nullifier(&env.base_nullifier, aud, nonce, &cb);

    let spend_proof = CoreSpendProof {
        note_id: env.note_id.clone(),
        pub_a_spki: env.a_sk.verifying_key().to_bytes().to_vec(),
        pub_b_spki: env.b_sk.verifying_key().to_bytes().to_vec(),
        master_sig: Some(env.holder_sk.sign(&bound_tx).to_bytes().to_vec()),
        a_sig: Some(env.a_sk.sign(&bound_tx).to_bytes().to_vec()),
        b_sig: Some(env.b_sk.sign(&bound_tx).to_bytes().to_vec()),
    };
    let mut proof_bytes = Vec::new();
    ciborium::ser::into_writer(&spend_proof, &mut proof_bytes).unwrap();

    let vp = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        aud,
        cb,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: env.batch_id.clone(),
            note_index: 0,
            merkle_proof: env.proof_note0.clone(),
            nullifier: bound_eta,
            spend_proof: proof_bytes,
        },
    )
    .unwrap();

    let mut reg = NullifierRegistry::new("gate1-vc-reg", vec![sk(51), sk(52), sk(53), sk(54)]).unwrap();
    let win = EpochWindow { active_epoch: 100, delta: 1 };

    // Client attempts to submit a pre-computed epoch=105 note (> active_epoch + delta = 101)
    let err = verify_and_spend_vp_channel_bound(
        &vp,
        nonce,
        aud,
        &cb,
        &action_digest,
        &env.base_nullifier,
        Some((105, &win, None)),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        now_ms,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VcError::Registry(RegistryError::FutureEpochRejected { note_epoch: 105, max_accepted: 101 })
    ));
    assert_eq!(reg.total_retained_nullifiers(), 0);
}

#[test]
fn gate5_aitm_phishing_reproduction_and_single_bit_mutation_invalidation() {
    let env = setup_audit_env(None);
    let now_ms = 1_765_000_100_050u64;
    let action_digest = [0x91; 32];
    let target_aud = "https://target.com";
    let evil_aud = "https://evil.com";
    let nonce = "challenge-9f2a71";
    let cb_target = [0xA5; 32]; // TLS exporter / X25519MLKEM768 channel binding for target.com

    // 1. Legacy unbound VP missing `channel_binding` is unconditionally rejected in v0.3:
    //    `verify_and_spend_vp` has been removed from public API; `verify_and_spend_vp_channel_bound`
    //    rejects unbound VPs even when presented to evil.com before mutating NullifierRegistry.
    let legacy_spend = CoreSpendProof {
        note_id: env.note_id.clone(),
        pub_a_spki: env.a_sk.verifying_key().to_bytes().to_vec(),
        pub_b_spki: env.b_sk.verifying_key().to_bytes().to_vec(),
        master_sig: Some(env.holder_sk.sign(&action_digest).to_bytes().to_vec()),
        a_sig: Some(env.a_sk.sign(&action_digest).to_bytes().to_vec()),
        b_sig: Some(env.b_sk.sign(&action_digest).to_bytes().to_vec()),
    };
    let mut legacy_bytes = Vec::new();
    ciborium::ser::into_writer(&legacy_spend, &mut legacy_bytes).unwrap();
    let legacy_inner = InnerTornNoteProof {
        tx_digest: action_digest,
        batch_id: env.batch_id.clone(),
        note_index: 0,
        merkle_proof: env.proof_note0.clone(),
        nullifier: env.base_nullifier,
        spend_proof: legacy_bytes,
    };
    #[allow(deprecated)]
    let vp_legacy_evil = issue_authorization_vp(
        &env.holder_sk,
        nonce,
        evil_aud,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        legacy_inner.clone(),
    )
    .unwrap();
    // Unbound legacy VP fails channel_binding requirement on the sole public verifier:
    let mut reg_strict = NullifierRegistry::new("strict-aitm", vec![sk(63), sk(64)]).unwrap();
    let err_missing_cb = verify_and_spend_vp_channel_bound(
        &vp_legacy_evil,
        nonce,
        evil_aud,
        &cb_target,
        &action_digest,
        &env.base_nullifier,
        None,
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg_strict,
        now_ms,
    )
    .unwrap_err();
    assert!(matches!(err_missing_cb, VcError::ChallengeMismatch(_)));
    assert_eq!(reg_strict.total_retained_nullifiers(), 0);

    // 2. Hardened Channel-Bound Issue & Single-Bit Mutation Tests
    let bound_tx_honest = derive_channel_bound_tx_digest(&action_digest, target_aud, nonce, &cb_target);
    let bound_eta_honest = derive_channel_bound_nullifier(&env.base_nullifier, target_aud, nonce, &cb_target);
    let bound_spend = CoreSpendProof {
        note_id: env.note_id.clone(),
        pub_a_spki: env.a_sk.verifying_key().to_bytes().to_vec(),
        pub_b_spki: env.b_sk.verifying_key().to_bytes().to_vec(),
        master_sig: Some(env.holder_sk.sign(&bound_tx_honest).to_bytes().to_vec()),
        a_sig: Some(env.a_sk.sign(&bound_tx_honest).to_bytes().to_vec()),
        b_sig: Some(env.b_sk.sign(&bound_tx_honest).to_bytes().to_vec()),
    };
    let mut bound_bytes = Vec::new();
    ciborium::ser::into_writer(&bound_spend, &mut bound_bytes).unwrap();
    let vp_honest = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        target_aud,
        cb_target,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx_honest,
            batch_id: env.batch_id.clone(),
            note_index: 0,
            merkle_proof: env.proof_note0.clone(),
            nullifier: bound_eta_honest,
            spend_proof: bound_bytes.clone(),
        },
    )
    .unwrap();

    // Mutation A: flip 1 bit in `aud` (verifier sees `aud_1bit`, victim signed `target_aud`)
    let mut aud_bytes = target_aud.as_bytes().to_vec();
    aud_bytes[0] ^= 0x01;
    let aud_1bit = String::from_utf8(aud_bytes).unwrap();
    let eta_mut_aud = derive_channel_bound_nullifier(&env.base_nullifier, &aud_1bit, nonce, &cb_target);
    assert_ne!(eta_mut_aud, bound_eta_honest, "1-bit aud mutation must alter nullifier");
    let vp_retargeted_aud = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        &aud_1bit,
        cb_target,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx_honest, // victim's inner proof generated for original aud
            batch_id: env.batch_id.clone(),
            note_index: 0,
            merkle_proof: env.proof_note0.clone(),
            nullifier: bound_eta_honest,
            spend_proof: bound_bytes.clone(),
        },
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp_channel_bound(
            &vp_retargeted_aud,
            nonce,
            &aud_1bit,
            &cb_target,
            &action_digest,
            &env.base_nullifier,
            None,
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.policy,
            &env.rev_view,
            &mut reg_strict,
            now_ms,
        ),
        Err(VcError::InvalidInnerProof(_))
    ));

    // Mutation B: flip 1 bit in `nonce`
    let mut nonce_bytes = nonce.as_bytes().to_vec();
    nonce_bytes[0] ^= 0x01;
    let nonce_1bit = String::from_utf8(nonce_bytes).unwrap();
    let eta_mut_nonce = derive_channel_bound_nullifier(&env.base_nullifier, target_aud, &nonce_1bit, &cb_target);
    assert_ne!(eta_mut_nonce, bound_eta_honest, "1-bit nonce mutation must alter nullifier");
    let vp_retargeted_nonce = issue_channel_bound_vp(
        &env.holder_sk,
        &nonce_1bit,
        target_aud,
        cb_target,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx_honest,
            batch_id: env.batch_id.clone(),
            note_index: 0,
            merkle_proof: env.proof_note0.clone(),
            nullifier: bound_eta_honest,
            spend_proof: bound_bytes.clone(),
        },
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp_channel_bound(
            &vp_retargeted_nonce,
            &nonce_1bit,
            target_aud,
            &cb_target,
            &action_digest,
            &env.base_nullifier,
            None,
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.policy,
            &env.rev_view,
            &mut reg_strict,
            now_ms,
        ),
        Err(VcError::InvalidInnerProof(_))
    ));

    // Mutation C: flip 1 bit in `channel_binding` (`tls-exporter` / `X25519MLKEM768` token)
    let mut cb_1bit = cb_target;
    cb_1bit[0] ^= 0x01;
    let eta_mut_cb = derive_channel_bound_nullifier(&env.base_nullifier, target_aud, nonce, &cb_1bit);
    assert_ne!(eta_mut_cb, bound_eta_honest, "1-bit channel_binding mutation must alter nullifier");
    let vp_retargeted_cb = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        target_aud,
        cb_1bit,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx_honest,
            batch_id: env.batch_id.clone(),
            note_index: 0,
            merkle_proof: env.proof_note0.clone(),
            nullifier: bound_eta_honest,
            spend_proof: bound_bytes,
        },
    )
    .unwrap();
    assert!(matches!(
        verify_and_spend_vp_channel_bound(
            &vp_retargeted_cb,
            nonce,
            target_aud,
            &cb_1bit,
            &action_digest,
            &env.base_nullifier,
            None,
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.policy,
            &env.rev_view,
            &mut reg_strict,
            now_ms,
        ),
        Err(VcError::InvalidInnerProof(_))
    ));
    assert_eq!(reg_strict.total_retained_nullifiers(), 0);

    // Honest channel-bound VP succeeds cleanly!
    let (_receipt, summary) = verify_and_spend_vp_channel_bound(
        &vp_honest,
        nonce,
        target_aud,
        &cb_target,
        &action_digest,
        &env.base_nullifier,
        None,
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg_strict,
        now_ms,
    )
    .unwrap();
    assert_eq!(summary.nullifier, bound_eta_honest);
    assert_eq!(reg_strict.total_retained_nullifiers(), 1);
}

#[test]
fn gate4_plonky3_ratchet_soundness_and_oit_exploits_killed() {
    let mut rng = SplitMix64(SEED ^ 0x04);
    let seed = rng.next_32();
    assert_ne!(ratchet_shake256(&seed, 100), ratchet_blake3(&seed, 100));
    assert_ne!(ratchet_shake256(&seed, 365), ratchet_shake256(&seed, 100));

    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(3300 + i as u32 * 13));
    let epoch_t = 3u32;
    let t_max = 365u32;
    let max_k = 2u32;
    let aud = "https://target.com";
    let nonce = "gate4-nonce-01";
    let cb = [0xA5u8; 32];
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let (c0, eta) =
        derive_channel_nullifier_bytes(&s0, epoch_t, 2, t_max, max_k, &aud_dig, &nonce_dig, &cb);

    // Build full VCDM TrustLog chain rooted at enrolled C_0
    let env = setup_audit_env(Some(c0));
    let now_ms = 1_765_000_100_050u64;
    let action_digest = [0x91; 32];
    let bound_tx = derive_channel_bound_tx_digest(&action_digest, aud, nonce, &cb);

    let stmt = RatchetPublicStatement {
        c0,
        epoch_t,
        t_max,
        max_k,
        note_j: 2,
        aud_digest: aud_dig,
        nonce_digest: nonce_dig,
        channel_binding: cb,
        nullifier: eta,
    };
    let valid_proof = prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 2 },
        &stmt,
        OuterHash::Blake3,
    )
    .unwrap();
    let mut valid_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: valid_proof.clone(),
            epoch_t,
            t_max,
            max_k,
            note_j: 2,
        },
        &mut valid_cbor,
    )
    .unwrap();

    // 1. Zero-trace exploit regression: forged fake_eta = [0xDE; 32] with empty/forged STARK MUST fail
    let fake_eta = [0xDEu8; 32];
    let mut forged_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3Ratchet {
            proof: RatchetSpendProof {
                outer_hash: OuterHash::Blake3,
                proof_cbor: vec![0x80],
            },
            epoch_t,
            t_max,
            max_k,
            note_j: 2,
        },
        &mut forged_cbor,
    )
    .unwrap();
    let forged_vp = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        aud,
        cb,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: env.batch_id.clone(),
            note_index: 2,
            merkle_proof: vec![],
            nullifier: fake_eta,
            spend_proof: forged_cbor,
        },
    )
    .unwrap();
    let mut reg = NullifierRegistry::new("gate4-v3-reg", vec![sk(71), sk(72)]).unwrap();
    let win = EpochWindow {
        active_epoch: epoch_t as u64,
        delta: 1,
    };
    assert!(matches!(
        verify_and_spend_vp_channel_bound(
            &forged_vp,
            nonce,
            aud,
            &cb,
            &action_digest,
            &fake_eta,
            Some((epoch_t as u64, &win, None)),
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.policy,
            &env.rev_view,
            &mut reg,
            now_ms,
        ),
        Err(VcError::InvalidInnerProof(_))
    ));
    assert_eq!(reg.total_retained_nullifiers(), 0);

    // 2. Also prove real proof swapped against fake_eta = [0xDE; 32] fails verify_ratchet_spend
    let mut swap_stmt = stmt.clone();
    swap_stmt.nullifier = fake_eta;
    assert!(verify_ratchet_spend(&valid_proof, &swap_stmt, None).is_err());

    // 3. Velocity cap breach (j = K + 1) & Horizon breach (t = T_max + 1) fail closed inside AIR
    let (_, eta_over_k) = derive_channel_nullifier_bytes(
        &s0,
        epoch_t,
        max_k + 1,
        t_max,
        max_k,
        &aud_dig,
        &nonce_dig,
        &cb,
    );
    assert!(prove_ratchet_spend(
        &RatchetWitness {
            s0,
            note_j: max_k + 1,
        },
        &RatchetPublicStatement {
            nullifier: eta_over_k,
            ..stmt.clone()
        },
        OuterHash::Blake3,
    )
    .is_err());

    let (_, eta_over_t) = derive_channel_nullifier_bytes(
        &s0,
        t_max + 1,
        1,
        t_max,
        max_k,
        &aud_dig,
        &nonce_dig,
        &cb,
    );
    assert!(prove_ratchet_spend(
        &RatchetWitness { s0, note_j: 1 },
        &RatchetPublicStatement {
            epoch_t: t_max + 1,
            nullifier: eta_over_t,
            ..stmt
        },
        OuterHash::Blake3,
    )
    .is_err());

    // 4. 1-bit CB/aud/nonce mismatch rejects valid Plonky3Ratchet VP before touching registry
    let valid_vp = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        aud,
        cb,
        env.del_vc.clone(),
        env.batch_vc.clone(),
        InnerTornNoteProof {
            tx_digest: bound_tx,
            batch_id: env.batch_id.clone(),
            note_index: 2,
            merkle_proof: vec![],
            nullifier: eta,
            spend_proof: valid_cbor,
        },
    )
    .unwrap();
    let mut mutated_cb = cb;
    mutated_cb[0] ^= 0x01;
    assert!(matches!(
        verify_and_spend_vp_channel_bound(
            &valid_vp,
            nonce,
            aud,
            &mutated_cb,
            &action_digest,
            &eta,
            Some((epoch_t as u64, &win, None)),
            &env.root_sk.verifying_key().to_bytes(),
            &env.log_pk,
            &env.origin,
            &env.policy,
            &env.rev_view,
            &mut reg,
            now_ms,
        ),
        Err(VcError::ChallengeMismatch(_))
    ));
    assert_eq!(reg.total_retained_nullifiers(), 0);

    // 5. Honest Plonky3Ratchet VP succeeds
    let (rcpt, sum) = verify_and_spend_vp_channel_bound(
        &valid_vp,
        nonce,
        aud,
        &cb,
        &action_digest,
        &eta,
        Some((epoch_t as u64, &win, None)),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        now_ms,
    )
    .unwrap();
    rcpt.verify().unwrap();
    assert_eq!(sum.nullifier, eta);

    // 6. O(1) Folded EpochCheckpoint + SpendStepAir verifies ONLY with HardwareCounterEpochGate attestation
    let (mut s_cur, mut cp) = init_epoch_checkpoint(s0, t_max, max_k, OuterHash::Shake256).unwrap();
    for _ in 1..=2 {
        cp = advance_epoch_checkpoint(&mut s_cur, &cp).unwrap();
    }
    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let n_f = derive_note_secret(&s_cur, 1, 2, &c0_kb);
    let eta_f = kb8_to_bytes32(&derive_channel_nullifier_kb(&n_f, &aud_dig, &nonce_dig, &cb));
    let _ = commit_epoch_state(&s_cur, 2, &c0_kb);
    let sp_proof = prove_spend_step(
        &s_cur,
        1,
        &SpendStepStatement {
            c0: cp.c0,
            epoch_state_commit: cp.state_commit,
            epoch_t: 2,
            t_max,
            max_k,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: cb,
            nullifier: eta_f,
        },
        OuterHash::Shake256,
    )
    .unwrap();
    let mut folded_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3FoldedSpend {
            checkpoint: cp,
            spend_proof: sp_proof,
            note_j: 1,
        },
        &mut folded_cbor,
    )
    .unwrap();
    let nonce_f = "gate4-folded-nonce";
    let aud_f_dig = aud_context_digest(aud);
    let nonce_f_dig = nonce_context_digest(nonce_f);
    let n_f2 = derive_note_secret(&s_cur, 1, 2, &c0_kb);
    let eta_f2 =
        kb8_to_bytes32(&derive_channel_nullifier_kb(&n_f2, &aud_f_dig, &nonce_f_dig, &cb));
    let sp_proof2 = prove_spend_step(
        &s_cur,
        1,
        &SpendStepStatement {
            c0: kb8_to_bytes32(&c0_kb),
            epoch_state_commit: kb8_to_bytes32(&commit_epoch_state(&s_cur, 2, &c0_kb)),
            epoch_t: 2,
            t_max,
            max_k,
            note_j: 1,
            aud_digest: aud_f_dig,
            nonce_digest: nonce_f_dig,
            channel_binding: cb,
            nullifier: eta_f2,
        },
        OuterHash::Shake256,
    )
    .unwrap();
    let (_, mut cp2) = init_epoch_checkpoint(s0, t_max, max_k, OuterHash::Shake256).unwrap();
    let mut s_cur2 = s0;
    for _ in 1..=2 {
        cp2 = advance_epoch_checkpoint(&mut s_cur2, &cp2).unwrap();
    }
    let mut folded_cbor2 = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3FoldedSpend {
            checkpoint: cp2.clone(),
            spend_proof: sp_proof2,
            note_j: 1,
        },
        &mut folded_cbor2,
    )
    .unwrap();
    let folded_tx = derive_channel_bound_tx_digest(&action_digest, aud, nonce_f, &cb);
    let vp_folded = issue_channel_bound_vp(
        &env.holder_sk,
        nonce_f,
        aud,
        cb,
        env.del_vc,
        env.batch_vc,
        InnerTornNoteProof {
            tx_digest: folded_tx,
            batch_id: env.batch_id,
            note_index: 1,
            merkle_proof: vec![],
            nullifier: eta_f2,
            spend_proof: folded_cbor2,
        },
    )
    .unwrap();

    let hw_sk = SigningKey::from_bytes(&[99u8; 32]);
    let hw_gate = HardwareCounterEpochGate::new(hw_sk.verifying_key(), 2);
    let hw_tok = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &cp2.c0, 2, 2, &bound(&cp2));
    let win2 = EpochWindow {
        active_epoch: 2,
        delta: 1,
    };
    // Unattested folded spend rejected
    assert!(verify_and_spend_vp_channel_bound(
        &vp_folded,
        nonce_f,
        aud,
        &cb,
        &action_digest,
        &eta_f2,
        Some((2, &win2, None)),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        now_ms,
    )
    .is_err());
    // Attested with HardwareCounterEpochGate succeeds
    let (rcpt_f, _) = verify_and_spend_vp_channel_bound(
        &vp_folded,
        nonce_f,
        aud,
        &cb,
        &action_digest,
        &eta_f2,
        Some((2, &win2, Some((&hw_gate, Some(&hw_tok))))),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        now_ms,
    )
    .unwrap();
    rcpt_f.verify().unwrap();
    let _ = folded_cbor;
}

#[test]
fn gap_005_hardware_epoch_token_rejects_cross_c0_forgery() {
    let s0_a: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(3300 + i as u32 * 13));
    let t_max = 365u32;
    let max_k = 2u32;
    let aud = "https://target.com";
    let nonce = "gap005-hw-nonce";
    let cb = [0xA5u8; 32];
    let aud_dig = aud_context_digest(aud);
    let nonce_dig = nonce_context_digest(nonce);
    let action_digest = [0x91; 32];

    let (mut s_cur_a, mut cp_a) =
        init_epoch_checkpoint(s0_a, t_max, max_k, OuterHash::Blake3).unwrap();
    for _ in 1..=2 {
        cp_a = advance_epoch_checkpoint(&mut s_cur_a, &cp_a).unwrap();
    }
    let c0_a = enroll_root_secret(&s0_a, t_max, max_k);
    let n_a = derive_note_secret(&s_cur_a, 1, 2, &c0_a);
    let eta_a = kb8_to_bytes32(&derive_channel_nullifier_kb(&n_a, &aud_dig, &nonce_dig, &cb));
    let sp_a = prove_spend_step(
        &s_cur_a,
        1,
        &SpendStepStatement {
            c0: cp_a.c0,
            epoch_state_commit: cp_a.state_commit,
            epoch_t: 2,
            t_max,
            max_k,
            note_j: 1,
            aud_digest: aud_dig,
            nonce_digest: nonce_dig,
            channel_binding: cb,
            nullifier: eta_a,
        },
        OuterHash::Blake3,
    )
    .unwrap();
    let mut folded_cbor = Vec::new();
    ciborium::ser::into_writer(
        &SpendProofV2::Plonky3FoldedSpend {
            checkpoint: cp_a.clone(),
            spend_proof: sp_a,
            note_j: 1,
        },
        &mut folded_cbor,
    )
    .unwrap();

    let env = setup_audit_env(Some(cp_a.c0));
    let tx = derive_channel_bound_tx_digest(&action_digest, aud, nonce, &cb);
    let vp = issue_channel_bound_vp(
        &env.holder_sk,
        nonce,
        aud,
        cb,
        env.del_vc,
        env.batch_vc,
        InnerTornNoteProof {
            tx_digest: tx,
            batch_id: env.batch_id,
            note_index: 1,
            merkle_proof: vec![],
            nullifier: eta_a,
            spend_proof: folded_cbor,
        },
    )
    .unwrap();

    let hw_sk = SigningKey::from_bytes(&[99u8; 32]);
    let hw_gate = HardwareCounterEpochGate::new(hw_sk.verifying_key(), 2);
    let other_c0 = [0xBBu8; 32];
    let cross_c0_tok = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &other_c0, 2, 2, &bound(&cp_a));
    let valid_c0_tok = HardwareCounterEpochGate::issue_hardware_token(&hw_sk, &cp_a.c0, 2, 2, &bound(&cp_a));
    let win2 = EpochWindow {
        active_epoch: 2,
        delta: 1,
    };
    let mut reg = NullifierRegistry::new("gap005-reg", vec![sk(71), sk(72)]).unwrap();

    // Token minted for `other_c0` MUST NOT authorize device `cp_a.c0`.
    let err = verify_and_spend_vp_channel_bound(
        &vp,
        nonce,
        aud,
        &cb,
        &action_digest,
        &eta_a,
        Some((2, &win2, Some((&hw_gate, Some(&cross_c0_tok))))),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        1_765_000_100_050u64,
    )
    .unwrap_err();
    assert!(matches!(err, VcError::Registry(_)));
    assert_eq!(reg.total_retained_nullifiers(), 0);

    // Token bound to `cp_a.c0` succeeds.
    verify_and_spend_vp_channel_bound(
        &vp,
        nonce,
        aud,
        &cb,
        &action_digest,
        &eta_a,
        Some((2, &win2, Some((&hw_gate, Some(&valid_c0_tok))))),
        &env.root_sk.verifying_key().to_bytes(),
        &env.log_pk,
        &env.origin,
        &env.policy,
        &env.rev_view,
        &mut reg,
        1_765_000_100_050u64,
    )
    .unwrap();
    assert_eq!(reg.total_retained_nullifiers(), 1);
}

fn bound(cp: &torn_note_zk_stark::EpochCheckpoint) -> torn_note_nullifier_registry::epoch::CheckpointBinding {
    torn_note_nullifier_registry::epoch::CheckpointBinding::new(&cp.state_commit, cp.t_max, cp.max_k)
}
