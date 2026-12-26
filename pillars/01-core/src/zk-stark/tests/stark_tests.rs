use p3_koala_bear::KoalaBear;
use p3_symmetric::Permutation;
use torn_note_zk_stark::{
    advance_epoch_checkpoint, commit_epoch_state, derive_channel_nullifier_bytes,
    derive_channel_nullifier_kb, derive_note_secret, enroll_root_secret, fill_poseidon2_cols,
    init_epoch_checkpoint, kb8_to_bytes32, prove_ratchet_spend, prove_spend_step,
    step_epoch_secret, verify_epoch_checkpoint, verify_ratchet_spend, verify_spend_step,
    OuterHash, RatchetPublicStatement, RatchetSpendProof, RatchetWitness, SpendStepStatement,
    StarkError, FRI_CONJECTURED_SECURITY_BITS, MAX_STARK_PROOF_CBOR_BYTES,
};

fn test_s0() -> [KoalaBear; 8] {
    core::array::from_fn(|i| KoalaBear::new(1000 + i as u32 * 37))
}

fn test_ctx(tag: u8) -> ([u8; 32], [u8; 32], [u8; 32]) {
    ([0x11 ^ tag; 32], [0x22 ^ tag; 32], [0xA5 ^ tag; 32])
}

#[test]
fn poseidon2_air_matches_native_p3_koalabear() {
    let input: [KoalaBear; 16] = core::array::from_fn(|i| KoalaBear::new((i as u32 + 1) * 123_457));
    let (cols, col_out) = fill_poseidon2_cols(input);
    let mut native = input;
    p3_koala_bear::default_koalabear_poseidon2_16().permute_mut(&mut native);
    assert_eq!(cols.ext_final[3], native);
    assert_eq!(col_out, native);
}

#[test]
fn ratchet_air_proves_and_verifies_blake3_and_shake256() {
    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(0);
    for (outer_hash, epoch_t, note_j) in [
        (OuterHash::Blake3, 1, 1),
        (OuterHash::Blake3, 12, 5),
        (OuterHash::Shake256, 1, 1),
        (OuterHash::Shake256, 8, 3),
    ] {
        let (c0, nullifier) =
            derive_channel_nullifier_bytes(&s0, epoch_t, note_j, 365, 32, &aud, &nonce, &cb);
        let stmt = RatchetPublicStatement {
            c0,
            epoch_t,
            note_j,
            t_max: 365,
            max_k: 32,
            aud_digest: aud,
            nonce_digest: nonce,
            channel_binding: cb,
            nullifier,
        };
        let witness = RatchetWitness { s0, note_j };
        let proof = prove_ratchet_spend(&witness, &stmt, outer_hash).expect("ratchet proof");
        verify_ratchet_spend(&proof, &stmt, Some(outer_hash)).expect("ratchet verify");
        // Verify GAP-002: changing public note_j invalidates the proof inside the AIR.
        let mut wrong_j = stmt.clone();
        wrong_j.note_j = if note_j == 1 { 2 } else { 1 };
        assert!(verify_ratchet_spend(&proof, &wrong_j, Some(outer_hash)).is_err());
    }
}

#[test]
fn folded_epoch_checkpoints_advance_zeroize_and_verify_spend_step() {
    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(1);
    for outer_hash in [OuterHash::Blake3, OuterHash::Shake256] {
        let (mut s_cur, mut cp) = init_epoch_checkpoint(s0, 365, 16, outer_hash).unwrap();
        for expected_ep in 1..=5u32 {
            let mut s_shadow = s_cur;
            let next_cp = advance_epoch_checkpoint(&mut s_shadow, &cp).unwrap();
            // advance_epoch_checkpoint immediately overwrites s_shadow with S_{t} after zeroizing S_{t-1};
            // confirm s_shadow == S_t != S_{t-1} and verify_epoch_checkpoint passes cleanly.
            assert_ne!(s_shadow, s_cur);
            verify_epoch_checkpoint(&next_cp).unwrap();
            s_cur = s_shadow;
            cp = next_cp;
            assert_eq!(cp.epoch_t, expected_ep);
        }

        let c0_kb = enroll_root_secret(&s0, 365, 16);
        let n_tj = derive_note_secret(&s_cur, 7, 5, &c0_kb);
        let eta = derive_channel_nullifier_kb(&n_tj, &aud, &nonce, &cb);
        let expected_com = kb8_to_bytes32(&commit_epoch_state(&s_cur, 5, &c0_kb));
        assert_eq!(cp.state_commit, expected_com);

        let stmt = SpendStepStatement {
            c0: cp.c0,
            epoch_state_commit: cp.state_commit,
            epoch_t: 5,
            note_j: 7,
            t_max: 365,
            max_k: 16,
            aud_digest: aud,
            nonce_digest: nonce,
            channel_binding: cb,
            nullifier: kb8_to_bytes32(&eta),
        };
        let sp_proof = prove_spend_step(&s_cur, 7, &stmt, outer_hash).unwrap();
        verify_spend_step(&sp_proof, &stmt, Some(outer_hash)).unwrap();
        let mut bad_sp_stmt = stmt.clone();
        bad_sp_stmt.note_j = 1;
        assert!(verify_spend_step(&sp_proof, &bad_sp_stmt, Some(outer_hash)).is_err());
    }
}

#[test]
fn adversarial_zero_trace_and_forged_nullifier_rejected() {
    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(2);
    let (c0, _real_eta) = derive_channel_nullifier_bytes(&s0, 2, 1, 365, 16, &aud, &nonce, &cb);

    // 1. Canonical empty/zero CBOR proof against fake_eta = [0x1E; 32] (canonical < p limbs) must fail closed
    let mut fake_eta = [0x1Eu8; 32];
    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: 2,
        note_j: 1,
        t_max: 365,
        max_k: 16,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: fake_eta,
    };
    let forged_zero_proof = RatchetSpendProof {
        outer_hash: OuterHash::Blake3,
        proof_cbor: vec![0x80], // empty array / zero trace payload
    };
    assert!(verify_ratchet_spend(&forged_zero_proof, &stmt, None).is_err());

    // 2. Taking a REAL valid proof and substituting fake_eta (or [0xDE; 32]) in public statement must fail
    let (_, valid_eta) = derive_channel_nullifier_bytes(&s0, 2, 1, 365, 16, &aud, &nonce, &cb);
    let valid_stmt = RatchetPublicStatement {
        nullifier: valid_eta,
        ..stmt.clone()
    };
    let valid_proof = prove_ratchet_spend(&RatchetWitness { s0, note_j: 1 }, &valid_stmt, OuterHash::Blake3)
        .unwrap();

    fake_eta = [0xDE; 32]; // exact Gate 4 audit payload
    let forged_stmt_de = RatchetPublicStatement {
        nullifier: fake_eta,
        ..valid_stmt.clone()
    };
    assert!(verify_ratchet_spend(&valid_proof, &forged_stmt_de, None).is_err());

    let mut tweaked_eta = valid_eta;
    tweaked_eta[0] ^= 0x01;
    let forged_stmt_1bit = RatchetPublicStatement {
        nullifier: tweaked_eta,
        ..valid_stmt
    };
    assert!(matches!(
        verify_ratchet_spend(&valid_proof, &forged_stmt_1bit, None),
        Err(StarkError::VerificationFailed(_))
    ));
}

#[test]
fn adversarial_velocity_and_horizon_breaches_fail_closed() {
    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(3);
    let t_max = 10u32;
    let max_k = 4u32;

    // Velocity breach: j = max_k + 1 = 5
    let (c0, eta_over_k) =
        derive_channel_nullifier_bytes(&s0, 3, max_k + 1, t_max, max_k, &aud, &nonce, &cb);
    let vel_stmt = RatchetPublicStatement {
        c0,
        epoch_t: 3,
        note_j: max_k + 1,
        t_max,
        max_k,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta_over_k,
    };
    assert!(matches!(
        prove_ratchet_spend(&RatchetWitness { s0, note_j: max_k + 1 }, &vel_stmt, OuterHash::Blake3),
        Err(StarkError::InvalidParameter(_)) | Err(StarkError::ConstraintViolation(_))
    ));
    let mut zero_stmt = vel_stmt.clone();
    zero_stmt.note_j = 1;
    assert!(matches!(
        prove_ratchet_spend(&RatchetWitness { s0, note_j: 0 }, &zero_stmt, OuterHash::Blake3),
        Err(StarkError::ConstraintViolation(_))
    ));

    // Horizon breach: epoch_t = t_max + 1 = 11
    let (_, eta_over_t) =
        derive_channel_nullifier_bytes(&s0, t_max + 1, 1, t_max, max_k, &aud, &nonce, &cb);
    let hor_stmt = RatchetPublicStatement {
        c0,
        epoch_t: t_max + 1,
        note_j: 1,
        t_max,
        max_k,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta_over_t,
    };
    assert!(prove_ratchet_spend(&RatchetWitness { s0, note_j: 1 }, &hor_stmt, OuterHash::Blake3).is_err());

    // SpendStepAir velocity breach
    let c0_kb = enroll_root_secret(&s0, t_max, max_k);
    let s1 = step_epoch_secret(&s0, 1, &c0_kb);
    let com1 = kb8_to_bytes32(&commit_epoch_state(&s1, 1, &c0_kb));
    let n5 = derive_note_secret(&s1, max_k + 1, 1, &c0_kb);
    let eta5 = kb8_to_bytes32(&derive_channel_nullifier_kb(&n5, &aud, &nonce, &cb));
    let sp_stmt = SpendStepStatement {
        c0,
        epoch_state_commit: com1,
        epoch_t: 1,
        note_j: max_k,
        t_max,
        max_k,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta5,
    };
    assert!(matches!(
        prove_spend_step(&s1, max_k + 1, &sp_stmt, OuterHash::Blake3),
        Err(StarkError::ConstraintViolation(_))
    ));
}

#[test]
fn adversarial_one_bit_context_mutation_invalidates_proof_and_nullifier() {
    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(4);
    let (c0, eta) = derive_channel_nullifier_bytes(&s0, 3, 2, 30, 8, &aud, &nonce, &cb);
    let stmt = RatchetPublicStatement {
        c0,
        epoch_t: 3,
        note_j: 2,
        t_max: 30,
        max_k: 8,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };
    let proof = prove_ratchet_spend(&RatchetWitness { s0, note_j: 2 }, &stmt, OuterHash::Blake3)
        .unwrap();

    // Flip 1 bit in aud, nonce, or cb -> proof verification fails AND derived nullifier changes
    let mut bad_aud = aud;
    bad_aud[0] ^= 0x01;
    let (_, eta_bad_aud) = derive_channel_nullifier_bytes(&s0, 3, 2, 30, 8, &bad_aud, &nonce, &cb);
    assert_ne!(eta_bad_aud, eta);
    assert!(verify_ratchet_spend(
        &proof,
        &RatchetPublicStatement {
            aud_digest: bad_aud,
            ..stmt.clone()
        },
        None
    )
    .is_err());

    let mut bad_nonce = nonce;
    bad_nonce[15] ^= 0x80;
    let (_, eta_bad_nonce) = derive_channel_nullifier_bytes(&s0, 3, 2, 30, 8, &aud, &bad_nonce, &cb);
    assert_ne!(eta_bad_nonce, eta);
    assert!(verify_ratchet_spend(
        &proof,
        &RatchetPublicStatement {
            nonce_digest: bad_nonce,
            ..stmt.clone()
        },
        None
    )
    .is_err());

    let mut bad_cb = cb;
    bad_cb[31] ^= 0x01;
    let (_, eta_bad_cb) = derive_channel_nullifier_bytes(&s0, 3, 2, 30, 8, &aud, &nonce, &bad_cb);
    assert_ne!(eta_bad_cb, eta);
    assert!(verify_ratchet_spend(
        &proof,
        &RatchetPublicStatement {
            channel_binding: bad_cb,
            ..stmt
        },
        None
    )
    .is_err());
}

#[test]
fn gap_019_fri_is_128_bit_and_malformed_stark_cbor_never_panics() {
    assert!(
        FRI_CONJECTURED_SECURITY_BITS >= 128,
        "FRI conjectured soundness must be >= 128 bits, got {}",
        FRI_CONJECTURED_SECURITY_BITS
    );

    let s0 = test_s0();
    let (aud, nonce, cb) = test_ctx(9);
    let (c0, eta) = derive_channel_nullifier_bytes(&s0, 1, 1, 16, 4, &aud, &nonce, &cb);
    let r_stmt = RatchetPublicStatement {
        c0,
        epoch_t: 1,
        note_j: 1,
        t_max: 16,
        max_k: 4,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };
    let s_stmt = SpendStepStatement {
        c0,
        epoch_state_commit: c0,
        epoch_t: 1,
        note_j: 1,
        t_max: 16,
        max_k: 4,
        aud_digest: aud,
        nonce_digest: nonce,
        channel_binding: cb,
        nullifier: eta,
    };

    // Valid proof mutated/truncated + oversized CBOR payloads must fail cleanly with 0 panics.
    let valid_r = prove_ratchet_spend(&RatchetWitness { s0, note_j: 1 }, &r_stmt, OuterHash::Blake3)
        .expect("prove ratchet");
    let trunc_len = valid_r.proof_cbor.len() / 2;
    let payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xFF, 0xFE, 0x00],
        valid_r.proof_cbor[..trunc_len].to_vec(),
        vec![0x81u8; MAX_STARK_PROOF_CBOR_BYTES + 1],
        // Extra bytes after a valid proof, and huge lengths where a list begins.
        [valid_r.proof_cbor.as_slice(), &[0]].concat(),
        vec![0xFFu8; 4096],
    ];
    for cbor in payloads {
        for outer_hash in [OuterHash::Blake3, OuterHash::Shake256] {
            let malformed = RatchetSpendProof {
                outer_hash,
                proof_cbor: cbor.clone(),
            };
            assert!(verify_ratchet_spend(&malformed, &r_stmt, None).is_err());
            assert!(verify_spend_step(&malformed, &s_stmt, None).is_err());
        }
    }

    // One changed byte anywhere must break the proof.
    let len = valid_r.proof_cbor.len();
    for i in 0..200 {
        let mut changed = valid_r.clone();
        changed.proof_cbor[i * (len - 1) / 199] ^= 1 << (i % 8);
        assert!(verify_ratchet_spend(&changed, &r_stmt, None).is_err(), "byte {i} of 200");
    }
}
