use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use ciborium::value::Value;
use ed25519_dalek::{Signer, SigningKey};
use torn_note_trust_log::cose::{
    verify_inclusion_receipt, COSE_HEADER_VDP, COSE_HEADER_VDS, COSE_SIGN1_TAG, VDS_RFC9162_SHA256,
};
use torn_note_trust_log::merkle::{
    compute_tile, hash_leaf, hash_node, largest_pow2_lt, prove_consistency, prove_inclusion,
    tile_path, tlog_root, verify_consistency, verify_inclusion, Digest, MerkleError, TILE_WIDTH,
};
use torn_note_trust_log::policy::{
    BatchManifest, DelegationCert, PolicyError, RevocationEvent, TrustLogEvent,
};
use torn_note_trust_log::server::{
    bind_and_serve_once_handle, AddCheckpointHttpRequest, AppendEntryHttpRequest,
    AppendEntryHttpResponse, SharedLogState,
};
use torn_note_trust_log::service::{ServiceError, TrustLog};
use torn_note_trust_log::witness::{
    verify_witness_quorum, Checkpoint, Witness, WitnessError, WitnessPolicy,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn setup_witnesses(origin: &str, log_pk: [u8; 32], seeds: &[u8]) -> Vec<Witness> {
    seeds
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("w{i}"), key(s));
            w.register_log(origin, log_pk);
            w
        })
        .collect()
}

#[test]
fn log_crhf_disjoint_and_consistency_sound_for_all_sizes() {
    let a = hash_leaf(b"entry-a");
    let b = hash_leaf(b"entry-b");
    let mut concat = Vec::with_capacity(64);
    concat.extend_from_slice(&a);
    concat.extend_from_slice(&b);
    assert_ne!(hash_leaf(&concat), hash_node(&a, &b));

    assert_eq!(largest_pow2_lt(2), 1);
    assert_eq!(largest_pow2_lt(3), 2);
    assert_eq!(largest_pow2_lt(4), 2);
    assert_eq!(largest_pow2_lt(5), 4);
    assert_eq!(largest_pow2_lt(8), 4);
    assert_eq!(largest_pow2_lt(9), 8);

    let leaves: Vec<Digest> = (0..17u8).map(|i| hash_leaf(&[i])).collect();
    for new_size in 1..=leaves.len() {
        let new_root = tlog_root(&leaves[..new_size]).unwrap();
        for idx in 0..new_size {
            let inc = prove_inclusion(&leaves[..new_size], idx).unwrap();
            verify_inclusion(&leaves[idx], idx, new_size, &inc, &new_root).unwrap();

            // Wrong leaf fails inclusion.
            let wrong_leaf = hash_leaf(b"wrong");
            assert_eq!(
                verify_inclusion(&wrong_leaf, idx, new_size, &inc, &new_root),
                Err(MerkleError::InvalidInclusionProof)
            );
        }
        for old_size in 1..=new_size {
            let old_root = tlog_root(&leaves[..old_size]).unwrap();
            let cproof = prove_consistency(&leaves[..new_size], old_size).unwrap();
            verify_consistency(old_size, &old_root, new_size, &new_root, &cproof).unwrap();

            // Tampering any proof hash fails consistency verification.
            if !cproof.is_empty() {
                let mut bad = cproof.clone();
                bad[0][0] ^= 0xff;
                assert_eq!(
                    verify_consistency(old_size, &old_root, new_size, &new_root, &bad),
                    Err(MerkleError::InvalidConsistencyProof)
                );
            }
        }
    }
}

#[test]
fn c2sp_tile_paths_and_partial_and_full_tiles() {
    assert_eq!(tile_path(0, 0, None).unwrap(), "tile/0/000");
    assert_eq!(tile_path(0, 1234, None).unwrap(), "tile/0/x001/234");
    assert_eq!(tile_path(1, 1_234_567, None).unwrap(), "tile/1/x001/x234/567");
    assert_eq!(tile_path(0, 0, Some(3)).unwrap(), "tile/0/000.p/3");

    let leaves: Vec<Digest> = (0..(TILE_WIDTH + 4)).map(|i| hash_leaf(&i.to_be_bytes())).collect();
    let full_tile0 = compute_tile(&leaves, 0, 0, None).unwrap();
    assert_eq!(full_tile0.len(), TILE_WIDTH);
    assert_eq!(full_tile0[7], leaves[7]);

    let partial_tile1 = compute_tile(&leaves, 0, 1, Some(4)).unwrap();
    assert_eq!(partial_tile1.len(), 4);
    assert_eq!(partial_tile1[3], leaves[TILE_WIDTH + 3]);

    // Level 1 tile 0 has 1 subtree of 256 leaves.
    let lvl1 = compute_tile(&leaves, 1, 0, Some(1)).unwrap();
    assert_eq!(lvl1.len(), 1);
    assert_eq!(lvl1[0], tlog_root(&leaves[..TILE_WIDTH]).unwrap());
}

#[test]
fn byzantine_quorum_rejects_two_k_gt_n_when_f_is_one() {
    // Matches `TrustLog.lean` `two_k_gt_n_insufficient_with_one_byzantine`:
    // n = 3, k = 2, f = 1 satisfies 2*k > n (4 > 3), NOT 2*k > n + f (4 <= 4).
    let witnesses = setup_witnesses("log.example", [7u8; 32], &[10, 11, 12]);
    let policy_3_2_1 = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 2,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };
    assert_eq!(
        policy_3_2_1.validate(),
        Err(WitnessError::InsufficientByzantineQuorum { k: 2, n: 3, f: 1 })
    );

    // n = 4, k = 3, f = 1 satisfies 2*3 = 6 > 4 + 1 = 5.
    let w4 = setup_witnesses("log.example", [7u8; 32], &[10, 11, 12, 13]);
    let policy_4_3_1 = WitnessPolicy {
        witnesses: w4.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };
    assert!(policy_4_3_1.validate().is_ok());
}

#[test]
fn witness_returns_409_conflict_on_equivocation_or_rollback_and_rejects_stale_checkpoints() {
    let origin = "torn-note.example/log";
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let mut w0 = Witness::new("w0", key(10));
    w0.register_log(origin, log_pk);

    let l0 = hash_leaf(b"stmt-0");
    let l1 = hash_leaf(b"stmt-1");
    let l1_fork = hash_leaf(b"stmt-1-fork");

    let r1 = tlog_root(&[l0]).unwrap();
    let cp1 = Checkpoint {
        origin: origin.to_string(),
        tree_size: 1,
        root_hash: r1,
        timestamp_ms: 1_000,
    };
    let sig1 = log_sk.sign(&cp1.canonical_bytes()).to_bytes().to_vec();
    let cosig1 = w0.add_checkpoint(&cp1, &sig1, 0, &[], 1_001).unwrap();

    // Split-view root at same size -> 409 Conflict.
    let cp1_fork = Checkpoint {
        origin: origin.to_string(),
        tree_size: 1,
        root_hash: hash_leaf(b"evil-0"),
        timestamp_ms: 1_002,
    };
    let sig1_fork = log_sk.sign(&cp1_fork.canonical_bytes()).to_bytes().to_vec();
    assert!(matches!(
        w0.add_checkpoint(&cp1_fork, &sig1_fork, 1, &[], 1_002),
        Err(WitnessError::Conflict409(_))
    ));

    // Forked extension fails consistency verification -> 409 Conflict.
    let r2_fork = tlog_root(&[hash_leaf(b"evil-0"), l1_fork]).unwrap();
    let cp2_fork = Checkpoint {
        origin: origin.to_string(),
        tree_size: 2,
        root_hash: r2_fork,
        timestamp_ms: 1_003,
    };
    let sig2_fork = log_sk.sign(&cp2_fork.canonical_bytes()).to_bytes().to_vec();
    let fake_cproof = prove_consistency(&[hash_leaf(b"evil-0"), l1_fork], 1).unwrap();
    assert!(matches!(
        w0.add_checkpoint(&cp2_fork, &sig2_fork, 1, &fake_cproof, 1_003),
        Err(WitnessError::Conflict409(_))
    ));

    // Valid append-only extension succeeds.
    let r2 = tlog_root(&[l0, l1]).unwrap();
    let cp2 = Checkpoint {
        origin: origin.to_string(),
        tree_size: 2,
        root_hash: r2,
        timestamp_ms: 1_004,
    };
    let sig2 = log_sk.sign(&cp2.canonical_bytes()).to_bytes().to_vec();
    let cproof = prove_consistency(&[l0, l1], 1).unwrap();
    w0.add_checkpoint(&cp2, &sig2, 1, &cproof, 1_004).unwrap();

    // Stale checkpoint rejected by freshness policy.
    let policy_1 = WitnessPolicy {
        witnesses: vec![w0.info()],
        quorum_k: 1,
        max_byzantine_f: 0,
        max_checkpoint_age_ms: 500,
    };
    assert!(matches!(
        verify_witness_quorum(&cp1, &[cosig1], &policy_1, 2_000),
        Err(WitnessError::StaleCheckpoint { .. })
    ));
}

#[test]
fn trust_log_enforces_rfc9943_quota_revocation_and_emits_verifiable_rfc9942_cose_receipts() {
    let origin = "torn-note.example/scitt/v1";
    let root_sk = key(1);
    let log_sk = key(2);
    let delegate_sk = key(3);
    let log_pk = log_sk.verifying_key().to_bytes();

    let mut witnesses = setup_witnesses(origin, log_pk, &[20, 21, 22, 23]);
    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 30_000,
    };

    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), witness_policy.clone())
        .unwrap();
    let now_ms = 5_000_000;

    let cert = DelegationCert::sign(
        &root_sk,
        "bank-in",
        delegate_sk.verifying_key().to_bytes(),
        10,
        2,
        "inr:payouts",
        now_ms + 100_000,
        1,
    );
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    log.append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms)
        .unwrap();

    // Reject over-quota batch (note_count 11 > max_note_count 10) without mutating log.
    let too_big = BatchManifest::sign(&delegate_sk, "bank-in", "b-big", 0, 11, [0x11u8; 32]);
    assert!(matches!(
        log.append_with_witnesses(TrustLogEvent::Batch(too_big), &mut wrefs, now_ms + 10),
        Err(ServiceError::Policy(PolicyError::NoteQuotaExceeded { .. }))
    ));
    assert_eq!(log.tree_size(), 1);

    // Reject skipped batch_seq (got 1 expected 0).
    let wrong_seq = BatchManifest::sign(&delegate_sk, "bank-in", "b-skip", 1, 5, [0x22u8; 32]);
    assert!(matches!(
        log.append_with_witnesses(TrustLogEvent::Batch(wrong_seq), &mut wrefs, now_ms + 10),
        Err(ServiceError::Policy(PolicyError::InvalidBatchSequence { expected: 0, got: 1 }))
    ));

    // Admit 2 valid batches -> cumulative issued_note_count = 7 + 8 = 15 <= 2 * 10 = 20.
    let b0 = BatchManifest::sign(&delegate_sk, "bank-in", "b-0", 0, 7, [0x33u8; 32]);
    let b1 = BatchManifest::sign(&delegate_sk, "bank-in", "b-1", 1, 8, [0x44u8; 32]);
    let app0 = log
        .append_with_witnesses(TrustLogEvent::Batch(b0), &mut wrefs, now_ms + 20)
        .unwrap();
    let app1 = log
        .append_with_witnesses(TrustLogEvent::Batch(b1), &mut wrefs, now_ms + 30)
        .unwrap();
    assert_eq!(log.policy().issued_batch_count("bank-in"), 2);
    assert_eq!(log.policy().issued_note_count("bank-in"), 15);

    // 3rd batch rejected by max_batches=2.
    let b2 = BatchManifest::sign(&delegate_sk, "bank-in", "b-2", 2, 1, [0x55u8; 32]);
    assert!(matches!(
        log.append_with_witnesses(TrustLogEvent::Batch(b2), &mut wrefs, now_ms + 40),
        Err(ServiceError::Policy(PolicyError::BatchQuotaExceeded { .. }))
    ));

    // Verify RFC 9942 COSE receipt wire layout (Tag 18, vds=395->1, vdp=396).
    let val: Value = ciborium::de::from_reader(app1.receipt_cbor.as_slice()).unwrap();
    match val {
        Value::Tag(COSE_SIGN1_TAG, inner) => match *inner {
            Value::Array(items) => {
                let prot_b = match &items[0] {
                    Value::Bytes(b) => b,
                    _ => panic!("expected bstr"),
                };
                let prot: Value = ciborium::de::from_reader(prot_b.as_slice()).unwrap();
                let prot_map = match prot {
                    Value::Map(m) => m,
                    _ => panic!("expected map"),
                };
                assert!(prot_map.iter().any(|(k, v)| {
                    matches!((k, v), (Value::Integer(ki), Value::Integer(vi))
                        if i128::from(*ki) == i128::from(COSE_HEADER_VDS)
                            && i128::from(*vi) == i128::from(VDS_RFC9162_SHA256))
                }));
                let unprot_map = match &items[1] {
                    Value::Map(m) => m,
                    _ => panic!("expected map"),
                };
                assert!(unprot_map.iter().any(|(k, _)| {
                    matches!(k, Value::Integer(ki) if i128::from(*ki) == i128::from(COSE_HEADER_VDP))
                }));
            }
            _ => panic!("expected array"),
        },
        _ => panic!("expected COSE_Sign1 tag 18"),
    }

    // Verify both entries' receipts cleanly.
    let verified1 = verify_inclusion_receipt(
        &app1.receipt_cbor,
        &app1.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 50,
    )
    .unwrap();
    assert_eq!(verified1.leaf_index, 2);

    // Receipt generated earlier for entry 0 also verifies independently against latest receipt.
    let refreshed0 = log.receipt_for_index(1).unwrap();
    let verified0 = verify_inclusion_receipt(
        &refreshed0,
        &app0.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 50,
    )
    .unwrap();
    assert_eq!(verified0.leaf_index, 1);

    // Substituting wrong statement bytes fails verification.
    assert!(verify_inclusion_receipt(
        &refreshed0,
        &app1.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 50,
    )
    .is_err());

    // Revoke delegation at epoch 1 -> fresh delegation at epoch 2 works, while revoked delegate at epoch 1 fails.
    let rev = RevocationEvent::sign(&root_sk, "bank-in", 1, "key rotation");
    log.append_with_witnesses(TrustLogEvent::Revoke(rev), &mut wrefs, now_ms + 60)
        .unwrap();
    let stale_cert = DelegationCert::sign(
        &root_sk,
        "bank-in",
        delegate_sk.verifying_key().to_bytes(),
        10,
        5,
        "inr:payouts",
        now_ms + 200_000,
        1,
    );
    assert!(matches!(
        log.append_with_witnesses(TrustLogEvent::Delegate(stale_cert), &mut wrefs, now_ms + 70),
        Err(ServiceError::Policy(PolicyError::DelegateRevoked { .. }))
    ));
}

fn http_request(addr: &str, method: &str, path: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let content_len = body.map(|b| b.len()).unwrap_or(0);
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {content_len}\r\n\r\n"
    );
    stream.write_all(header.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();

    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..sep]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[sep + 4..].to_vec())
}

#[test]
fn http_server_exposes_entries_receipts_tiles_and_witness_409_conflict() {
    let origin = "torn-note.example/http-v1";
    let root_sk = key(31);
    let log_sk = key(32);
    let delegate_sk = key(33);
    let log_pk = log_sk.verifying_key().to_bytes();

    let witnesses = setup_witnesses(origin, log_pk, &[40, 41, 42, 43]);
    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };
    let log = TrustLog::new(origin, log_sk.clone(), root_sk.verifying_key().to_bytes(), witness_policy.clone())
        .unwrap();

    let state = Arc::new(Mutex::new(SharedLogState { log, witnesses }));
    let (addr, _handle) = bind_and_serve_once_handle("127.0.0.1:0", state).unwrap();

    let now_ms = 9_000_000;
    let cert = DelegationCert::sign(
        &root_sk,
        "issuer-eu",
        delegate_sk.verifying_key().to_bytes(),
        50,
        3,
        "eur:sepa",
        now_ms + 100_000,
        1,
    );
    let req1 = serde_json::to_vec(&AppendEntryHttpRequest {
        event: TrustLogEvent::Delegate(cert),
        now_ms,
    })
    .unwrap();
    let (st1, _) = http_request(&addr, "POST", "/entries", Some(&req1));
    assert_eq!(st1, 200);

    let batch = BatchManifest::sign(&delegate_sk, "issuer-eu", "eu-001", 0, 25, [0x7au8; 32]);
    let req2 = serde_json::to_vec(&AppendEntryHttpRequest {
        event: TrustLogEvent::Batch(batch),
        now_ms: now_ms + 50,
    })
    .unwrap();
    let (st2, body2) = http_request(&addr, "POST", "/entries", Some(&req2));
    assert_eq!(st2, 200);
    let appended: AppendEntryHttpResponse = serde_json::from_slice(&body2).unwrap();
    assert_eq!(appended.leaf_index, 1);
    assert_eq!(appended.tree_size, 2);

    // Fetch RFC 9942 binary COSE receipt and verify it against the statement bytes.
    let (st_rcpt, rcpt_bytes) = http_request(&addr, "GET", "/receipt/1", None);
    assert_eq!(st_rcpt, 200);
    let stmt_bytes = hex::decode(&appended.statement_hex).unwrap();
    verify_inclusion_receipt(
        &rcpt_bytes,
        &stmt_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 60,
    )
    .unwrap();

    // Fetch partial C2SP level-0 tile of width 2 -> 64 bytes (2 x 32-byte leaf hashes).
    let (st_tile, tile_bytes) = http_request(&addr, "GET", "/tile/0/000.p/2", None);
    assert_eq!(st_tile, 200);
    assert_eq!(tile_bytes.len(), 64);

    // Attempt equivocating checkpoint against witness 0 -> 409 Conflict.
    let fork_cp = Checkpoint {
        origin: origin.to_string(),
        tree_size: 2,
        root_hash: [0xeeu8; 32],
        timestamp_ms: now_ms + 70,
    };
    let fork_sig = log_sk.sign(&fork_cp.canonical_bytes()).to_bytes();
    let w_req = serde_json::to_vec(&AddCheckpointHttpRequest {
        checkpoint: fork_cp,
        log_signature_hex: hex::encode(fork_sig),
        old_size: 2,
        consistency_proof_hex: vec![],
        now_ms: now_ms + 70,
    })
    .unwrap();
    let (st_w, _) = http_request(&addr, "POST", "/witness/0/add-checkpoint", Some(&w_req));
    assert_eq!(st_w, 409);
}

#[test]
fn xmss_mt_fors_signs_100_checkpoints_without_leaf_reuse_and_fails_closed_at_limit() {
    use std::collections::HashSet;
    use torn_note_trust_log::pqc::{PqcError, PqSigningKey, PQ_SCHEME_XMSS_FORS, XMSS_TOTAL_LEAVES};

    let sk = PqSigningKey::from_seed([0xA7; 32]);
    let pk = sk.public_key();
    let mut seen_indices = HashSet::new();

    for seq in 0..100usize {
        let cp = Checkpoint {
            origin: "https://tlog.xmss-test.local/v1".to_string(),
            tree_size: seq + 1,
            root_hash: [(seq & 0xff) as u8; 32],
            timestamp_ms: 1_796_000_000_000 + seq as u64,
        };
        let msg = cp.canonical_bytes();
        let sig = sk.try_sign(&msg).expect("100 XMSS signatures succeed");
        assert_eq!(sig.scheme, PQ_SCHEME_XMSS_FORS);
        assert!(
            seen_indices.insert(sig.leaf_index),
            "reused one-time leaf index {}",
            sig.leaf_index
        );
        pk.verify(&msg, &sig).expect("verify XMSS checkpoint");
    }
    assert_eq!(sk.next_leaf_index(), 100);
    assert_eq!(sk.remaining_signatures(), XMSS_TOTAL_LEAVES - 100);

    // Exhaustion check at 65,535 -> 65,536 fails closed
    let near_end = PqSigningKey::from_seed_at_index([0xA7; 32], XMSS_TOTAL_LEAVES - 1);
    let last_sig = near_end.try_sign(b"last-valid").expect("leaf 65535 valid");
    assert_eq!(last_sig.leaf_index, XMSS_TOTAL_LEAVES - 1);
    pk.verify(b"last-valid", &last_sig).unwrap();
    assert_eq!(near_end.try_sign(b"overflow"), Err(PqcError::KeyExhausted));
}

#[test]
fn gap_021_witness_quorum_rejects_future_timestamp_and_duplicate_keys() {
    use ed25519_dalek::Signer;
    use torn_note_trust_log::pqc::HybridKeypair;
    use torn_note_trust_log::witness::{
        verify_witness_quorum, WitnessCosignature, WitnessError, WitnessInfo, MAX_FUTURE_SKEW_MS,
    };

    let origin = "torn-note.example/gap021";
    let log_sk = key(70);
    let log_pk = log_sk.verifying_key().to_bytes();
    let now_ms = 1_796_000_000_000u64;

    let mut w0 = Witness::new("w0", key(71));
    let mut w1 = Witness::new("w1", key(72));
    let mut w2 = Witness::new("w2", key(73));
    w0.register_log(origin, log_pk);
    w1.register_log(origin, log_pk);
    w2.register_log(origin, log_pk);
    let policy = WitnessPolicy {
        witnesses: vec![w0.info(), w1.info(), w2.info()],
        quorum_k: 2,
        max_byzantine_f: 0,
        max_checkpoint_age_ms: 60_000,
    };

    // 1. Future-dated immortal checkpoint (u64::MAX and beyond MAX_FUTURE_SKEW_MS) must be rejected.
    let future_cp = Checkpoint {
        origin: origin.to_string(),
        tree_size: 1,
        root_hash: [0x11; 32],
        timestamp_ms: u64::MAX,
    };
    let future_log_sig = log_sk.sign(&future_cp.canonical_bytes()).to_bytes();
    let c0 = w0
        .add_checkpoint(&future_cp, &future_log_sig, 0, &[], now_ms)
        .unwrap();
    let c1 = w1
        .add_checkpoint(&future_cp, &future_log_sig, 0, &[], now_ms)
        .unwrap();
    assert!(matches!(
        verify_witness_quorum(&future_cp, &[c0, c1], &policy, now_ms),
        Err(WitnessError::FutureTimestamp { .. })
    ));

    // Future-dated cosignature beyond MAX_FUTURE_SKEW_MS cannot count toward quorum.
    let ok_cp = Checkpoint {
        origin: origin.to_string(),
        tree_size: 2,
        root_hash: [0x22; 32],
        timestamp_ms: now_ms,
    };
    let future_cosig_ts = now_ms + MAX_FUTURE_SKEW_MS + 1;
    let bad_cosig0 = WitnessCosignature {
        witness_id: "w0".to_string(),
        timestamp_ms: future_cosig_ts,
        signature: key(71)
            .sign(&WitnessCosignature::canonical_signing_bytes(&ok_cp, future_cosig_ts))
            .to_bytes()
            .to_vec(),
        pq_signature: None,
    };
    let good_cosig1 = WitnessCosignature {
        witness_id: "w1".to_string(),
        timestamp_ms: now_ms,
        signature: key(72)
            .sign(&WitnessCosignature::canonical_signing_bytes(&ok_cp, now_ms))
            .to_bytes()
            .to_vec(),
        pq_signature: None,
    };
    assert!(matches!(
        verify_witness_quorum(&ok_cp, &[bad_cosig0, good_cosig1], &policy, now_ms),
        Err(WitnessError::QuorumNotMet {
            required: 2,
            verified: 1
        })
    ));

    // 2. Duplicate PqPublicKey across two distinct witness_ids must fail policy validation.
    let shared_pq = HybridKeypair::from_seed([0x88; 32]).pq.public_key();
    let dup_pq_policy = WitnessPolicy {
        witnesses: vec![
            WitnessInfo {
                witness_id: "dup-a".to_string(),
                public_key: key(81).verifying_key().to_bytes(),
                pq_public_key: Some(shared_pq.clone()),
            },
            WitnessInfo {
                witness_id: "dup-b".to_string(),
                public_key: key(82).verifying_key().to_bytes(),
                pq_public_key: Some(shared_pq),
            },
        ],
        quorum_k: 2,
        max_byzantine_f: 0,
        max_checkpoint_age_ms: 60_000,
    };
    assert!(matches!(
        dup_pq_policy.validate(),
        Err(WitnessError::InvalidPolicy(_))
    ));
}
