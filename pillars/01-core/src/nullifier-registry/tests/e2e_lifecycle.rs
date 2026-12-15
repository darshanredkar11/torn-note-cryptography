use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::server::{
    bind_and_serve_once_handle, AnchorHttpRequest, AnchorHttpResponse, SharedRegistryState,
    SpendHttpRequest,
};
use torn_note_nullifier_registry::shard::{route_shard, RegistryError, SpendReceipt, SpendStatus};
use torn_note_trust_log::cose::verify_inclusion_receipt;
use torn_note_trust_log::merkle::{hash_leaf, tlog_root, verify_inclusion};
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::server::SharedLogState;
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};

#[derive(Deserialize)]
struct GoldenVectorFile {
    #[serde(rename = "zkReference")]
    zk_reference: GoldenZkRef,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenZkRef {
    batch_id_utf8: String,
    note_count: u64,
    root_hex: String,
    nullifier_hex: String,
    tx_digest_hex: String,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    <[u8; 32]>::try_from(bytes.as_slice()).expect("32 bytes")
}

fn load_golden_vector() -> GoldenVectorFile {
    let path = [
        Path::new("../vectors/v1_golden.json"),
        Path::new("../../vectors/v1_golden.json"),
        Path::new("../../../vectors/v1_golden.json"),
        Path::new("../../../../vectors/v1_golden.json"),
        Path::new("vectors/v1_golden.json"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .expect("vectors/v1_golden.json not found");
    let raw = fs::read_to_string(path).expect("read golden vector");
    serde_json::from_str(&raw).expect("parse golden vector")
}

fn setup_trust_log(
    origin: &str,
    root_sk: &SigningKey,
    log_sk: SigningKey,
) -> (TrustLog, Vec<Witness>, WitnessPolicy) {
    let log_pk = log_sk.verifying_key().to_bytes();
    let witnesses: Vec<Witness> = [10u8, 11, 12, 13]
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let mut w = Witness::new(format!("w{i}"), key(s));
            w.register_log(origin, log_pk);
            w
        })
        .collect();
    let policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };
    let log = TrustLog::new(
        origin,
        log_sk,
        root_sk.verifying_key().to_bytes(),
        policy.clone(),
    )
    .expect("valid policy");
    (log, witnesses, policy)
}

#[test]
fn shard_routing_and_spend_state_machine_invariants() {
    let shard_keys = (0..8u8).map(|i| key(40 + i)).collect();
    let mut reg = NullifierRegistry::new("reg-v1", shard_keys).unwrap();

    let eta = [0x01, 0x02, 0x03, 0x05, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let expected_shard = u32::from_be_bytes([0x01, 0x02, 0x03, 0x05]) % 8;
    assert_eq!(route_shard(&eta, 8).unwrap(), expected_shard);
    assert_eq!(reg.shard_id_for(&eta), expected_shard);

    // Calling wrong shard directly rejects with WrongShard.
    let wrong_shard = (expected_shard + 1) % 8;
    assert!(matches!(
        reg.shard_mut(wrong_shard).unwrap().commit(eta, [0xaa; 32], "b0"),
        Err(RegistryError::WrongShard { expected, got }) if expected == expected_shard && got == wrong_shard
    ));

    // Unseen eta -> Consumed, commit_count = 1, signed receipt verifies.
    assert_eq!(reg.commit_count(&eta), 0);
    let tx1 = [0x11u8; 32];
    let r1 = reg.commit(eta, tx1, "b0").unwrap();
    r1.verify().unwrap();
    assert_eq!(r1.shard_id, expected_shard);
    assert_eq!(r1.shard_epoch, 0);
    assert_eq!(reg.commit_count(&eta), 1);
    assert_eq!(reg.get_record(&eta).unwrap().status, SpendStatus::Consumed);

    // Identical retry -> idempotent SpendReceipt, commit_count remains 1.
    let r1_retry = reg.commit(eta, tx1, "b0").unwrap();
    assert_eq!(r1_retry, r1);
    assert_eq!(reg.commit_count(&eta), 1);
    assert_eq!(reg.shard(expected_shard).unwrap().unanchored_count(), 1);

    // Different tx_digest -> DoubleSpendConflict, commit_count still 1.
    let tx2 = [0x22u8; 32];
    assert!(matches!(
        reg.commit(eta, tx2, "b0"),
        Err(RegistryError::DoubleSpendConflict { .. })
    ));
    assert_eq!(reg.commit_count(&eta), 1);
}

#[test]
fn end_to_end_golden_vector_issuance_spend_conflict_and_trust_log_anchor() {
    let golden = load_golden_vector();
    let batch_id = golden.zk_reference.batch_id_utf8;
    let batch_root = decode_32(&golden.zk_reference.root_hex);
    let eta = decode_32(&golden.zk_reference.nullifier_hex);
    let tx_digest = decode_32(&golden.zk_reference.tx_digest_hex);

    let origin = "torn-note.example/e2e-v1";
    let root_sk = key(1);
    let log_sk = key(2);
    let log_pk = log_sk.verifying_key().to_bytes();
    let delegate_sk = key(3);
    let now_ms = 1_780_000_000_000u64;

    let (mut log, mut witnesses, witness_policy) = setup_trust_log(origin, &root_sk, log_sk);
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();

    // 1. Issue Tier-0 DelegationCert and append to witnessed TrustLog.
    let cert = DelegationCert::sign(
        &root_sk,
        "delegate-golden",
        delegate_sk.verifying_key().to_bytes(),
        10,
        4,
        "eur:golden-v1",
        now_ms + 3_600_000,
        1,
    );
    let cert_entry = log
        .append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms)
        .unwrap();
    verify_inclusion_receipt(
        &cert_entry.receipt_cbor,
        &cert_entry.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 1,
    )
    .unwrap();

    // 2. Issue Tier-1 BatchManifest committing golden ZK root & noteCount and verify RFC 9942 receipt.
    let batch = BatchManifest::sign(
        &delegate_sk,
        "delegate-golden",
        &batch_id,
        0,
        golden.zk_reference.note_count,
        batch_root,
    );
    let batch_entry = log
        .append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, now_ms + 10)
        .unwrap();
    let verified_batch_vdp = verify_inclusion_receipt(
        &batch_entry.receipt_cbor,
        &batch_entry.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 11,
    )
    .unwrap();
    assert_eq!(verified_batch_vdp.leaf_index, 1);

    // 3. Spend the golden nullifier against the deterministic shard in NullifierRegistry.
    let num_shards = 4u32;
    let shard_keys: Vec<SigningKey> = (0..num_shards).map(|i| key(60 + i as u8)).collect();
    let expected_shard =
        u32::from_be_bytes([eta[0], eta[1], eta[2], eta[3]]) % num_shards;
    let mut registry = NullifierRegistry::new("registry-golden", shard_keys).unwrap();
    assert_eq!(registry.shard_id_for(&eta), expected_shard);

    let spend_receipt = registry.commit(eta, tx_digest, &batch_id).unwrap();
    spend_receipt.verify().unwrap();
    assert_eq!(spend_receipt.shard_id, expected_shard);
    assert_eq!(spend_receipt.shard_epoch, 0);
    assert_eq!(registry.commit_count(&eta), 1);

    // 4. Confirm idempotent retry and double-spend rejection.
    let retry_receipt = registry.commit(eta, tx_digest, &batch_id).unwrap();
    assert_eq!(retry_receipt, spend_receipt);
    assert_eq!(registry.commit_count(&eta), 1);

    let mut forged_tx = tx_digest;
    forged_tx[0] ^= 0x01;
    assert!(matches!(
        registry.commit(eta, forged_tx, &batch_id),
        Err(RegistryError::DoubleSpendConflict { .. })
    ));

    // 5. Anchor the shard's newly consumed nullifier root back into TrustLog & verify receipt.
    let anchored = registry
        .anchor_spend_batch(expected_shard, &mut log, &mut wrefs, now_ms + 20)
        .unwrap();
    assert_eq!(anchored.anchor.shard_id, expected_shard);
    assert_eq!(anchored.anchor.epoch, 0);
    assert_eq!(anchored.anchor.nullifier_count, 1);
    assert_eq!(
        anchored.anchor.nullifier_root,
        tlog_root(&[hash_leaf(&eta)]).unwrap()
    );
    assert_eq!(registry.shard(expected_shard).unwrap().shard_epoch(), 1);
    assert_eq!(registry.shard(expected_shard).unwrap().unanchored_count(), 0);

    // Verify inclusion of the spent nullifier inside the anchored batch root.
    verify_inclusion(
        &hash_leaf(&eta),
        0,
        1,
        &[],
        &anchored.anchor.nullifier_root,
    )
    .unwrap();

    // Verify RFC 9942 COSE inclusion receipt of the SpendBatchAnchor in TrustLog.
    let anchor_vdp = verify_inclusion_receipt(
        &anchored.receipt_cbor,
        &anchored.statement_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 21,
    )
    .unwrap();
    assert_eq!(anchor_vdp.leaf_index, 2);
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
fn http_spend_idempotent_409_conflict_and_anchor_endpoint() {
    let golden = load_golden_vector();
    let eta = decode_32(&golden.zk_reference.nullifier_hex);
    let tx_digest = decode_32(&golden.zk_reference.tx_digest_hex);
    let batch_id = golden.zk_reference.batch_id_utf8;

    let origin = "torn-note.example/http-e2e";
    let root_sk = key(71);
    let log_sk = key(72);
    let log_pk = log_sk.verifying_key().to_bytes();
    let (log, witnesses, witness_policy) = setup_trust_log(origin, &root_sk, log_sk);
    let log_state = Arc::new(Mutex::new(SharedLogState { log, witnesses }));

    let num_shards = 4u32;
    let shard_id = u32::from_be_bytes([eta[0], eta[1], eta[2], eta[3]]) % num_shards;
    let registry = NullifierRegistry::new(
        "http-registry",
        (0..num_shards).map(|i| key(80 + i as u8)).collect(),
    )
    .unwrap();

    let reg_state = Arc::new(Mutex::new(SharedRegistryState {
        registry,
        log_state,
    }));
    let (addr, _handle) = bind_and_serve_once_handle("127.0.0.1:0", reg_state.clone()).unwrap();

    // 1. Initial spend -> 200 OK + signed SpendReceipt.
    let req_body = serde_json::to_vec(&SpendHttpRequest {
        eta_hex: hex::encode(eta),
        tx_digest_hex: hex::encode(tx_digest),
        batch_id: batch_id.clone(),
    })
    .unwrap();
    let (st1, body1) = http_request(&addr, "POST", "/spend", Some(&req_body));
    assert_eq!(st1, 200);
    let receipt1: SpendReceipt = serde_json::from_slice(&body1).unwrap();
    receipt1.verify().unwrap();
    assert_eq!(receipt1.shard_id, shard_id);

    // 2. Identical retry -> 200 OK with identical SpendReceipt.
    let (st_retry, body_retry) = http_request(&addr, "POST", "/spend", Some(&req_body));
    assert_eq!(st_retry, 200);
    let receipt_retry: SpendReceipt = serde_json::from_slice(&body_retry).unwrap();
    assert_eq!(receipt_retry, receipt1);

    // 3. Conflicting tx_digest -> 409 Conflict.
    let mut bad_tx = tx_digest;
    bad_tx[31] ^= 0xff;
    let conflict_body = serde_json::to_vec(&SpendHttpRequest {
        eta_hex: hex::encode(eta),
        tx_digest_hex: hex::encode(bad_tx),
        batch_id,
    })
    .unwrap();
    let (st_conflict, _) = http_request(&addr, "POST", "/spend", Some(&conflict_body));
    assert_eq!(st_conflict, 409);

    // 4. Anchor shard epoch -> 200 OK + verifiable TrustLog receipt.
    let now_ms = 2_000_000u64;
    let anchor_body = serde_json::to_vec(&AnchorHttpRequest { now_ms }).unwrap();
    let (st_anchor, body_anchor) = http_request(
        &addr,
        "POST",
        &format!("/shards/{shard_id}/anchor"),
        Some(&anchor_body),
    );
    assert_eq!(st_anchor, 200);
    let anchored: AnchorHttpResponse = serde_json::from_slice(&body_anchor).unwrap();
    assert_eq!(anchored.shard_id, shard_id);
    assert_eq!(anchored.epoch, 0);
    assert_eq!(anchored.nullifier_count, 1);

    let rcpt_cbor = hex::decode(&anchored.receipt_cbor_hex).unwrap();
    let stmt_bytes = hex::decode(&anchored.statement_hex).unwrap();
    verify_inclusion_receipt(
        &rcpt_cbor,
        &stmt_bytes,
        origin,
        &log_pk,
        &witness_policy,
        now_ms + 1,
    )
    .unwrap();
}
