use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use torn_note_trust_log::policy::{BatchManifest, DelegationCert, TrustLogEvent};
use torn_note_trust_log::server::{serve_blocking, SharedLogState};
use torn_note_trust_log::service::TrustLog;
use torn_note_trust_log::witness::{Witness, WitnessPolicy};

fn deterministic_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn main() {
    let origin = "torn-note.example/trust-log/v1";
    let root_sk = deterministic_key(1);
    let log_sk = deterministic_key(2);
    let delegate_sk = deterministic_key(3);

    // 4 witnesses tolerating f = 1 Byzantine fault require k >= 3 (2*3 = 6 > 4 + 1 = 5).
    let mut witnesses = vec![
        Witness::new("w0", deterministic_key(10)),
        Witness::new("w1", deterministic_key(11)),
        Witness::new("w2", deterministic_key(12)),
        Witness::new("w3", deterministic_key(13)),
    ];
    let log_pk = log_sk.verifying_key().to_bytes();
    for w in &mut witnesses {
        w.register_log(origin, log_pk);
    }

    let witness_policy = WitnessPolicy {
        witnesses: witnesses.iter().map(Witness::info).collect(),
        quorum_k: 3,
        max_byzantine_f: 1,
        max_checkpoint_age_ms: 60_000,
    };

    let mut log = TrustLog::new(origin, log_sk, root_sk.verifying_key().to_bytes(), witness_policy)
        .expect("valid policy");

    let now_ms = 1_780_000_000_000;
    let cert = DelegationCert::sign(
        &root_sk,
        "delegate-acme",
        delegate_sk.verifying_key().to_bytes(),
        100,
        4,
        "inr:treasury-v1",
        now_ms + 3_600_000,
        1,
    );
    let mut wrefs: Vec<&mut Witness> = witnesses.iter_mut().collect();
    log.append_with_witnesses(TrustLogEvent::Delegate(cert), &mut wrefs, now_ms)
        .expect("append cert");

    let batch = BatchManifest::sign(
        &delegate_sk,
        "delegate-acme",
        "batch-000",
        0,
        64,
        [0x42u8; 32],
    );
    let appended = log
        .append_with_witnesses(TrustLogEvent::Batch(batch), &mut wrefs, now_ms + 100)
        .expect("append batch");

    println!(
        "TrustLog booted: origin={}, tree_size={}, root={}, receipt_bytes={}",
        log.origin(),
        log.tree_size(),
        hex::encode(appended.checkpoint_bundle.checkpoint.root_hash),
        appended.receipt_cbor.len()
    );

    if let Ok(addr) = std::env::var("TRUST_LOG_LISTEN") {
        let state = Arc::new(Mutex::new(SharedLogState { log, witnesses }));
        println!("Listening on http://{addr}");
        serve_blocking(&addr, state).expect("serve HTTP listener");
    }
}
