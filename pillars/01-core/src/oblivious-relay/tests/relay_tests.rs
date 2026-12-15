use torn_note_oblivious_relay::{
    seal_challenge_envelope, verify_three_factor_bundle, BlindRelay, CanonicalTxPreview,
    FactorDevice, FactorRole, RelayError,
};

fn honest_preview() -> CanonicalTxPreview {
    CanonicalTxPreview {
        batch_id: "batch-v2-pqc-01".to_string(),
        merkle_root: [0x11; 32],
        recipient: "US89-SUPPLIER-4821".to_string(),
        amount_minor: 2_500_000,
        currency: "USD".to_string(),
        nonce_hex: "deadbeef01020304".to_string(),
        expires_at_ms: 1_900_000_000_000,
    }
}

#[test]
fn oblivious_relay_forwards_opaque_envelopes_without_leaking_plaintext() {
    let preview = honest_preview();
    let k_m = [0x21; 32];
    let k_a = [0x22; 32];
    let k_b = [0x23; 32];

    let dev_m = FactorDevice::new(FactorRole::Master, k_m, [0xA1; 32]);
    let dev_a = FactorDevice::new(FactorRole::HalfA, k_a, [0xA2; 32]);
    let dev_b = FactorDevice::new(FactorRole::HalfB, k_b, [0xA3; 32]);

    let mut relay = BlindRelay::new();
    relay.submit_opaque(seal_challenge_envelope(&k_m, FactorRole::Master, [1; 16], &preview));
    relay.submit_opaque(seal_challenge_envelope(&k_a, FactorRole::HalfA, [2; 16], &preview));
    relay.submit_opaque(seal_challenge_envelope(&k_b, FactorRole::HalfB, [3; 16], &preview));

    // Relay sees ZERO plaintext recipient, currency, or batch identifiers!
    let relay_mem = relay.opaque_snapshot_json();
    assert!(!relay_mem.contains("US89-SUPPLIER-4821"));
    assert!(!relay_mem.contains("2500000"));
    assert!(!relay_mem.contains("batch-v2-pqc-01"));

    let sig_m = dev_m
        .review_and_sign(relay.fetch_for_device(FactorRole::Master).unwrap(), &preview)
        .unwrap();
    let sig_a = dev_a
        .review_and_sign(relay.fetch_for_device(FactorRole::HalfA).unwrap(), &preview)
        .unwrap();
    let sig_b = dev_b
        .review_and_sign(relay.fetch_for_device(FactorRole::HalfB).unwrap(), &preview)
        .unwrap();

    verify_three_factor_bundle(
        &preview,
        &dev_m.public_key(),
        &dev_a.public_key(),
        &dev_b.public_key(),
        &sig_m,
        &sig_a,
        &sig_b,
    )
    .unwrap();
}

#[test]
fn catches_coordinator_recipient_swap_and_tampered_relay_ciphertext() {
    let preview = honest_preview();
    let mut evil_preview = preview.clone();
    evil_preview.recipient = "US89-ATTACKER-9137".to_string();

    let k_b = [0x33; 32];
    let dev_b = FactorDevice::new(FactorRole::HalfB, k_b, [0xB3; 32]);
    let mut relay = BlindRelay::new();

    // Coordinator swaps recipient inside Half B's sealed envelope
    relay.submit_opaque(seal_challenge_envelope(&k_b, FactorRole::HalfB, [9; 16], &evil_preview));
    let err = dev_b
        .review_and_sign(relay.fetch_for_device(FactorRole::HalfB).unwrap(), &preview)
        .unwrap_err();
    assert_eq!(
        err,
        RelayError::BlindSigningMismatch {
            role: FactorRole::HalfB,
            field: "recipient".to_string()
        }
    );

    // Compromised relay mutates a ciphertext byte -> MAC fails immediately
    let mut env = seal_challenge_envelope(&k_b, FactorRole::HalfB, [8; 16], &preview);
    env.ciphertext[0] ^= 0x01;
    assert_eq!(
        dev_b.review_and_sign(&env, &preview).unwrap_err(),
        RelayError::AuthenticationTagFailed
    );
}

#[test]
fn gap_022_oblivious_relay_rejects_expired_envelope_and_uses_ct_mac() {
    let mut preview = honest_preview();
    preview.expires_at_ms = 1_796_000_000_000;
    let key = [0x44u8; 32];
    let dev = FactorDevice::new(FactorRole::Master, key, [0xC1u8; 32]);
    let env = seal_challenge_envelope(&key, FactorRole::Master, [5u8; 16], &preview);

    // Valid before or at expiry
    dev.review_and_sign_at(&env, &preview, preview.expires_at_ms)
        .expect("unexpired envelope accepted");

    // Expired envelope strictly rejected
    let expired_err = dev
        .review_and_sign_at(&env, &preview, preview.expires_at_ms + 1)
        .unwrap_err();
    assert_eq!(
        expired_err,
        RelayError::EnvelopeExpired {
            expires_at_ms: preview.expires_at_ms,
            now_ms: preview.expires_at_ms + 1,
        }
    );

    // Tampered MAC tag (1-bit flip) rejected cleanly via constant-time comparison
    let mut bad_mac = env.clone();
    bad_mac.mac_tag[31] ^= 0x01;
    assert_eq!(
        dev.review_and_sign_at(&bad_mac, &preview, preview.expires_at_ms - 10)
            .unwrap_err(),
        RelayError::AuthenticationTagFailed
    );
}
