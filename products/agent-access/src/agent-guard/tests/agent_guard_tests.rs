use ed25519_dalek::SigningKey;
use torn_note_klein_edge::{ConstantTimeTwistPadder, KleinEdgeEngine, Orientation};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_vc_envelope::hash_native::{
    derive_hash_native_action_digest, enroll_hash_native_batch, prove_hash_native_spend,
};

use torn_note_agent_guard::{McpAgentAccessGuard, McpTransactionRequest};

#[test]
fn agent_guard_enforces_single_use_mcp_txn_token_args_binding_and_surgical_decoy() {
    let k_trap = *blake3::hash(b"AGENT-GUARD/k_trap").as_bytes();
    let engine = KleinEdgeEngine::new(k_trap, ConstantTimeTwistPadder::disabled());
    let shards: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_bytes(&[b'A' + i; 32]))
        .collect();
    let registry = NullifierRegistry::new("mcp-guard-reg", shards).unwrap();
    let window = EpochWindow {
        active_epoch: 1,
        delta: 5,
    };
    let mut guard = McpAgentAccessGuard::new(engine, registry, window, 2);

    let batch = enroll_hash_native_batch(*blake3::hash(b"agent-batch").as_bytes(), 365, 16).unwrap();
    guard.register_agent_root(batch.c0);

    let aud = "mcp://payments.internal";
    let nonce = "mcp-nonce-1";
    let cb = [0x33u8; 32];
    let args1 = r#"{"amount_cents":5000,"payee":"vendor-123"}"#;
    let (aud_dig, nonce_dig) =
        derive_hash_native_action_digest(aud, nonce, "payments.transfer", args1.as_bytes());
    let (proof1, eta1) =
        prove_hash_native_spend(&batch, 1, 1, &aud_dig, &nonce_dig, &cb).unwrap();

    let req1 = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        tool_name: "payments.transfer".to_string(),
        args_canonical_json: args1.to_string(),
        aud: aud.to_string(),
        nonce: nonce.to_string(),
        channel_binding: cb,
        root_c0: batch.c0,
        nullifier: eta1,
        proof: proof1.clone(),
        delegation_depth: 1,
        now_ms: 1_800_000_000_000,
    };

    // 1. Honest MCP call admits on sigma = +1 with 203 B token & active Transaction Token
    let (out1, txn1) = guard.authorize_tool_call(&req1, 300_000).unwrap();
    assert_eq!(out1.opaque_token_cbor.len(), 203);
    assert!(txn1.is_some());
    assert_eq!(guard.registry.total_retained_nullifiers(), 1);
    assert_eq!(
        guard
            .klein
            .unseal_token_claims(&out1.opaque_token_cbor)
            .unwrap()
            .orientation,
        Orientation::RealPlusOne
    );

    // 2. Argument tampering on note #2 -> twists silently to -1, 0 writes
    let (aud_d2, non_d2) = derive_hash_native_action_digest(
        aud,
        "mcp-nonce-2",
        "payments.transfer",
        r#"{"amount_cents":5000,"payee":"vendor-123"}"#.as_bytes(),
    );
    let (proof2, eta2) = prove_hash_native_spend(&batch, 1, 2, &aud_d2, &non_d2, &cb).unwrap();
    let req2_tampered = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        tool_name: "payments.transfer".to_string(),
        args_canonical_json: r#"{"amount_cents":9999999,"payee":"attacker"}"#.to_string(),
        aud: aud.to_string(),
        nonce: "mcp-nonce-2".to_string(),
        channel_binding: cb,
        root_c0: batch.c0,
        nullifier: eta2,
        proof: proof2,
        delegation_depth: 1,
        now_ms: 1_800_000_001_000,
    };
    let (out2, txn2) = guard.authorize_tool_call(&req2_tampered, 300_000).unwrap();
    assert_eq!(out2.opaque_token_cbor.len(), 203);
    assert!(txn2.is_none());
    assert_eq!(guard.registry.total_retained_nullifiers(), 1);

    // 3. Decoy note #3 -> rejected without writing nullifier; healthy note #4 still passes
    guard.decoy_agent_leaf(aud, 1, 3);
    let (aud_d3, non_d3) =
        derive_hash_native_action_digest(aud, "mcp-nonce-3", "payments.transfer", b"{}");
    let (proof3, eta3) = prove_hash_native_spend(&batch, 1, 3, &aud_d3, &non_d3, &cb).unwrap();
    let req3_decoyed = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        tool_name: "payments.transfer".to_string(),
        args_canonical_json: "{}".to_string(),
        aud: aud.to_string(),
        nonce: "mcp-nonce-3".to_string(),
        channel_binding: cb,
        root_c0: batch.c0,
        nullifier: eta3,
        proof: proof3,
        delegation_depth: 1,
        now_ms: 1_800_000_002_000,
    };
    let (out3, txn3) = guard.authorize_tool_call(&req3_decoyed, 300_000).unwrap();
    assert!(txn3.is_none());
    assert_eq!(out3.opaque_token_cbor.len(), 203);
    assert_eq!(guard.registry.total_retained_nullifiers(), 1);

    let (aud_d4, non_d4) =
        derive_hash_native_action_digest(aud, "mcp-nonce-4", "payments.transfer", b"{}");
    let (proof4, eta4) = prove_hash_native_spend(&batch, 1, 4, &aud_d4, &non_d4, &cb).unwrap();
    let req4 = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        tool_name: "payments.transfer".to_string(),
        args_canonical_json: "{}".to_string(),
        aud: aud.to_string(),
        nonce: "mcp-nonce-4".to_string(),
        channel_binding: cb,
        root_c0: batch.c0,
        nullifier: eta4,
        proof: proof4,
        delegation_depth: 1,
        now_ms: 1_800_000_003_000,
    };
    let (out4, txn4) = guard.authorize_tool_call(&req4, 300_000).unwrap();
    assert!(txn4.is_some());
    assert_eq!(out4.opaque_token_cbor.len(), 203);
    assert_eq!(guard.registry.total_retained_nullifiers(), 2);
}
