use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use ed25519_dalek::SigningKey;
use serde_json::json;
use torn_note_klein_edge::{ConstantTimeTwistPadder, KleinEdgeEngine, Orientation};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_vc_envelope::hash_native::{
    derive_hash_native_nullifier, enroll_hash_native_batch, prove_hash_native_spend,
};

use torn_note_agent_guard::{
    b64url_decode, canonicalize_json, canonicalize_json_str, derive_mcp_action_context, McpAgentAccessGuard,
    McpHttpGateway, McpTransactionRequest,
};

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
    let (aud_dig, nonce_dig, _) = derive_mcp_action_context(
        aud,
        nonce,
        "payments.transfer",
        args1,
        "default-agent-session",
        0,
    );
    let (proof1, eta1) =
        prove_hash_native_spend(&batch, 1, 1, &aud_dig, &nonce_dig, &cb).unwrap();

    let req1 = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        agent_session_id: "default-agent-session".to_string(),
        step_index: 0,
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

    // 1b. Spent note #1 stays spent under a fresh nonce, and under another claimed in-window epoch.
    for claimed_epoch in [1u32, 2] {
        let nonce = format!("mcp-nonce-reuse-{claimed_epoch}");
        let (aud_r, non_r, _) = derive_mcp_action_context(
            aud,
            &nonce,
            &req1.tool_name,
            &canonicalize_json_str(&req1.args_canonical_json).unwrap(),
            &req1.agent_session_id,
            req1.step_index,
        );
        let (proof_r, eta_r) =
            prove_hash_native_spend(&batch, claimed_epoch, 1, &aud_r, &non_r, &cb).unwrap();
        assert_ne!(eta_r, req1.nullifier);
        let reuse = McpTransactionRequest {
            nonce,
            nullifier: eta_r,
            proof: proof_r,
            ..req1.clone()
        };
        let (_, txn) = guard.authorize_tool_call(&reuse, 300_000).unwrap();
        assert!(txn.is_none(), "note reuse authorized a second tool call");
    }
    assert_eq!(guard.registry.total_retained_nullifiers(), 1);

    // 2. Argument tampering on note #2 -> twists silently to -1, 0 writes
    let (aud_d2, non_d2, _) = derive_mcp_action_context(
        aud,
        "mcp-nonce-2",
        "payments.transfer",
        r#"{"amount_cents":5000,"payee":"vendor-123"}"#,
        "default-agent-session",
        1,
    );
    let (proof2, eta2) = prove_hash_native_spend(&batch, 1, 2, &aud_d2, &non_d2, &cb).unwrap();
    let req2_tampered = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        agent_session_id: "default-agent-session".to_string(),
        step_index: 1,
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
    let (aud_d3, non_d3, _) = derive_mcp_action_context(
        aud,
        "mcp-nonce-3",
        "payments.transfer",
        "{}",
        "default-agent-session",
        2,
    );
    let (proof3, eta3) = prove_hash_native_spend(&batch, 1, 3, &aud_d3, &non_d3, &cb).unwrap();
    let req3_decoyed = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        agent_session_id: "default-agent-session".to_string(),
        step_index: 2,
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

    let (aud_d4, non_d4, _) = derive_mcp_action_context(
        aud,
        "mcp-nonce-4",
        "payments.transfer",
        "{}",
        "default-agent-session",
        3,
    );
    let (proof4, eta4) = prove_hash_native_spend(&batch, 1, 4, &aud_d4, &non_d4, &cb).unwrap();
    let req4 = McpTransactionRequest {
        agent_id: "billing-agent-01".to_string(),
        agent_session_id: "default-agent-session".to_string(),
        step_index: 3,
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

#[test]
fn agent_guard_blocks_prompt_injected_replay_and_arg_mutation() {
    let k_trap = *blake3::hash(b"AGENT-GUARD-E2E/k_trap").as_bytes();
    let engine = KleinEdgeEngine::new(k_trap, ConstantTimeTwistPadder::disabled());
    let shards: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_bytes(&[b'K' + i; 32]))
        .collect();
    let registry = NullifierRegistry::new("mcp-prompt-inj-reg", shards).unwrap();
    let mut guard = McpAgentAccessGuard::new(
        engine,
        registry,
        EpochWindow {
            active_epoch: 1,
            delta: 5,
        },
        2,
    );

    let batch = enroll_hash_native_batch(*blake3::hash(b"agent-loop-seed").as_bytes(), 365, 16)
        .unwrap();
    guard.register_agent_root(batch.c0);

    let executions = Arc::new(AtomicU64::new(0));
    let exec_ref = Arc::clone(&executions);
    let clock_ms = 1_800_000_100_000u64;
    let gw = McpHttpGateway::new(
        guard,
        Arc::new(move |txn, args| {
            let n = exec_ref.fetch_add(1, Ordering::SeqCst) + 1;
            json!({
                "status": "transferred",
                "exec_count": n,
                "tool": txn.tool_name,
                "args": args,
            })
        }),
    )
    .with_admin_token("mcp-admin-secret")
    .with_clock(Arc::new(move || clock_ms));

    // Issue challenge for step 1: transfer_funds(amount=50, to="vendor-a")
    let (c1_status, _, c1_body) = gw.handle_request("POST", "/mcp/v1/challenge", &BTreeMap::new(), b"{}");
    assert_eq!(c1_status, 200);
    let nonce1 = serde_json::from_slice::<serde_json::Value>(&c1_body).unwrap()["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(nonce1.starts_with("tn4_"));

    let aud = "mcp://treasury.internal";
    let cb = [0x77u8; 32];
    let session_id = "agent-sess-alpha";
    // Notice unsorted key order in HTTP request ("to" before "amount") canonicalizes identically!
    let raw_args_unsorted = json!({"to": "vendor-a", "amount": 50});
    let canon_args_1 = canonicalize_json(&json!({"amount": 50, "to": "vendor-a"}));
    assert_eq!(canonicalize_json(&raw_args_unsorted), canon_args_1);

    let (aud1, non1, _tx1) = derive_mcp_action_context(
        aud,
        &nonce1,
        "transfer_funds",
        &canon_args_1,
        session_id,
        1,
    );
    let (proof1, _) = prove_hash_native_spend(&batch, 1, 1, &aud1, &non1, &cb).unwrap();
    let eta1 = derive_hash_native_nullifier(&proof1.leaf_secret, &aud1, &non1, &cb);

    let call1_body = serde_json::to_vec(&json!({
        "agent_id": "procurement-bot",
        "agent_session_id": session_id,
        "step_index": 1,
        "tool_name": "transfer_funds",
        "arguments": raw_args_unsorted,
        "aud": aud,
        "nonce": nonce1,
        "channel_binding_hex": hex::encode(cb),
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta1),
        "proof": proof1,
        "delegation_depth": 1,
        "now_ms": clock_ms,
    }))
    .unwrap();

    // 1. Legitimate tool invocation succeeds once (200 OK, sigma=+1, 271 B b64url = 203 B raw)
    let (st1, _, resp1_raw) =
        gw.handle_request("POST", "/mcp/v1/tools/call", &BTreeMap::new(), &call1_body);
    assert_eq!(st1, 200);
    let resp1: serde_json::Value = serde_json::from_slice(&resp1_raw).unwrap();
    assert_eq!(resp1["admitted"], true);
    assert_eq!(resp1["orientation"], 1);
    let tok1 = resp1["token_b64url"].as_str().unwrap();
    assert_eq!(tok1.len(), 271);
    assert_eq!(b64url_decode(tok1).unwrap().len(), 203);
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    // 2. Prompt-injected replay of the exact same capability payload -> 401 at gateway, sigma=-1, tool NEVER runs twice!
    let (st_replay, _, resp_replay_raw) =
        gw.handle_request("POST", "/mcp/v1/tools/call", &BTreeMap::new(), &call1_body);
    assert_eq!(st_replay, 401);
    let resp_replay: serde_json::Value = serde_json::from_slice(&resp_replay_raw).unwrap();
    assert_eq!(resp_replay["admitted"], false);
    assert_eq!(resp_replay["orientation"], -1);
    let tok_replay = resp_replay["token_b64url"].as_str().unwrap();
    assert_eq!(tok_replay.len(), 271);
    assert_eq!(b64url_decode(tok_replay).unwrap().len(), 203);
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    // 3. Argument mutation (`amount=50000`) under freshly issued challenge/capability fails 4-anchor tx_digest
    let (_, _, c2_body) = gw.handle_request("POST", "/mcp/v1/challenge", &BTreeMap::new(), b"{}");
    let nonce2 = serde_json::from_slice::<serde_json::Value>(&c2_body).unwrap()["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let (aud2, non2, _) = derive_mcp_action_context(
        aud,
        &nonce2,
        "transfer_funds",
        &canon_args_1,
        session_id,
        2,
    );
    let (proof2, _) = prove_hash_native_spend(&batch, 1, 2, &aud2, &non2, &cb).unwrap();
    let eta2 = derive_hash_native_nullifier(&proof2.leaf_secret, &aud2, &non2, &cb);
    let mutated_call_body = serde_json::to_vec(&json!({
        "agent_id": "procurement-bot",
        "agent_session_id": session_id,
        "step_index": 2,
        "tool_name": "transfer_funds",
        "arguments": {"amount": 50000, "to": "vendor-a"},
        "aud": aud,
        "nonce": nonce2,
        "channel_binding_hex": hex::encode(cb),
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta2),
        "proof": proof2,
        "delegation_depth": 1,
        "now_ms": clock_ms + 100,
    }))
    .unwrap();
    let (st_mut, _, resp_mut_raw) = gw.handle_request(
        "POST",
        "/mcp/v1/tools/call",
        &BTreeMap::new(),
        &mutated_call_body,
    );
    assert_eq!(st_mut, 401);
    let resp_mut: serde_json::Value = serde_json::from_slice(&resp_mut_raw).unwrap();
    assert_eq!(resp_mut["admitted"], false);
    assert_eq!(resp_mut["orientation"], -1);
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    // 4. Surgical decoy on compromised sub-task leaf #3 isolates #3 without revoking sibling #4
    let mut admin_hdrs = BTreeMap::new();
    admin_hdrs.insert(
        "authorization".to_string(),
        "Bearer mcp-admin-secret".to_string(),
    );
    let (d_status, _, _) = gw.handle_request(
        "POST",
        "/mcp/v1/decoy",
        &admin_hdrs,
        serde_json::to_vec(&json!({"aud": aud, "epoch_t": 1, "note_j": 3}))
            .unwrap()
            .as_slice(),
    );
    assert_eq!(d_status, 200);

    // Attempt decoyed leaf #3 -> 401
    let (_, _, c3_body) = gw.handle_request("POST", "/mcp/v1/challenge", &BTreeMap::new(), b"{}");
    let nonce3 = serde_json::from_slice::<serde_json::Value>(&c3_body).unwrap()["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let (aud3, non3, _) = derive_mcp_action_context(
        aud,
        &nonce3,
        "transfer_funds",
        &canon_args_1,
        session_id,
        3,
    );
    let (proof3, _) = prove_hash_native_spend(&batch, 1, 3, &aud3, &non3, &cb).unwrap();
    let eta3 = derive_hash_native_nullifier(&proof3.leaf_secret, &aud3, &non3, &cb);
    let decoy_call_body = serde_json::to_vec(&json!({
        "agent_id": "compromised-subtask",
        "agent_session_id": session_id,
        "step_index": 3,
        "tool_name": "transfer_funds",
        "arguments": {"amount": 50, "to": "vendor-a"},
        "aud": aud,
        "nonce": nonce3,
        "channel_binding_hex": hex::encode(cb),
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta3),
        "proof": proof3,
        "delegation_depth": 1,
        "now_ms": clock_ms + 200,
    }))
    .unwrap();
    let (st_dec, _, _) = gw.handle_request(
        "POST",
        "/mcp/v1/tools/call",
        &BTreeMap::new(),
        &decoy_call_body,
    );
    assert_eq!(st_dec, 401);
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    // Sibling leaf #4 under the exact same batch root C_0 still executes (200 OK)!
    let (_, _, c4_body) = gw.handle_request("POST", "/mcp/v1/challenge", &BTreeMap::new(), b"{}");
    let nonce4 = serde_json::from_slice::<serde_json::Value>(&c4_body).unwrap()["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let (aud4, non4, _) = derive_mcp_action_context(
        aud,
        &nonce4,
        "transfer_funds",
        &canon_args_1,
        session_id,
        4,
    );
    let (proof4, _) = prove_hash_native_spend(&batch, 1, 4, &aud4, &non4, &cb).unwrap();
    let eta4 = derive_hash_native_nullifier(&proof4.leaf_secret, &aud4, &non4, &cb);
    let sib_call_body = serde_json::to_vec(&json!({
        "agent_id": "healthy-sibling-agent",
        "agent_session_id": session_id,
        "step_index": 4,
        "tool_name": "transfer_funds",
        "arguments": {"amount": 50, "to": "vendor-a"},
        "aud": aud,
        "nonce": nonce4,
        "channel_binding_hex": hex::encode(cb),
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta4),
        "proof": proof4,
        "delegation_depth": 1,
        "now_ms": clock_ms + 300,
    }))
    .unwrap();
    let (st_sib, _, resp_sib_raw) = gw.handle_request(
        "POST",
        "/mcp/v1/tools/call",
        &BTreeMap::new(),
        &sib_call_body,
    );
    assert_eq!(st_sib, 200);
    let resp_sib: serde_json::Value = serde_json::from_slice(&resp_sib_raw).unwrap();
    assert_eq!(resp_sib["admitted"], true);
    assert_eq!(resp_sib["orientation"], 1);
    assert_eq!(executions.load(Ordering::SeqCst), 2);
}
