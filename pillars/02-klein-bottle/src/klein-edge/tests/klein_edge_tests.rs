use std::collections::BTreeSet;
use std::time::Duration;

use torn_note_klein_edge::{
    ConstantTimeTwistPadder, EdgeEvalRequest, EdgeProtocol, Fido2PasskeyEvaluator,
    KleinEdgeEngine, LegacyJwtEvaluator, McpToolGuardEvaluator, OAuth2OpaqueEvaluator,
    Orientation, DEFAULT_SESSION_TTL_MS,
};

#[test]
fn klein_edge_fronts_jwt_oauth2_fido2_and_mcp_independently_with_203b_symmetry() {
    let k_trap = *blake3::hash(b"KLEIN-EDGE-TEST/k_trap").as_bytes();
    let engine = KleinEdgeEngine::new(
        k_trap,
        ConstantTimeTwistPadder::fixed_floor(Duration::from_millis(2)),
    );
    let cb = [0xAAu8; 32];
    let now_ms = 1_800_000_000_000u64;

    // 1. Legacy HS256 JWT
    let mut jwt_eval = LegacyJwtEvaluator::new(*blake3::hash(b"jwt-secret").as_bytes());
    let valid_jwt = jwt_eval.sign_hs256("alice", "https://api.example", "nonce-1", (now_ms / 1000) + 60, "jti-1");
    let (out_jwt_ok, dec_jwt_ok) = engine
        .evaluate_transition(
            &mut jwt_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::LegacyJwt,
                credential_bytes: valid_jwt.as_bytes(),
                expected_aud: "https://api.example",
                expected_nonce: "nonce-1",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "openid",
                profile: "legacy-jwt",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(dec_jwt_ok.authenticated);
    assert_eq!(out_jwt_ok.opaque_token_cbor.len(), 203);

    // Replay same JWT -> shadow -1, identical 203 B token, provenance_verified true
    let (out_jwt_rep, dec_jwt_rep) = engine
        .evaluate_transition(
            &mut jwt_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::LegacyJwt,
                credential_bytes: valid_jwt.as_bytes(),
                expected_aud: "https://api.example",
                expected_nonce: "nonce-1",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "openid",
                profile: "legacy-jwt",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(!dec_jwt_rep.authenticated);
    assert_eq!(out_jwt_rep.opaque_token_cbor.len(), 203);

    // 2. OAuth2 Opaque Token
    let mut oauth_eval = OAuth2OpaqueEvaluator::default();
    oauth_eval.register_token("tok-valid-xyz", "bob", "https://api.example", now_ms + 60_000);
    let (out_oa, dec_oa) = engine
        .evaluate_transition(
            &mut oauth_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::OAuth2Token,
                credential_bytes: b"tok-valid-xyz",
                expected_aud: "https://api.example",
                expected_nonce: "n-oa",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "openid profile",
                profile: "oauth2",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(dec_oa.authenticated);
    assert_eq!(out_oa.opaque_token_cbor.len(), 203);

    // 3. FIDO2 Passkey Assertion
    let mut fido_eval = Fido2PasskeyEvaluator::default();
    let fido_key = *blake3::hash(b"fido-key").as_bytes();
    fido_eval.register_credential("cred-42", fido_key);
    let assertion = serde_json::to_vec(&Fido2PasskeyEvaluator::sign_assertion(
        "cred-42",
        &fido_key,
        "rp.example",
        "fido-nonce",
        1,
    ))
    .unwrap();
    let (out_fido, dec_fido) = engine
        .evaluate_transition(
            &mut fido_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::Fido2Passkey,
                credential_bytes: &assertion,
                expected_aud: "rp.example",
                expected_nonce: "fido-nonce",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "openid",
                profile: "fido2",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(dec_fido.authenticated);
    assert_eq!(out_fido.opaque_token_cbor.len(), 203);

    // 4. MCP Tool Guard
    let mut mcp_eval = McpToolGuardEvaluator::new(*blake3::hash(b"mcp-key").as_bytes());
    let mcp_ok = serde_json::to_vec(&mcp_eval.mint_assertion(
        "agent-alpha",
        "payments.transfer",
        "deadbeef",
        "mcp://gateway",
        "n-mcp",
        now_ms + 30_000,
    ))
    .unwrap();
    let (out_mcp, dec_mcp) = engine
        .evaluate_transition(
            &mut mcp_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::McpToolCall,
                credential_bytes: &mcp_ok,
                expected_aud: "mcp://gateway",
                expected_nonce: "n-mcp",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "mcp:exec",
                profile: "mcp-txn",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(dec_mcp.authenticated);
    assert_eq!(out_mcp.opaque_token_cbor.len(), 203);
    let claims = engine.unseal_token_claims(&out_mcp.opaque_token_cbor).unwrap();
    assert_eq!(claims.orientation, Orientation::RealPlusOne);
    assert_eq!(claims.scope, "mcp:exec");
}

#[test]
fn klein_edge_four_track_polymorphic_mirror_stays_passive_and_unauthenticated_neck_safe() {
    let k_trap = *blake3::hash(b"KLEIN-EDGE-TEST/polymorphic").as_bytes();
    let engine = KleinEdgeEngine::new(k_trap, ConstantTimeTwistPadder::disabled());
    let mut jwt_eval = LegacyJwtEvaluator::new(*blake3::hash(b"secret").as_bytes());
    let cb = [0x55u8; 32];
    let now_ms = 1_800_000_000_000u64;

    // Unauthenticated garbage JWT enters sigma = -1 with provenance_verified = false
    let (start_out, dec) = engine
        .evaluate_transition(
            &mut jwt_eval,
            EdgeEvalRequest {
                protocol: EdgeProtocol::LegacyJwt,
                credential_bytes: b"forged.jwt.garbage",
                expected_aud: "https://api.example",
                expected_nonce: "n",
                channel_binding: &cb,
                now_ms,
                epoch_t: 1,
                scope: "openid",
                profile: "legacy-jwt",
            },
            DEFAULT_SESSION_TTL_MS,
        )
        .unwrap();
    assert!(!dec.authenticated);
    assert!(!dec.provenance_verified);
    assert_eq!(start_out.opaque_token_cbor.len(), 203);

    let mut cur_tok = start_out.opaque_token_cbor;
    let mut observed_tracks = BTreeSet::new();
    for step in 1..=8u32 {
        let res = engine
            .step_labyrinth_stateless(&cur_tok, b"probe", now_ms + step as u64 * 10)
            .unwrap();
        assert_eq!(res.output.opaque_token_cbor.len(), 203);
        assert_eq!(res.orientation, Orientation::ShadowMinusOne);
        assert!(res.mirror.passive_data_only);
        assert_eq!(res.neck_triggered, step >= 4);
        assert!(
            !res.verified_c0_eligible_for_revocation,
            "unauthenticated probe must never flag C_0 at D_neck"
        );
        observed_tracks.insert(res.mirror.track.track_name());

        let env: torn_note_klein_edge::NextChallengeEnvelope =
            ciborium::de::from_reader(res.output.next_challenge_cbor.as_slice()).unwrap();
        let prefix = String::from_utf8_lossy(&env.delegation_scope_blob[..256.min(env.delegation_scope_blob.len())]);
        assert!(!prefix.contains("<script") && !prefix.contains("eval("));
        cur_tok = res.output.opaque_token_cbor;
    }
    assert_eq!(
        observed_tracks.len(),
        4,
        "Expected all 4 shadow tracks multiplexed across 8 steps, saw {observed_tracks:?}"
    );
}
