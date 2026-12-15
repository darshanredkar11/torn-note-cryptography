use std::env;
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use torn_note_agent_guard::{
    canonicalize_json, derive_mcp_action_context, serve_mcp_gateway, McpAgentAccessGuard,
    McpHttpGateway,
};
use torn_note_klein_edge::{ConstantTimeTwistPadder, KleinEdgeEngine};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_vc_envelope::hash_native::{
    derive_hash_native_nullifier, enroll_hash_native_batch, prove_hash_native_spend,
};

#[derive(Deserialize)]
struct ProveFixtureReq {
    seed_hex: String,
    t_max: u32,
    max_k: u32,
    epoch_t: u32,
    note_j: u32,
    aud: String,
    nonce: String,
    tool_name: String,
    arguments: Value,
    agent_session_id: String,
    step_index: u64,
    channel_binding_hex: String,
}

fn decode_32(hex_str: &str, name: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("{name} invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

fn run_prove_fixture(raw_json: &str) -> Result<(), String> {
    let req: ProveFixtureReq =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid prove json: {e}"))?;
    let seed = decode_32(&req.seed_hex, "seed_hex")?;
    let cb = decode_32(&req.channel_binding_hex, "channel_binding_hex")?;
    let batch = enroll_hash_native_batch(seed, req.t_max, req.max_k).map_err(|e| e.to_string())?;
    let canon = canonicalize_json(&req.arguments);
    let (aud_dig, nonce_dig, tx_digest) = derive_mcp_action_context(
        &req.aud,
        &req.nonce,
        &req.tool_name,
        &canon,
        &req.agent_session_id,
        req.step_index,
    );
    let (proof, _) =
        prove_hash_native_spend(&batch, req.epoch_t, req.note_j, &aud_dig, &nonce_dig, &cb)
            .map_err(|e| e.to_string())?;
    let eta = derive_hash_native_nullifier(&proof.leaf_secret, &aud_dig, &nonce_dig, &cb);
    let out = json!({
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta),
        "tx_digest_hex": hex::encode(tx_digest),
        "canonical_args": canon,
        "proof": proof,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("prove-fixture") {
        let mut input = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
            .expect("read stdin prove-fixture");
        if let Err(e) = run_prove_fixture(&input) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let bind_addr = env::var("TORN_MCP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:18091".into());
    let admin_token =
        env::var("TORN_MCP_ADMIN_TOKEN").unwrap_or_else(|_| "dev-mcp-admin-token".into());
    let floor_us: u64 = env::var("TORN_MCP_PADDER_US")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);

    let k_trap = *blake3::hash(b"TORN-MCP-GUARD-SERVER/k_trap/v1").as_bytes();
    let padder = if floor_us == 0 {
        ConstantTimeTwistPadder::disabled()
    } else {
        ConstantTimeTwistPadder::fixed_floor(std::time::Duration::from_micros(floor_us))
    };
    let engine = KleinEdgeEngine::new(k_trap, padder);
    let shards: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_bytes(&[b'M' + i; 32]))
        .collect();
    let registry = NullifierRegistry::new("mcp-http-guard", shards).expect("registry");
    let guard = McpAgentAccessGuard::new(
        engine,
        registry,
        EpochWindow {
            active_epoch: 1,
            delta: 4,
        },
        4,
    );

    let exec_counter = Arc::new(AtomicU64::new(0));
    let ctr_ref = Arc::clone(&exec_counter);
    let gw = McpHttpGateway::new(
        guard,
        Arc::new(move |txn, args| {
            let count = ctr_ref.fetch_add(1, Ordering::SeqCst) + 1;
            json!({
                "executed": true,
                "execution_count": count,
                "tool": txn.tool_name,
                "txn_id": txn.txn_id,
                "args": args,
            })
        }),
    )
    .with_admin_token(admin_token);

    let listener = TcpListener::bind(&bind_addr).expect("bind mcp guard listener");
    eprintln!("torn-note mcp-guard-server listening on {bind_addr}");
    serve_mcp_gateway(listener, Arc::new(gw)).expect("serve mcp gateway");
}
