use std::env;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use serde::Deserialize;
use serde_json::{json, Value};
use torn_note_agent_guard::{
    b64url_encode, canonicalize_json, derive_mcp_action_context, serve_mcp_gateway, AgentSigningKey,
    McpAgentAccessGuard, McpHttpGateway, McpTransactionRequest,
};
use torn_note_klein_edge::{ConstantTimeTwistPadder, KleinEdgeEngine};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::pqc::HybridKeypair;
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
    agent_id: String,
    agent_key_seed_hex: String,
    delegation_depth: u32,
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
    let agent_key = AgentSigningKey::from_seed(decode_32(&req.agent_key_seed_hex, "agent_key_seed_hex")?);
    let mut call = McpTransactionRequest {
        agent_id: req.agent_id,
        agent_session_id: req.agent_session_id,
        step_index: req.step_index,
        tool_name: req.tool_name,
        args_canonical_json: canon.clone(),
        aud: req.aud,
        nonce: req.nonce,
        channel_binding: cb,
        root_c0: batch.c0,
        nullifier: eta,
        proof: proof.clone(),
        delegation_depth: req.delegation_depth,
        agent_signature: Vec::new(),
    };
    call.sign(&agent_key).map_err(|e| e.to_string())?;
    let out = json!({
        "agent_public_key_hex": hex::encode(agent_key.public_key_bytes()),
        "agent_signature_b64url": b64url_encode(&call.agent_signature),
        "root_c0_hex": hex::encode(batch.c0),
        "nullifier_hex": hex::encode(eta),
        "tx_digest_hex": hex::encode(tx_digest),
        "canonical_args": canon,
        "proof": proof,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    Ok(())
}

/// Everything that must be secret or durable for the guard to mean anything.
struct Config {
    aud: String,
    admin_token: String,
    master_seed: [u8; 32],
    wal_dir: Option<PathBuf>,
}

impl Config {
    fn load(dev: bool) -> Result<Self, String> {
        let get = |name: &str| env::var(name).ok().filter(|v| !v.trim().is_empty());
        if dev {
            let mut random = [0u8; 64];
            getrandom::getrandom(&mut random).map_err(|e| e.to_string())?;
            let (seed, token) = random.split_at(32);
            let admin_token = get("TORN_MCP_ADMIN_TOKEN").unwrap_or_else(|| hex::encode(token));
            eprintln!("dev admin token: {admin_token}");
            return Ok(Self {
                aud: get("TORN_MCP_AUD").unwrap_or_else(|| "mcp://localhost".into()),
                admin_token,
                master_seed: seed.try_into().expect("32 bytes"),
                wal_dir: get("TORN_MCP_WAL_DIR").map(PathBuf::from),
            });
        }
        let need = |name: &str, why: &str| get(name).ok_or_else(|| format!("{name} is required: {why}"));
        let admin_token = need("TORN_MCP_ADMIN_TOKEN", "it protects agent registration")?;
        if admin_token.len() < 24 {
            return Err("TORN_MCP_ADMIN_TOKEN must be at least 24 characters".into());
        }
        let seed = need("TORN_MCP_MASTER_SEED_HEX", "the guard's keys are derived from it")?;
        let wal_dir = PathBuf::from(need("TORN_MCP_WAL_DIR", "spent notes must survive a restart")?);
        std::fs::create_dir_all(&wal_dir).map_err(|e| format!("TORN_MCP_WAL_DIR: {e}"))?;
        Ok(Self {
            aud: need("TORN_MCP_AUD", "it is this gateway's own name, which agents sign")?,
            admin_token,
            master_seed: decode_32(&seed, "TORN_MCP_MASTER_SEED_HEX")?,
            wal_dir: Some(wal_dir),
        })
    }

    fn subkey(&self, label: &[u8]) -> [u8; 32] {
        let root = blake3::derive_key("TORN-MCP-GUARD-SERVER/subkey/v1", &self.master_seed);
        *blake3::keyed_hash(&root, label).as_bytes()
    }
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

    let dev = args.iter().any(|a| a == "--dev-ephemeral");
    let config = Config::load(dev).unwrap_or_else(|e| {
        eprintln!("error: {e}\nPass --dev-ephemeral to try the guard with throwaway keys and no storage.");
        std::process::exit(1);
    });
    let bind_addr = env::var("TORN_MCP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:18091".into());
    let floor_us: u64 = env::var("TORN_MCP_PADDER_US")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);

    let k_trap = config.subkey(b"k_trap");
    let padder = if floor_us == 0 {
        ConstantTimeTwistPadder::disabled()
    } else {
        ConstantTimeTwistPadder::fixed_floor(std::time::Duration::from_micros(floor_us))
    };
    let engine = KleinEdgeEngine::new(k_trap, padder);
    let shards: Vec<HybridKeypair> = (0..4u8)
        .map(|i| HybridKeypair::from_seed(config.subkey(&[b'S', i])))
        .collect();
    let registry = match &config.wal_dir {
        Some(dir) => NullifierRegistry::open_with_wal_dir(dir.join("spends"), "mcp-http-guard", shards),
        None => NullifierRegistry::new(
            "mcp-http-guard",
            shards.into_iter().map(|k| k.ed25519).collect(),
        ),
    }
    .expect("open the record of spent notes");
    let mut guard = McpAgentAccessGuard::new(
        config.aud,
        engine,
        registry,
        EpochWindow {
            active_epoch: 1,
            delta: 4,
        },
        4,
    );
    if let Some(dir) = config.wal_dir {
        guard = guard
            .with_state_file(dir.join("agents.json"))
            .expect("open the agent registrations");
    }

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
    .with_admin_token(config.admin_token);

    let listener = TcpListener::bind(&bind_addr).expect("bind mcp guard listener");
    eprintln!("torn-note mcp-guard-server listening on {bind_addr}");
    serve_mcp_gateway(listener, Arc::new(gw)).expect("serve mcp gateway");
}
