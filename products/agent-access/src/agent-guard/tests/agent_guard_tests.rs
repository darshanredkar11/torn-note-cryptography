use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use torn_note_agent_guard::{
    b64url_decode, b64url_encode, canonicalize_json, derive_mcp_action_context, AgentSigningKey,
    McpAgentAccessGuard, McpHttpGateway, McpTransactionRequest,
};
use torn_note_klein_edge::{ConstantTimeTwistPadder, KleinEdgeEngine, Orientation};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_trust_log::pqc::HybridKeypair;
use torn_note_vc_envelope::hash_native::{
    derive_hash_native_nullifier, enroll_hash_native_batch, prove_hash_native_spend, HashNativeBatch,
};

const ADMIN: &str = "mcp-admin-secret";
const AUD: &str = "mcp://treasury.internal";
const CB: [u8; 32] = [0x77; 32];
const NOW: u64 = 1_800_000_000_000;

struct Gateway {
    http: McpHttpGateway,
    aud: &'static str,
    runs: Arc<AtomicU64>,
    clock: Arc<AtomicU64>,
}

fn guard(key: u8, aud: &str, registry: NullifierRegistry) -> McpAgentAccessGuard {
    let engine = KleinEdgeEngine::new([key; 32], ConstantTimeTwistPadder::disabled());
    let window = EpochWindow { active_epoch: 1, delta: 5 };
    McpAgentAccessGuard::new(aud, engine, registry, window, 2)
}

fn gateway(key: u8, aud: &'static str) -> Gateway {
    let shards = (0..4u8).map(|i| SigningKey::from_bytes(&[key + i; 32])).collect();
    serve(guard(key, aud, NullifierRegistry::new("guard", shards).unwrap()), aud)
}

fn serve(guard: McpAgentAccessGuard, aud: &'static str) -> Gateway {
    let (runs, clock) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(NOW)));
    let (count, time) = (runs.clone(), clock.clone());
    let run = move |txn: &torn_note_agent_guard::VerifiedTxnToken, args: &Value| {
        count.fetch_add(1, Ordering::SeqCst);
        json!({"tool": txn.tool_name, "as": txn.sub, "args": args})
    };
    let http = McpHttpGateway::new(guard, Arc::new(run))
        .with_admin_token(ADMIN)
        .with_clock(Arc::new(move || time.load(Ordering::SeqCst)));
    Gateway { http, aud, runs, clock }
}

impl Gateway {
    fn post(&self, path: &str, body: &Value, admin: bool) -> (u16, Value) {
        let mut headers = BTreeMap::new();
        if admin {
            headers.insert("authorization".to_string(), format!("Bearer {ADMIN}"));
        }
        let (status, _, raw) =
            self.http.handle_request("POST", path, &headers, &serde_json::to_vec(body).unwrap());
        (status, serde_json::from_slice(&raw).unwrap())
    }
    fn nonce(&self) -> String {
        self.post("/mcp/v1/challenge", &json!({}), false).1["nonce"].as_str().unwrap().into()
    }
    fn register(&self, agent: &Agent) {
        let (status, answer) = self.post("/mcp/v1/register-agent", &agent.registration(), true);
        assert_eq!(status, 200, "{answer}");
    }
    fn call(&self, body: &Value) -> u16 {
        self.post("/mcp/v1/tools/call", body, false).0
    }
    fn runs(&self) -> u64 {
        self.runs.load(Ordering::SeqCst)
    }
}

struct Agent {
    id: &'static str,
    batch: HashNativeBatch,
    key: AgentSigningKey,
    depth: u32,
}

impl Agent {
    fn new(id: &'static str, seed: u8) -> Self {
        Self {
            id,
            batch: enroll_hash_native_batch([9; 32], 365, 16).unwrap(),
            key: AgentSigningKey::from_seed([seed; 32]),
            depth: 1,
        }
    }
    fn registration(&self) -> Value {
        json!({"agent_id": self.id, "root_c0_hex": hex::encode(self.batch.c0),
            "public_key_hex": hex::encode(self.key.public_key_bytes()), "delegation_depth": self.depth})
    }
    fn call(&self, note: u32, epoch: u32, aud: &str, nonce: &str, tool: &str, args: Value) -> Value {
        let canonical = canonicalize_json(&args);
        let (aud_d, nonce_d, _) = derive_mcp_action_context(aud, nonce, tool, &canonical, "session", 1);
        let (proof, _) = prove_hash_native_spend(&self.batch, epoch, note, &aud_d, &nonce_d, &CB).unwrap();
        let mut request = McpTransactionRequest {
            agent_id: self.id.into(),
            agent_session_id: "session".into(),
            step_index: 1,
            tool_name: tool.into(),
            args_canonical_json: canonical,
            aud: aud.into(),
            nonce: nonce.into(),
            channel_binding: CB,
            root_c0: self.batch.c0,
            nullifier: derive_hash_native_nullifier(&proof.leaf_secret, &aud_d, &nonce_d, &CB),
            proof,
            delegation_depth: self.depth,
            agent_signature: Vec::new(),
        };
        request.sign(&self.key).unwrap();
        json!({"agent_id": request.agent_id, "agent_session_id": request.agent_session_id, "step_index": 1,
            "tool_name": tool, "arguments": args, "aud": aud, "nonce": nonce,
            "channel_binding_hex": hex::encode(CB), "root_c0_hex": hex::encode(self.batch.c0),
            "nullifier_hex": hex::encode(request.nullifier), "proof": request.proof,
            "delegation_depth": self.depth, "agent_signature_b64url": b64url_encode(&request.agent_signature)})
    }
}

fn pay() -> Value {
    // Unsorted keys: the guard and the agent canonicalise them the same way.
    json!({"to": "vendor-a", "amount": 50})
}

#[test]
fn a_call_runs_once_and_real_and_fake_answers_look_alike() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    gw.register(&agent);
    let call = agent.call(1, 1, AUD, &gw.nonce(), "transfer", pay());
    let mut tokens = Vec::new();
    for (status, admitted) in [(200, true), (401, false)] {
        let (got, answer) = gw.post("/mcp/v1/tools/call", &call, false);
        assert_eq!((got, answer["admitted"].as_bool().unwrap()), (status, admitted));
        let token = b64url_decode(answer["token_b64url"].as_str().unwrap()).unwrap();
        assert_eq!(token.len(), 203);
        tokens.push(token);
    }
    let guard = gw.http.guard.lock().unwrap();
    let side = |t: &Vec<u8>| guard.klein.unseal_token_claims(t).unwrap().orientation;
    assert_eq!(side(&tokens[0]), Orientation::RealPlusOne);
    assert_eq!(side(&tokens[1]), Orientation::ShadowMinusOne);
    assert_eq!((gw.runs(), guard.registry.total_retained_nullifiers()), (1, 1));
}

#[test]
fn a_spent_note_stays_spent_under_a_new_nonce_or_epoch() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    gw.register(&agent);
    assert_eq!(gw.call(&agent.call(1, 1, AUD, &gw.nonce(), "transfer", pay())), 200);
    for epoch in [1, 2] {
        assert_eq!(gw.call(&agent.call(1, epoch, AUD, &gw.nonce(), "transfer", pay())), 401);
    }
    assert_eq!(gw.runs(), 1);
}

#[test]
fn a_decoyed_note_is_dead_in_every_epoch_and_its_sibling_lives() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    gw.register(&agent);
    let decoy = |aud: &str| gw.post("/mcp/v1/decoy", &json!({"aud": aud, "epoch_t": 1, "note_j": 3}), true).0;
    assert_eq!((decoy(AUD), decoy("mcp://other")), (200, 400));
    for epoch in [1, 2] {
        assert_eq!(gw.call(&agent.call(3, epoch, AUD, &gw.nonce(), "transfer", pay())), 401);
    }
    assert_eq!(gw.call(&agent.call(4, 1, AUD, &gw.nonce(), "transfer", pay())), 200);
}

#[test]
fn changing_any_part_of_a_call_in_transit_refuses_it() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    gw.register(&agent);
    gw.register(&Agent::new("root-admin", 2));
    let call = agent.call(1, 1, AUD, &gw.nonce(), "transfer", pay());
    let other_nonce = gw.nonce();
    for (field, value) in [
        ("agent_id", json!("root-admin")),
        ("agent_session_id", json!("other")),
        ("step_index", json!(2)),
        ("tool_name", json!("delete_everything")),
        ("arguments", json!({"to": "mallory", "amount": 50})),
        ("aud", json!("mcp://other")),
        ("nonce", json!(other_nonce)),
        ("channel_binding_hex", json!("00".repeat(32))),
        ("delegation_depth", json!(0)),
    ] {
        let mut changed = call.clone();
        changed[field] = value;
        assert_eq!(gw.call(&changed), 401, "{field} was not covered");
    }
    assert_eq!(gw.runs(), 0);
    assert_eq!(gw.call(&call), 200, "refused forgeries must not burn the real call");
}

#[test]
fn a_captured_call_cannot_be_turned_into_another_one() {
    let (a, b) = (gateway(1, AUD), gateway(50, "mcp://docs"));
    let reader = Agent::new("reader", 1);
    a.register(&reader);
    b.register(&reader);
    a.register(&Agent::new("treasury", 2));
    let seen = reader.call(1, 1, b.aud, &b.nonce(), "docs.read", json!({"id": 1}));
    assert_eq!(b.call(&seen), 200);
    // Whoever saw it knows the note's secret, and can make every part except the signature.
    for id in ["reader", "treasury"] {
        let thief = Agent::new(id, 66);
        assert_eq!(a.call(&thief.call(1, 1, AUD, &a.nonce(), "transfer", pay())), 401);
    }
    assert_eq!(a.call(&seen), 401);
    assert_eq!(a.runs(), 0);
}

#[test]
fn only_this_guards_own_unexpired_challenges_count() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    gw.register(&agent);
    let nonce = gw.nonce();
    for bad in ["made-up".to_string(), gateway(9, AUD).nonce()] {
        assert_eq!(gw.call(&agent.call(1, 1, AUD, &bad, "transfer", pay())), 401);
    }
    gw.clock.fetch_add(300_000, Ordering::SeqCst);
    let mut late = agent.call(1, 1, AUD, &nonce, "transfer", pay());
    late["now_ms"] = json!(NOW);
    assert_eq!(gw.call(&late), 401, "the caller does not set the guard's clock");
}

#[test]
fn only_the_administrator_registers_agents() {
    let (gw, agent) = (gateway(1, AUD), Agent::new("bot", 1));
    assert_eq!(gw.post("/mcp/v1/register-agent", &agent.registration(), false).0, 401);
    assert_eq!(gw.call(&agent.call(1, 1, AUD, &gw.nonce(), "transfer", pay())), 401);
    let deep = Agent { depth: 3, ..Agent::new("deep", 1) };
    assert_eq!(gw.post("/mcp/v1/register-agent", &deep.registration(), true).0, 400);

    let mut open = gateway(1, AUD);
    open.http.admin_token = None;
    assert_eq!(open.post("/mcp/v1/register-agent", &agent.registration(), true).0, 401);
}

#[test]
fn spends_registrations_and_decoys_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("agent-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = || {
        let shards = (0..4u8).map(|i| HybridKeypair::from_seed([i + 1; 32])).collect();
        let registry = NullifierRegistry::open_with_wal_dir(dir.join("spends"), "guard", shards).unwrap();
        serve(guard(1, AUD, registry).with_state_file(dir.join("agents.json")).unwrap(), AUD)
    };
    let agent = Agent::new("bot", 1);
    let first = start();
    first.register(&agent);
    assert_eq!(first.call(&agent.call(1, 1, AUD, &first.nonce(), "transfer", pay())), 200);
    assert_eq!(first.post("/mcp/v1/decoy", &json!({"aud": AUD, "epoch_t": 1, "note_j": 2}), true).0, 200);
    drop(first);

    let second = start();
    let spend = |note| second.call(&agent.call(note, 1, AUD, &second.nonce(), "transfer", pay()));
    assert_eq!([spend(1), spend(2), spend(3)], [401, 401, 200]);
    std::fs::remove_dir_all(&dir).unwrap();
}
