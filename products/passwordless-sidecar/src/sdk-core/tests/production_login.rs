//! Attacks on a server wired as in production, through its public HTTP handler.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;
use ed25519_dalek::SigningKey;
use torn_note_adapter::http::{read_http_request_with_timeout, HttpRequest, HttpResponse};
use torn_note_adapter::service::{ChallengeResponse, IntrospectResponse, TokenExchangeResponse};
use torn_note_sdk_core::*;
use torn_note_server::bootstrap::ServerBootstrapSecrets;
use torn_note_server::{launch_server, serve_proxy_with_clock, MeshIdentity, TornNoteServer, HEADER_MESH_AUTH};

const AUD: &str = "https://app.example";
const CB: [u8; 32] = [7; 32];
const RP: &str = "rp-secret-rp-secret-rp-secret";
const ADMIN: &str = "admin-token-admin-token-admin";
const NOW: u64 = 1_796_000_000_000;

fn secrets(seed: u8, wal: Option<std::path::PathBuf>) -> ServerBootstrapSecrets {
    ServerBootstrapSecrets {
        admin_token: ADMIN.into(),
        rp_secret: RP.into(),
        k_trap: [seed; 32],
        master_seed: [seed + 1; 32],
        challenge_secret: [seed + 2; 32],
        mesh_auth_key: [seed + 3; 32],
        hw_gate_pk: hardware_epoch_signing_key_from_seed(&[99; 32])
            .verifying_key()
            .to_bytes(),
        wal_dir: wal,
        node_seed: None,
        mesh_node_keys: vec![],
        mesh_peers: vec![],
        mesh_headless_srv: None,
        cluster_size: None,
        enrollment_ttl: Duration::from_secs(86_400),
        padder_floor_us: 0,
        disable_padder: true,
        max_concurrent_requests: 8,
        is_dev_ephemeral: false,
    }
}
fn call(
    s: &TornNoteServer,
    path: &str,
    hd: &[(&str, &str)],
    body: Vec<u8>,
    at: u64,
) -> HttpResponse {
    let headers: BTreeMap<_, _> = hd
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    s.handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: "".into(),
            headers,
            body,
        },
        NOW + at,
    )
}
struct Dev {
    st: DeviceState,
    del: Vec<u8>,
    batch: Vec<u8>,
    id: String,
    cert: Vec<u8>,
}
fn enroll(s: &TornNoteServer, seed: u8) -> Dev {
    let st = enroll_device([seed; 32], 365, 16, HashProfile::Blake3).unwrap();
    let gate = hardware_epoch_signing_key_from_seed(&[seed; 32])
        .verifying_key()
        .to_bytes();
    let b = serde_json::json!({"c0_hex": hex::encode(st.c0), "holder_pk_hex": hex::encode(st.holder_signing_key().verifying_key().to_bytes()),
        "holder_pq_pk_hex": hex::encode(st.holder_pq_signing_key().public_key_bytes()), "hw_gate_pk_hex": hex::encode(gate), "max_k": 16});
    let r = call(
        s,
        "/admin/v1/enroll",
        &[("x-tornnote-admin-token", ADMIN)],
        serde_json::to_vec(&b).unwrap(),
        0,
    );
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    Dev {
        st,
        del: h("delegation_vc_hex"),
        batch: h("batch_manifest_vc_hex"),
        id: v["batch_id"].as_str().unwrap().into(),
        cert: h("pq_enrollment_cert_hex"),
    }
}
/// A complete login request, not yet sent.
fn mint(s: &TornNoteServer, d: &mut Dev, at: u64) -> Vec<u8> {
    let ask = serde_json::json!({"aud": AUD, "channel_binding": hex::encode(CB)});
    let ch: ChallengeResponse = serde_json::from_slice(
        &call(
            s,
            "/v1/auth/challenge",
            &[("content-type", "application/json")],
            serde_json::to_vec(&ask).unwrap(),
            at,
        )
        .body,
    )
    .unwrap();
    let m = mint_single_pass_vp(
        &mut d.st,
        &d.del,
        &d.batch,
        &d.id,
        AUD,
        "/v1/oauth/token",
        &ch.nonce,
        CB,
    )
    .unwrap();
    let pq = sign_pq_login_proof(&d.st, &m, &d.cert, AUD, &ch.nonce, &CB).unwrap();
    let mut body = build_rfc8693_token_exchange_body_with_hw(
        &m.authorization_vp_cose,
        AUD,
        &ch.nonce,
        CB,
        &m.pqc_profile,
        Some(&m.leaf_context),
        Some(&m.hw_epoch_token),
    );
    body.extend_from_slice(
        format!("&pq_proof={}", torn_note_adapter::codec::b64url_encode(&pq)).as_bytes(),
    );
    body
}
/// Returns the login body and the server's answer.
fn login(s: &TornNoteServer, d: &mut Dev, at: u64) -> (Vec<u8>, String) {
    let body = mint(s, d, at);
    let t = token(s, body.clone(), at + 1);
    (body, t)
}
/// Walk an anonymous token down to the depth where the server acts on it.
fn probe(s: &TornNoteServer, mut t: String, at: u64) -> String {
    for i in 0..6 {
        if let Some(next) = intro(s, &t, false, at + i).next_token {
            t = next;
        }
    }
    t
}
fn token(s: &TornNoteServer, body: Vec<u8>, at: u64) -> String {
    let r = call(
        s,
        "/v1/oauth/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body,
        at,
    );
    serde_json::from_slice::<TokenExchangeResponse>(&r.body)
        .unwrap()
        .access_token
}
fn intro(s: &TornNoteServer, t: &str, rp: bool, at: u64) -> IntrospectResponse {
    let mut h = vec![("content-type", "application/json")];
    if rp {
        h.push(("x-tornnote-rp-auth", RP));
    }
    let r = call(
        s,
        "/v1/oauth/introspect",
        &h,
        serde_json::to_vec(&serde_json::json!({"token": t})).unwrap(),
        at,
    );
    serde_json::from_slice(&r.body).unwrap()
}
fn ok(s: &TornNoteServer, d: &mut Dev, at: u64) -> bool {
    let (_, t) = login(s, d, at);
    intro(s, &t, true, at + 2).active
}
fn dir(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("audit-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}
fn start(seed: u8, wal: Option<std::path::PathBuf>) -> Arc<TornNoteServer> {
    launch_server(&secrets(seed, wal), "127.0.0.1:1")
}

#[test]
fn a_note_works_once_even_after_a_restart() {
    let w = dir("ctl");
    let s = start(10, Some(w.clone()));
    let mut d = enroll(&s, 1);
    let (body, t) = login(&s, &mut d, 10);
    assert!(intro(&s, &t, true, 12).active);
    assert!(
        !intro(&s, &token(&s, body.clone(), 13), true, 14).active,
        "exact replay"
    );
    d.st.note_cursor = 1;
    assert!(!ok(&s, &mut d, 20), "same note, new nonce");
    drop(s);
    let s = start(10, Some(w));
    d.st.note_cursor = 1;
    assert!(!ok(&s, &mut d, 30), "same note after a restart");
    assert!(ok(&s, &mut d, 40));
}
#[test]
fn a_captured_login_cannot_lock_its_device_out() {
    let s = start(40, None);
    let mut d = enroll(&s, 1);
    let (body, _) = login(&s, &mut d, 10);
    // The attacker holds one old, spent request. No secrets.
    let t = token(&s, body, 100);
    probe(&s, t, 110);
    assert!(ok(&s, &mut d, 200));
}

#[test]
fn a_strange_authorization_header_is_only_refused() {
    let s = start(50, None);
    for header in ["Beare\u{e9} x", "\u{1f511}\u{1f511}", ""] {
        let h = [("authorization", header), ("x-tornnote-rp-auth", RP)];
        assert_eq!(
            call(&s, "/v1/envoy/ext-authz/a", &h, vec![], 1).status,
            401,
            "{header}"
        );
    }
}

#[test]
fn a_login_changed_in_transit_is_not_evidence_against_its_device() {
    let s = start(60, None);
    let mut d = enroll(&s, 1);
    let mut at = 10;
    for (field, value) in [
        ("leaf_addr", "00".repeat(32)),
        ("leaf_idx", "7".into()),
        ("leaf_ttl", "9".into()),
        ("epoch_t", "2".into()),
        ("pqc_profile", "plonky3-shake256".into()),
        ("base_action_digest", "11".repeat(32)),
        ("scope", "admin".into()),
        ("hw_epoch_token", "00".into()),
    ] {
        // Never delivered as sent, so its note is unspent and its challenge is fresh.
        let body = String::from_utf8(mint(&s, &mut d, at)).unwrap();
        let mut parts: Vec<String> =
            body.split('&').filter(|p| !p.starts_with(&format!("{field}="))).map(Into::into).collect();
        parts.push(format!("{field}={value}"));
        let t = token(&s, parts.join("&").into_bytes(), at + 1);
        assert!(!intro(&s, &t, true, at + 2).active, "{field} changed and still accepted");
        probe(&s, t, at + 3);
        assert!(ok(&s, &mut d, at + 20), "changing {field} revoked an honest device");
        at += 100;
    }
}

#[test]
fn anonymous_requests_cannot_grow_the_log() {
    let s = start(70, None);
    let size = || s.with_tenant("default", |t| t.adapter.trust_log.tree_size());
    let deep = probe(&s, "garbage".into(), 1);
    assert_eq!(size(), 3, "steps 4, 5 and 6");
    for at in 10..60 {
        intro(&s, &deep, false, at);
    }
    assert_eq!(size(), 4, "one token replayed is one more step");
    for i in 0..1_200 {
        probe(&s, format!("fake-{i}"), 100 + i * 10);
    }
    assert_eq!(size(), 1_000);
    // A cloned device is still caught.
    let mut d = enroll(&s, 1);
    assert!(ok(&s, &mut d, 20_000));
    d.st.note_cursor = 1;
    let (_, t) = login(&s, &mut d, 20_010);
    probe(&s, t, 20_020);
    assert!(!ok(&s, &mut d, 20_100));
}

struct Cluster {
    addrs: Vec<String>,
    nodes: Vec<Arc<TornNoteServer>>,
}
fn node(seed: u8, bind: &str, peers: &[String], wal: Option<std::path::PathBuf>) -> Arc<TornNoteServer> {
    let mut x = secrets(seed, wal);
    x.mesh_peers = peers.to_vec();
    x.cluster_size = Some(3);
    launch_server(&x, bind)
}
fn others(addrs: &[String], own: usize) -> Vec<String> {
    addrs.iter().enumerate().filter(|(i, _)| *i != own).map(|(_, a)| a.clone()).collect()
}
/// Three real servers over TCP; the third keeps its state in `wal`.
fn cluster(seed: u8, wal: &std::path::Path) -> Cluster {
    let listeners: Vec<_> = (0..3).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addrs: Vec<String> = listeners.iter().map(|l| l.local_addr().unwrap().to_string()).collect();
    let nodes: Vec<_> = (0..3)
        .map(|i| node(seed, &addrs[i], &others(&addrs, i), (i == 2).then(|| wal.to_path_buf())))
        .collect();
    for (listener, server) in listeners.into_iter().zip(&nodes) {
        let server = Arc::clone(server);
        std::thread::spawn(move || serve_proxy_with_clock(listener, server, Arc::new(|| NOW + 50)));
    }
    for n in &nodes {
        assert!(soon(|| n.is_cluster_ready()));
    }
    Cluster { addrs, nodes }
}
fn soon(check: impl Fn() -> bool) -> bool {
    (0..80).any(|_| {
        let done = check();
        if !done {
            std::thread::sleep(Duration::from_millis(100));
        }
        done
    })
}

#[test]
fn a_revocation_reaches_every_node_and_survives_a_restart() {
    let w = dir("revocation");
    let c = cluster(90, &w);
    let n = &c.nodes;
    let mut d = enroll(&n[0], 1);
    let mut honest = enroll(&n[0], 2);
    assert!(ok(&n[2], &mut d, 60));
    // A cloned device reuses a note with the real keys, and node 3 catches it.
    d.st.note_cursor = 1;
    let (_, t) = login(&n[2], &mut d, 100);
    probe(&n[2], t, 110);
    d.st.note_cursor = 5;
    for other in &n[..2] {
        let root = d.st.c0;
        let told = || other.with_tenant("default", |t| t.adapter.revocation_filter.is_commitment_revoked(&root));
        assert!(soon(told), "the revocation stayed on the node that made it");
        assert!(!ok(other, &mut d, 200));
    }
    assert!(ok(&n[1], &mut honest, 300));
    let again = node(90, "127.0.0.1:3", &others(&c.addrs, 2), Some(w));
    assert!(again.with_tenant("default", |t| t.adapter.revocation_filter.is_commitment_revoked(&d.st.c0)));
}

#[test]
fn a_node_that_was_cut_off_rejoins_and_shares_what_it_knows() {
    let w = dir("partition");
    let c = cluster(100, &w);
    let n = &c.nodes;
    let mut d = enroll(&n[0], 1);
    n[2].set_mesh_peers(vec!["127.0.0.1:9".into(), "127.0.0.1:10".into()]);
    assert!(!ok(&n[2], &mut d, 60), "a minority must not accept a login");
    let burned = 1;
    let again = node(100, "127.0.0.1:3", &others(&c.addrs, 2), Some(w));
    assert!(soon(|| again.is_cluster_ready()));
    // Node 3 may have been the only one to see that note, so the others learn it is spent.
    let spent = |s: &TornNoteServer| s.with_tenant("default", |t| t.adapter.registry.total_retained_nullifiers());
    assert!(soon(|| spent(&n[0]) >= 1 && spent(&n[1]) >= 1));
    d.st.note_cursor = burned;
    assert!(!ok(&n[0], &mut d, 200));
    assert!(ok(&n[0], &mut d, 300));
}

/// A server that answers every mesh request the way an attacker would like.
fn impostor(revoke: [u8; 32], identity: Option<MeshIdentity>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let Ok(req) = read_http_request_with_timeout(&mut stream, Duration::from_secs(2)) else {
                continue;
            };
            let body = if req.path.ends_with("note-claim") {
                serde_json::json!({"granted": true})
            } else {
                serde_json::json!({"tenant_id": "default", "epochs": [], "crl_commitments_hex": [hex::encode(revoke)]})
            }
            .to_string();
            // Everything a thief of the shared key can do, including echoing the request's id.
            let header = req.headers.get(HEADER_MESH_AUTH).zip(identity.as_ref()).map(|(sent, me)| {
                let id = hex::decode(&sent[..64]).unwrap().try_into().unwrap();
                format!("{HEADER_MESH_AUTH}: {}\r\n", me.seal_answer(id, &req.path, 200, body.as_bytes()))
            });
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n{body}",
                header.unwrap_or_default(),
                body.len()
            );
        }
    });
    addr
}

#[test]
fn an_impostor_cannot_vote_revoke_or_make_a_node_ready() {
    let mut d = enroll(&start(80, None), 1);
    let key = |n: u8| SigningKey::from_bytes(&[n; 32]);
    let pk = |n: u8| key(n).verifying_key().to_bytes();
    let mesh_secret = secrets(80, None).mesh_auth_key;
    let thief = |n: u8, secret| Some(MeshIdentity::new(secret, key(n), BTreeSet::new()));
    let launch = |peer: String, members: Vec<[u8; 32]>| {
        let mut x = secrets(80, None);
        (x.mesh_peers, x.cluster_size) = (vec![peer], Some(3));
        (x.node_seed, x.mesh_node_keys) = (Some([1; 32]), members);
        launch_server(&x, "127.0.0.1:1")
    };
    for (who, identity, members) in [
        ("no key", None, vec![]),
        ("another cluster's key", thief(9, [0; 32]), vec![]),
        ("a stolen mesh secret, with members listed", thief(9, mesh_secret), vec![pk(1), pk(2), pk(3)]),
    ] {
        let s = launch(impostor(d.st.c0, identity), members);
        std::thread::sleep(Duration::from_millis(700));
        assert!(!s.is_cluster_ready(), "{who} made a node ready");
        assert!(!s.with_tenant("default", |t| t.adapter.revocation_filter.is_commitment_revoked(&d.st.c0)));
        s.with_tenant_mut("default", |t| t.mesh_ready = true);
        assert!(!ok(&s, &mut d, 100), "{who} voted for a login");
    }
    // The same impostor does succeed as a listed member, so the refusals above mean something.
    let s = launch(impostor([0; 32], thief(2, mesh_secret)), vec![pk(1), pk(2), pk(3)]);
    assert!(soon(|| s.is_cluster_ready()));
    assert!(ok(&s, &mut d, 200));
}

#[test]
fn every_part_of_a_mesh_message_is_authenticated() {
    let id = |n: u8| MeshIdentity::new([5; 32], SigningKey::from_bytes(&[n; 32]), BTreeSet::new());
    let (a, b) = (id(1), id(2));
    let (request, header) = a.seal_request("POST", "/p", b"body").unwrap();
    let open = |m: &str, p: &str, body: &[u8], h: &str| b.open_request(m, p, body, Some(h));
    assert_eq!(open("POST", "/p", b"body", &header).unwrap().node_pk, a.node_pk());
    assert!(open("GET", "/p", b"body", &header).is_none());
    assert!(open("POST", "/q", b"body", &header).is_none());
    assert!(open("POST", "/p", b"bodY", &header).is_none());
    assert!(b.open_request("POST", "/p", b"body", None).is_none());
    for at in 0..header.len() {
        let mut bad = header.clone().into_bytes();
        bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
        assert!(open("POST", "/p", b"body", std::str::from_utf8(&bad).unwrap()).is_none(), "byte {at}");
    }
    let answer = b.seal_answer(request, "/p", 200, b"yes");
    assert_eq!(a.open_answer(request, "/p", 200, b"yes", Some(&answer)), Some(b.node_pk()));
    assert!(a.open_answer(request, "/p", 200, b"no", Some(&answer)).is_none());
    assert!(a.open_answer(request, "/p", 500, b"yes", Some(&answer)).is_none());
    assert!(a.open_answer([0; 32], "/p", 200, b"yes", Some(&answer)).is_none(), "an answer to another request");
    assert!(a.open_answer(request, "/p", 200, b"yes", Some(&header)).is_none(), "a request is not an answer");
}
