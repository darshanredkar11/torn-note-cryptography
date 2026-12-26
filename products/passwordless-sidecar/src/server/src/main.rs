use std::net::TcpListener;

use torn_note_server::{launch_server, load_bootstrap_secrets, serve_proxy};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let secrets = match load_bootstrap_secrets(&args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fatal startup configuration error: {e}");
            std::process::exit(1);
        }
    };
    if secrets.wal_dir.is_none() && !secrets.is_dev_ephemeral {
        eprintln!("fatal startup configuration error: TORN_WAL_DIR is required, or a restart would forget which notes were spent");
        std::process::exit(1);
    }
    if secrets.is_dev_ephemeral {
        eprintln!(
            "WARNING: running torn-note-server with --dev-ephemeral OS CSPRNG secrets (DO NOT USE IN PRODUCTION)"
        );
    }

    let bind_addr = std::env::var("TORN_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let server = launch_server(&secrets, &bind_addr);
    let listener = TcpListener::bind(&bind_addr).expect("bind torn-note-server");
    eprintln!("torn-note-server v{} listening on http://{}", env!("CARGO_PKG_VERSION"), bind_addr);
    eprintln!("this node's public key: {}", server.node_public_key().iter().map(|b| format!("{b:02x}")).collect::<String>());
    serve_proxy(listener, server).expect("serve torn-note-server");
}
