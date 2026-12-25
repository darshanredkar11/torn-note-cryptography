mod api;
mod config;
mod db;
mod limits;
mod notes;
mod seal;
mod totp;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::getrandom(&mut out).expect("operating system random source");
    out
}

fn start() -> Result<(config::Config, Arc<api::App>), String> {
    let cfg = config::Config::from_env()?;
    let app = api::App::start(&cfg)?;
    Ok((cfg, Arc::new(app)))
}

#[tokio::main]
async fn main() {
    let (cfg, app) = start().unwrap_or_else(|problem| {
        eprintln!("torn-note-app cannot start: {problem}");
        std::process::exit(1);
    });
    let address = SocketAddr::from(([0, 0, 0, 0], cfg.port));
    let listener = tokio::net::TcpListener::bind(address).await.unwrap_or_else(|e| {
        eprintln!("torn-note-app cannot listen on port {}: {e}", cfg.port);
        std::process::exit(1);
    });
    let sweeping = app.clone();
    std::thread::spawn(move || loop {
        if let Err(e) = api::sweep(&sweeping) {
            eprintln!("could not clear old notes: {}", e.message);
        }
        std::thread::sleep(std::time::Duration::from_secs(3600));
    });
    eprintln!("torn-note-app is ready at {}", cfg.origin);
    let service = web::router(app, &cfg).into_make_service_with_connect_info::<SocketAddr>();
    let serve = axum::serve(listener, service).with_graceful_shutdown(shutdown());
    if let Err(e) = serve.await {
        eprintln!("torn-note-app stopped: {e}");
    }
}

async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = interrupt => {}, _ = term.recv() => {} }
            return;
        }
    }
    let _ = interrupt.await;
}
