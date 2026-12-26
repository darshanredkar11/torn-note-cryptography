//! HTTP surface: routes, cookies, same-origin checks, security headers and static files.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};

use crate::api::{self, ApiError, App, Client, NewSession, Reply};
use crate::config::Config;

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

struct Site {
    origin: String,
    secure: bool,
}

pub fn router(app: Arc<App>, cfg: &Config) -> Router {
    let site = Arc::new(Site {
        origin: cfg.origin.origin().ascii_serialization(),
        secure: cfg.secure_cookies(),
    });
    let files = ServeDir::new(&cfg.web_dir).not_found_service(ServeFile::new(cfg.web_dir.join("404.html")));

    macro_rules! action {
        ($handler:path) => {
            post(|State(app): State<Arc<App>>, client: Client, Json(body)| run(app, move |a| $handler(a, &client, body)))
        };
    }
    macro_rules! remove {
        ($handler:path) => {
            delete(|State(app): State<Arc<App>>, client: Client, Path(id): Path<String>| {
                run(app, move |a| $handler(a, &client, &id))
            })
        };
    }

    let api = Router::new()
        .route("/register/start", action!(api::register_start))
        .route("/register/finish", action!(api::register_finish))
        .route("/login/start", action!(api::login_start))
        .route("/login/finish", action!(api::login_finish))
        .route("/backup/totp", action!(api::backup_totp))
        .route("/backup/recovery", action!(api::backup_recovery))
        .route("/reauth/start", action!(api::reauth_start))
        .route("/reauth/finish", action!(api::reauth_finish))
        .route("/session/renew", action!(api::session_renew))
        .route("/session/known", action!(api::session_known))
        .route("/logout", action!(api::logout))
        .route("/joins", get(|State(app): State<Arc<App>>, client: Client| run(app, move |a| api::joins(a, &client))))
        .route("/joins/start", action!(api::join_start))
        .route("/joins/recovery", action!(api::join_recovery))
        .route("/joins/approve/start", action!(api::join_approve_start))
        .route("/joins/approve/finish", action!(api::join_approve_finish))
        .route("/joins/refuse", action!(api::join_refuse))
        .route("/me", get(|State(app): State<Arc<App>>, client: Client| run(app, move |a| api::me(a, &client))))
        .route("/activity", get(|State(app): State<Arc<App>>, client: Client| run(app, move |a| api::activity(a, &client))))
        .route("/passkeys/start", action!(api::passkey_start))
        .route("/passkeys/finish", action!(api::passkey_finish))
        .route("/passkeys/{id}", remove!(api::passkey_remove))
        .route("/totp/start", action!(api::totp_start))
        .route("/totp/confirm", action!(api::totp_confirm))
        .route("/totp/remove", action!(api::totp_remove))
        .route("/recovery-codes", action!(api::recovery_codes))
        .route("/notes/enroll", action!(api::notes_enroll))
        .route("/notes/challenge", action!(api::notes_challenge))
        .route("/devices/{id}", remove!(api::device_remove))
        .route(
            "/devices/{id}/stolen",
            post(|State(app): State<Arc<App>>, client: Client, Path(id): Path<String>| {
                run(app, move |a| api::device_stolen(a, &client, &id))
            }),
        )
        .route("/approvals", get(|State(app): State<Arc<App>>, client: Client| run(app, move |a| api::approvals(a, &client))))
        .route("/approvals/start", action!(api::approval_start))
        .route("/approvals/finish", action!(api::approval_finish))
        .route("/account/remove", action!(api::account_remove))
        .fallback(|| async { ApiError::new(404, "not_found", "There is nothing at this address.") })
        // The largest request is a new book, about 62 KB.
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn_with_state(site.clone(), same_origin));

    Router::new()
        .nest("/api", api)
        .route("/healthz", get(|| async { Json(json!({ "status": "ok" })) }))
        .fallback_service(files)
        .layer(middleware::from_fn_with_state(site.clone(), security_headers))
        .layer(CompressionLayer::new())
        .layer(axum::Extension(site))
        .layer(axum::Extension(TrustProxy(cfg.trust_proxy)))
        .with_state(app)
}

#[derive(Clone, Copy)]
struct TrustProxy(bool);

/// Handlers use SQLite and proof checking, so they run off the async threads.
async fn run(app: Arc<App>, work: impl FnOnce(&App) -> Result<Reply, ApiError> + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(move || work(&app)).await {
        Ok(Ok(reply)) => reply.into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(_) => ApiError::internal().into_response(),
    }
}

fn cookie_name(secure: bool) -> &'static str {
    // The __Host- prefix stops other subdomains from planting a session, but needs HTTPS.
    if secure { "__Host-torn-note" } else { "torn-note" }
}

impl<S: Send + Sync> FromRequestParts<S> for Client {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let secure = parts.extensions.get::<Arc<Site>>().is_some_and(|s| s.secure);
        let trust = parts.extensions.get::<TrustProxy>().is_some_and(|t| t.0);
        let text = |name| parts.headers.get(name).and_then(|v: &HeaderValue| v.to_str().ok());
        let session = parts
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(name, _)| *name == cookie_name(secure))
            .map(|(_, value)| value.to_string());
        let forwarded = text("x-forwarded-for").filter(|_| trust).and_then(|v| v.rsplit(',').next());
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
        Ok(Client {
            session,
            ip: forwarded.map(|v| v.trim().to_string()).or(peer).unwrap_or_default(),
            device: api::device_name(text("user-agent").unwrap_or_default()),
        })
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let mut response = Json(self.body).into_response();
        if let Some(session) = self.session {
            response.extensions_mut().insert(session);
        }
        response
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body: Value = json!({ "error": self.code, "message": self.message });
        (status, Json(body)).into_response()
    }
}

/// Browsers always send `Origin` on state-changing requests, so anything else is refused.
async fn same_origin(State(site): State<Arc<Site>>, request: Request, next: Next) -> Response {
    let same = |h: &HeaderMap| h.get(header::ORIGIN).is_some_and(|o| o.as_bytes() == site.origin.as_bytes());
    if request.method() != Method::GET && !same(request.headers()) {
        return ApiError::new(403, "wrong_origin", "This request did not come from this site.").into_response();
    }
    let mut response = next.run(request).await;
    if let Some(change) = response.extensions_mut().remove::<NewSession>() {
        let (value, age) = match &change {
            NewSession::Set(token) => (token.as_str(), api::SESSION_MAX_MS / 1000),
            NewSession::Clear => ("", 0),
        };
        let secure = if site.secure { "; Secure" } else { "" };
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}",
            cookie_name(site.secure)
        );
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn security_headers(State(site): State<Arc<Site>>, request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("permissions-policy", "publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if site.secure {
        headers.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    }
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-cache"));
    response
}
