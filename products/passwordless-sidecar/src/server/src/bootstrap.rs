use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use torn_note_vc_envelope::klein_manifold::ConstantTimeTwistPadder;

pub const DEFAULT_SECRETS_DIR: &str = "/var/run/secrets/torn-note";
pub const MIN_TOKEN_LEN: usize = 24;
pub const DEFAULT_PADDER_FLOOR_US: u64 = 6_000;
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;

const REJECTED_DEV_SECRETS: &[&str] = &[
    "torn-admin-dev-token-change-in-prod",
    "torn-rp-dev-secret-change-in-prod",
    "changeme",
    "default",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapMode {
    Production,
    DevEphemeral,
}

pub const DEFAULT_ENROLLMENT_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error("missing required production secret `{0}` (set env var, mount in TORN_SECRETS_DIR, or pass --dev-ephemeral for local testing)")]
    MissingSecret(&'static str),
    #[error("secret `{0}` violates minimum length or entropy policy")]
    WeakSecret(&'static str),
    #[error("secret `{0}` must be valid 64-char hex (32 bytes)")]
    MalformedHexSecret(&'static str),
    #[error("TORN_CLUSTER_SIZE must be the total number of nodes (>= 1) when TORN_MESH_HEADLESS_SRV is set")]
    InvalidClusterSize,
    #[error("OS CSPRNG failure: {0}")]
    Csprng(String),
}

#[derive(Debug, Clone)]
pub struct ServerBootstrapSecrets {
    pub admin_token: String,
    pub rp_secret: String,
    pub k_trap: [u8; 32],
    pub master_seed: [u8; 32],
    pub challenge_secret: [u8; 32],
    pub mesh_auth_key: [u8; 32],
    pub hw_gate_pk: [u8; 32],
    pub wal_dir: Option<PathBuf>,
    /// Seed of this node's own key (`TORN_NODE_SEED_HEX`). Without it the key is made on first start
    /// and kept in the WAL directory.
    pub node_seed: Option<[u8; 32]>,
    /// Public keys of the cluster's nodes (`TORN_MESH_NODE_KEYS`). Empty accepts any holder of the mesh secret.
    pub mesh_node_keys: Vec<[u8; 32]>,
    pub mesh_peers: Vec<String>,
    pub mesh_headless_srv: Option<String>,
    /// Total cluster size including this node (`TORN_CLUSTER_SIZE`).
    pub cluster_size: Option<usize>,
    /// How long an enrolled device can log in before it must enroll again (`TORN_ENROLLMENT_TTL_HOURS`).
    pub enrollment_ttl: Duration,
    pub padder_floor_us: u64,
    pub disable_padder: bool,
    pub max_concurrent_requests: usize,
    pub is_dev_ephemeral: bool,
}

pub type ServerBootstrapConfig = ServerBootstrapSecrets;

pub fn parse_bootstrap_mode(args: &[String]) -> BootstrapMode {
    if args.iter().skip(1).any(|a| a == "--dev-ephemeral") {
        BootstrapMode::DevEphemeral
    } else {
        BootstrapMode::Production
    }
}

pub fn parse_disable_padder(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a == "--disable-padder")
}

pub fn default_padder_from_secrets(secrets: &ServerBootstrapSecrets) -> ConstantTimeTwistPadder {
    if secrets.disable_padder {
        ConstantTimeTwistPadder::disabled()
    } else {
        ConstantTimeTwistPadder::fixed_floor(Duration::from_micros(secrets.padder_floor_us))
    }
}

/// This node's own key: configured, or made on first start and kept in the WAL directory.
pub fn load_node_key(secrets: &ServerBootstrapSecrets) -> std::io::Result<ed25519_dalek::SigningKey> {
    use std::io::Write;
    let random = || csprng_32().map_err(|e| std::io::Error::other(e.to_string()));
    let seed = match (&secrets.node_seed, &secrets.wal_dir) {
        (Some(seed), _) => *seed,
        (None, None) => random()?,
        (None, Some(dir)) => {
            let path = dir.join("node.key");
            match std::fs::read(&path) {
                Ok(raw) => raw
                    .try_into()
                    .map_err(|_| std::io::Error::other(format!("{} is not 32 bytes", path.display())))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let seed = random()?;
                    std::fs::create_dir_all(dir)?;
                    let mut options = std::fs::OpenOptions::new();
                    options.write(true).create(true).truncate(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                    let tmp = dir.join("node.key.tmp");
                    let mut file = options.open(&tmp)?;
                    file.write_all(&seed)?;
                    file.sync_all()?;
                    std::fs::rename(&tmp, &path)?;
                    seed
                }
                Err(e) => return Err(e),
            }
        }
    };
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

pub fn derive_subkey(master_seed: &[u8; 32], label: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(master_seed, label).as_bytes()
}

pub fn csprng_32() -> Result<[u8; 32], BootstrapError> {
    let mut out = [0u8; 32];
    getrandom::getrandom(&mut out).map_err(|e| BootstrapError::Csprng(e.to_string()))?;
    Ok(out)
}

fn read_secret_value(
    name: &'static str,
    secrets_dir: &Path,
    get_env: &impl Fn(&str) -> Option<String>,
) -> Result<String, BootstrapError> {
    if let Some(val) = get_env(name) {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    let path = secrets_dir.join(name);
    if let Ok(content) = std::fs::read_to_string(&path) {
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(BootstrapError::MissingSecret(name))
}

fn validate_secret_token(name: &'static str, val: &str) -> Result<String, BootstrapError> {
    if val.len() < MIN_TOKEN_LEN {
        return Err(BootstrapError::WeakSecret(name));
    }
    let lower = val.to_ascii_lowercase();
    if REJECTED_DEV_SECRETS.iter().any(|bad| lower == *bad) {
        return Err(BootstrapError::WeakSecret(name));
    }
    if val.as_bytes().iter().all(|&b| b == val.as_bytes()[0]) {
        return Err(BootstrapError::WeakSecret(name));
    }
    Ok(val.to_string())
}

fn decode_high_entropy_hex_32(name: &'static str, hex_str: &str) -> Result<[u8; 32], BootstrapError> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| BootstrapError::MalformedHexSecret(name))?;
    let bytes = <[u8; 32]>::try_from(raw.as_slice())
        .map_err(|_| BootstrapError::MalformedHexSecret(name))?;
    if bytes.iter().all(|&b| b == bytes[0]) {
        return Err(BootstrapError::WeakSecret(name));
    }
    Ok(bytes)
}

fn parse_optional_env_path(
    name: &'static str,
    get_env: &impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    get_env(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn parse_optional_env_string(
    name: &'static str,
    get_env: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    get_env(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_mesh_peers_env(get_env: &impl Fn(&str) -> Option<String>) -> Vec<String> {
    get_env("TORN_MESH_PEERS")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_mesh_auth_key(
    secrets_dir: &Path,
    master_seed: &[u8; 32],
    get_env: &impl Fn(&str) -> Option<String>,
) -> [u8; 32] {
    match read_secret_value("TORN_MESH_SECRET", secrets_dir, get_env) {
        Ok(secret) => blake3::derive_key("TORN-MESH-AUTH/v1", secret.as_bytes()),
        Err(_) => blake3::derive_key("TORN-MESH-AUTH/v1", master_seed),
    }
}

fn resolve_hw_gate_pk(
    secrets_dir: &Path,
    master_seed: &[u8; 32],
    get_env: &impl Fn(&str) -> Option<String>,
) -> Result<[u8; 32], BootstrapError> {
    match read_secret_value("TORN_HW_GATE_PK_HEX", secrets_dir, get_env) {
        Ok(v) => decode_high_entropy_hex_32("TORN_HW_GATE_PK_HEX", &v),
        Err(BootstrapError::MissingSecret(_)) => {
            let sk = ed25519_dalek::SigningKey::from_bytes(&derive_subkey(
                master_seed,
                b"TORN-SERVER/hw-gate/v1",
            ));
            Ok(sk.verifying_key().to_bytes())
        }
        Err(e) => Err(e),
    }
}

pub fn load_bootstrap_secrets_from(
    mode: BootstrapMode,
    secrets_dir: &Path,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<ServerBootstrapSecrets, BootstrapError> {
    let args = match mode {
        BootstrapMode::Production => vec!["torn-note-server".to_string()],
        BootstrapMode::DevEphemeral => {
            vec!["torn-note-server".to_string(), "--dev-ephemeral".to_string()]
        }
    };
    load_bootstrap_secrets_with_args_from(&args, secrets_dir, get_env)
}

pub fn load_bootstrap_secrets_with_args_from(
    args: &[String],
    secrets_dir: &Path,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<ServerBootstrapSecrets, BootstrapError> {
    let mode = parse_bootstrap_mode(args);
    let disable_padder = parse_disable_padder(args);
    let padder_floor_us = get_env("TORN_PADDER_FLOOR_US")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_PADDER_FLOOR_US);
    let max_concurrent_requests = get_env("TORN_MAX_CONCURRENT_REQUESTS")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|v| v.max(1))
        .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS);

    let wal_dir = parse_optional_env_path("TORN_WAL_DIR", &get_env);
    let mesh_peers = parse_mesh_peers_env(&get_env);
    let node_seed = match read_secret_value("TORN_NODE_SEED_HEX", secrets_dir, &get_env) {
        Ok(v) => Some(decode_high_entropy_hex_32("TORN_NODE_SEED_HEX", &v)?),
        Err(_) => None,
    };
    let mesh_node_keys = parse_optional_env_string("TORN_MESH_NODE_KEYS", &get_env)
        .map(|raw| {
            raw.split(',')
                .filter(|k| !k.trim().is_empty())
                .map(|k| decode_high_entropy_hex_32("TORN_MESH_NODE_KEYS", k))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let mesh_headless_srv = parse_optional_env_string("TORN_MESH_HEADLESS_SRV", &get_env);

    let enrollment_ttl = get_env("TORN_ENROLLMENT_TTL_HOURS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|hours| *hours > 0)
        .map_or(DEFAULT_ENROLLMENT_TTL, |hours| Duration::from_secs(hours.saturating_mul(3600)));
    let cluster_size = parse_optional_env_string("TORN_CLUSTER_SIZE", &get_env)
        .map(|v| v.parse::<usize>().ok().filter(|n| *n > 0).ok_or(BootstrapError::InvalidClusterSize))
        .transpose()?;
    if mesh_headless_srv.is_some() && cluster_size.is_none() {
        return Err(BootstrapError::InvalidClusterSize);
    }

    match mode {
        BootstrapMode::DevEphemeral => {
            let admin_token = hex::encode(csprng_32()?);
            let rp_secret = hex::encode(csprng_32()?);
            let k_trap = csprng_32()?;
            let master_seed = csprng_32()?;
            let challenge_secret = csprng_32()?;
            let mesh_auth_key = resolve_mesh_auth_key(secrets_dir, &master_seed, &get_env);
            let hw_gate_pk = resolve_hw_gate_pk(secrets_dir, &master_seed, &get_env)?;
            Ok(ServerBootstrapSecrets {
                admin_token,
                rp_secret,
                k_trap,
                master_seed,
                challenge_secret,
                mesh_auth_key,
                hw_gate_pk,
                wal_dir,
                node_seed,
                mesh_node_keys,
                mesh_peers,
                mesh_headless_srv,
                cluster_size,
                enrollment_ttl,
                padder_floor_us,
                disable_padder,
                max_concurrent_requests,
                is_dev_ephemeral: true,
            })
        }
        BootstrapMode::Production => {
            // Without it a restart would forget which notes were spent.
            if wal_dir.is_none() {
                return Err(BootstrapError::MissingSecret("TORN_WAL_DIR"));
            }
            let admin_raw = read_secret_value("TORN_ADMIN_TOKEN", secrets_dir, &get_env)?;
            let rp_raw = read_secret_value("TORN_RP_SECRET", secrets_dir, &get_env)?;
            let k_trap_raw = read_secret_value("TORN_K_TRAP_HEX", secrets_dir, &get_env)?;
            let master_raw = read_secret_value("TORN_MASTER_SEED_HEX", secrets_dir, &get_env)?;

            let admin_token = validate_secret_token("TORN_ADMIN_TOKEN", &admin_raw)?;
            let rp_secret = validate_secret_token("TORN_RP_SECRET", &rp_raw)?;
            let k_trap = decode_high_entropy_hex_32("TORN_K_TRAP_HEX", &k_trap_raw)?;
            let master_seed = decode_high_entropy_hex_32("TORN_MASTER_SEED_HEX", &master_raw)?;
            let challenge_secret =
                match read_secret_value("TORN_CHALLENGE_SECRET_HEX", secrets_dir, &get_env) {
                    Ok(v) => decode_high_entropy_hex_32("TORN_CHALLENGE_SECRET_HEX", &v)?,
                    Err(BootstrapError::MissingSecret(_)) => {
                        derive_subkey(&master_seed, b"TORN-SERVER/challenge/v1")
                    }
                    Err(e) => return Err(e),
                };
            let mesh_auth_key = resolve_mesh_auth_key(secrets_dir, &master_seed, &get_env);
            let hw_gate_pk = resolve_hw_gate_pk(secrets_dir, &master_seed, &get_env)?;

            Ok(ServerBootstrapSecrets {
                admin_token,
                rp_secret,
                k_trap,
                master_seed,
                challenge_secret,
                mesh_auth_key,
                hw_gate_pk,
                wal_dir,
                node_seed,
                mesh_node_keys,
                mesh_peers,
                mesh_headless_srv,
                cluster_size,
                enrollment_ttl,
                padder_floor_us,
                disable_padder,
                max_concurrent_requests,
                is_dev_ephemeral: false,
            })
        }
    }
}

pub fn load_bootstrap_secrets(args: &[String]) -> Result<ServerBootstrapSecrets, BootstrapError> {
    let secrets_dir = std::env::var("TORN_SECRETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SECRETS_DIR));
    load_bootstrap_secrets_with_args_from(args, &secrets_dir, |k| std::env::var(k).ok())
}
