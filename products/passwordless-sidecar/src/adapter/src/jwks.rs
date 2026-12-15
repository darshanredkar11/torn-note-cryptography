use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::codec::b64url_encode;

/// Legacy classical JWK (`OKP` / `Ed25519`) served at `/.well-known/jwks.json`
/// so legacy OIDC parsers (e.g. Nimbus JOSE+JWT) never crash on `AKP` keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyOkpJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyJwksDocument {
    pub keys: Vec<LegacyOkpJwk>,
}

/// Wire-accurate RFC 9964 Algorithm Key Pair (`AKP`) JWK served exclusively at `/.well-known/jwks-pqc.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AkpJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    #[serde(rename = "pub")]
    pub pub_b64u: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcJwksDocument {
    pub keys: Vec<AkpJwk>,
}

/// Exact FIPS 204 ML-DSA-65 public key size in bytes.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// Exact FIPS 204 ML-DSA-44 public key size in bytes.
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
/// Stateful hash-based XMSS-MT-FORS public key size in bytes (`pk_seed[32] || root[32]`).
pub const XMSS_MT_FORS_PUBLIC_KEY_BYTES: usize = 64;
/// Honest RFC 9964 / JOSE algorithm identifier emitted for `torn-note-trust-log` XMSS-MT-FORS keys.
pub const PQ_ALG_XMSS_FORS: &str = "XMSS-MT-SHA2-FORS-H16";

/// Construct a validated RFC 9964 `AKP` JWK whose `alg` matches the cryptographic byte length
/// of `pk_bytes`. Returns `None` if the byte length does not correspond to any supported PQ scheme;
/// NEVER emits `"ML-DSA-65"` or `"ML-DSA-44"` unless backed by genuine 1952-byte / 1312-byte keys.
pub fn akp_jwk_from_verified_key(pk_bytes: &[u8]) -> Option<AkpJwk> {
    let digest = hex::encode(&Sha256::digest(pk_bytes)[..6]);
    match pk_bytes.len() {
        MLDSA65_PUBLIC_KEY_BYTES => Some(AkpJwk {
            kty: "AKP".to_string(),
            alg: "ML-DSA-65".to_string(),
            key_use: "sig".to_string(),
            kid: format!("mldsa65-{digest}"),
            pub_b64u: b64url_encode(pk_bytes),
        }),
        MLDSA44_PUBLIC_KEY_BYTES => Some(AkpJwk {
            kty: "AKP".to_string(),
            alg: "ML-DSA-44".to_string(),
            key_use: "sig".to_string(),
            kid: format!("mldsa44-{digest}"),
            pub_b64u: b64url_encode(pk_bytes),
        }),
        XMSS_MT_FORS_PUBLIC_KEY_BYTES => Some(AkpJwk {
            kty: "AKP".to_string(),
            alg: PQ_ALG_XMSS_FORS.to_string(),
            key_use: "sig".to_string(),
            kid: format!("xmssfors-{digest}"),
            pub_b64u: b64url_encode(pk_bytes),
        }),
        _ => None,
    }
}

/// Build isolated legacy vs RFC 9964 PQC JWKS discovery documents.
pub fn build_isolated_jwks(
    classical_ed25519_pk: &[u8; 32],
    mldsa65_pk_bytes: &[u8],
    mldsa44_pk_bytes: &[u8],
) -> (LegacyJwksDocument, PqcJwksDocument) {
    let classical_kid = format!(
        "ed25519-{}",
        hex::encode(&Sha256::digest(classical_ed25519_pk)[..6])
    );

    let legacy = LegacyJwksDocument {
        keys: vec![LegacyOkpJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            alg: "EdDSA".to_string(),
            key_use: "sig".to_string(),
            kid: classical_kid,
            x: b64url_encode(classical_ed25519_pk),
        }],
    };

    let mut keys = Vec::new();
    for slot in [mldsa65_pk_bytes, mldsa44_pk_bytes] {
        if let Some(jwk) = akp_jwk_from_verified_key(slot) {
            if !keys.iter().any(|existing: &AkpJwk| existing.kid == jwk.kid) {
                keys.push(jwk);
            }
        }
    }

    (legacy, PqcJwksDocument { keys })
}
