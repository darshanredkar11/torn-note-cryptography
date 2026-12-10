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
    let mldsa65_kid = format!(
        "mldsa65-{}",
        hex::encode(&Sha256::digest(mldsa65_pk_bytes)[..6])
    );
    let mldsa44_kid = format!(
        "mldsa44-{}",
        hex::encode(&Sha256::digest(mldsa44_pk_bytes)[..6])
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

    let pqc = PqcJwksDocument {
        keys: vec![
            AkpJwk {
                kty: "AKP".to_string(),
                alg: "ML-DSA-65".to_string(),
                key_use: "sig".to_string(),
                kid: mldsa65_kid,
                pub_b64u: b64url_encode(mldsa65_pk_bytes),
            },
            AkpJwk {
                kty: "AKP".to_string(),
                alg: "ML-DSA-44".to_string(),
                key_use: "sig".to_string(),
                kid: mldsa44_kid,
                pub_b64u: b64url_encode(mldsa44_pk_bytes),
            },
        ],
    };

    (legacy, pqc)
}
