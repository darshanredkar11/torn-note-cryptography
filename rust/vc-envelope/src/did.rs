use thiserror::Error;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DidKeyError {
    #[error("invalid did:key prefix (expected did:key:z...)")]
    InvalidPrefix,
    #[error("invalid base58btc character in did:key")]
    InvalidBase58,
    #[error("invalid Ed25519 multicodec header in did:key")]
    InvalidMulticodec,
}

fn base58_encode(input: &[u8]) -> String {
    let mut digits: Vec<u8> = Vec::new();
    for &byte in input {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

fn base58_decode(s: &str) -> Result<Vec<u8>, DidKeyError> {
    let mut bytes: Vec<u8> = Vec::new();
    for b in s.as_bytes() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&c| c == *b)
            .ok_or(DidKeyError::InvalidBase58)? as u32;
        let mut carry = val;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_ones = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading_ones];
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

/// Encode a 32-byte Ed25519 public key into canonical W3C `did:key:z6Mk...`.
pub fn ed25519_pk_to_did_key(pk: &[u8; 32]) -> String {
    let mut multicodec = Vec::with_capacity(34);
    multicodec.extend_from_slice(&ED25519_MULTICODEC_PREFIX);
    multicodec.extend_from_slice(pk);
    format!("did:key:z{}", base58_encode(&multicodec))
}

/// Decode a W3C `did:key:z...` Ed25519 DID back into its 32-byte public key.
pub fn did_key_to_ed25519_pk(did: &str) -> Result<[u8; 32], DidKeyError> {
    let encoded = did.strip_prefix("did:key:z").ok_or(DidKeyError::InvalidPrefix)?;
    let raw = base58_decode(encoded)?;
    if raw.len() != 34 || raw[0..2] != ED25519_MULTICODEC_PREFIX {
        return Err(DidKeyError::InvalidMulticodec);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[2..34]);
    Ok(pk)
}
