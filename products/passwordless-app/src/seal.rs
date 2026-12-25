//! Encryption of secrets at rest.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const NONCE: usize = 24;

/// Encrypt a secret for storage, tied to the record it belongs to.
pub fn seal(key: &[u8; 32], owner: &str, secret: &[u8]) -> Vec<u8> {
    let nonce = crate::random::<NONCE>();
    let payload = Payload { msg: secret, aad: owner.as_bytes() };
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), payload)
        .expect("stored secrets are far below the cipher's limits");
    [nonce.as_slice(), &sealed].concat()
}

pub fn open(key: &[u8; 32], owner: &str, stored: &[u8]) -> Option<Vec<u8>> {
    let (nonce, sealed) = stored.split_at_checked(NONCE)?;
    let payload = Payload { msg: sealed, aad: owner.as_bytes() };
    XChaCha20Poly1305::new(key.into()).decrypt(XNonce::from_slice(nonce), payload).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_secrets_open_only_for_their_account() {
        let sealed = seal(&[1; 32], "ada", b"secret");
        assert_eq!(open(&[1; 32], "ada", &sealed).as_deref(), Some(&b"secret"[..]));
        assert_eq!(open(&[1; 32], "bob", &sealed), None);
        assert_eq!(open(&[2; 32], "ada", &sealed), None);
        assert_eq!(open(&[1; 32], "ada", &[0; 5]), None);
    }
}
