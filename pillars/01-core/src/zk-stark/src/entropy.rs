//! Randomness for the masks and salts that hide the prover's secrets.
//!
//! Every proof draws a new 32-byte seed. If none is available no proof is made, because a proof
//! with predictable masks reveals the values it is meant to hide.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("no secure randomness for the proof: {0}")]
pub struct EntropyError(pub String);

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn fresh_seed() -> Result<[u8; 32], EntropyError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| EntropyError(e.to_string()))?;
    Ok(seed)
}

/// A bare WebAssembly module has no random source. Its host supplies one through
/// [`add_host_entropy`] first, for example from `crypto.getRandomValues`.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub(crate) fn fresh_seed() -> Result<[u8; 32], EntropyError> {
    host::POOL
        .lock()
        .map_err(|_| EntropyError("entropy pool is poisoned".into()))?
        .draw()
}

/// Mix at least 32 random bytes from the host into the pool. Only WebAssembly needs this.
/// Elsewhere it checks the length and does nothing, because the operating system is used.
pub fn add_host_entropy(bytes: &[u8]) -> Result<(), EntropyError> {
    if bytes.len() < 32 {
        return Err(EntropyError("the host must supply at least 32 bytes".into()));
    }
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    host::POOL
        .lock()
        .map_err(|_| EntropyError("entropy pool is poisoned".into()))?
        .add(bytes);
    Ok(())
}

#[cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]
mod host {
    use super::EntropyError;

    #[cfg(not(test))]
    pub(super) static POOL: std::sync::Mutex<Pool> = std::sync::Mutex::new(Pool(None));

    /// Hash-based generator. Each draw replaces the state, so an old seed cannot be recovered.
    pub(super) struct Pool(pub(super) Option<[u8; 32]>);

    impl Pool {
        pub(super) fn add(&mut self, bytes: &[u8]) {
            let mut h = blake3::Hasher::new_derive_key("torn-note zk-stark host entropy v1");
            h.update(&self.0.unwrap_or([0; 32]));
            h.update(bytes);
            self.0 = Some(*h.finalize().as_bytes());
        }

        pub(super) fn draw(&mut self) -> Result<[u8; 32], EntropyError> {
            let state = self
                .0
                .ok_or_else(|| EntropyError("the host has not supplied any".into()))?;
            self.0 = Some(blake3::derive_key("torn-note zk-stark next state v1", &state));
            Ok(blake3::derive_key("torn-note zk-stark proof seed v1", &state))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_never_repeat() {
        assert_ne!(fresh_seed().unwrap(), fresh_seed().unwrap());
    }

    #[test]
    fn host_pool_fails_closed_and_never_repeats() {
        let mut pool = host::Pool(None);
        assert!(pool.draw().is_err());
        assert!(add_host_entropy(&[7; 31]).is_err());
        pool.add(&[7; 32]);
        let (a, b) = (pool.draw().unwrap(), pool.draw().unwrap());
        assert_ne!(a, b);
        assert_ne!(Some(b), pool.0);
    }
}
