//! RFC 6238 authenticator codes: six digits, 30 seconds, one step of clock drift either way.

use totp_rs::{Builder, Totp};

pub fn build(secret: &[u8], username: &str) -> Option<Totp> {
    Builder::new()
        .with_secret(secret.to_vec())
        .with_account_name(username)
        .with_issuer(Some("Torn Note"))
        .build()
        .ok()
}

/// The time step a code belongs to, if it is valid now. Callers must reject steps already used.
pub fn matching_step(totp: &Totp, code: &str, now_ms: u64) -> Option<u64> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    (digits.len() == 6).then(|| totp.check(&digits, now_ms / 1000)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1, truncated to six digits.
    #[test]
    fn matches_the_published_vectors() {
        let totp = build(b"12345678901234567890", "ada").unwrap();
        for (time, code) in [(59, "287082"), (1_111_111_109, "081804"), (2_000_000_000, "279037")] {
            assert_eq!(matching_step(&totp, code, time * 1000), Some(time / 30));
            assert_eq!(matching_step(&totp, code, (time + 30) * 1000), Some(time / 30), "drift");
            assert_eq!(matching_step(&totp, code, (time + 90) * 1000), None, "too old");
        }
        assert_eq!(matching_step(&totp, "287 082", 59_000), Some(1), "spaces are ignored");
        for bad in ["", "28708", "2870822", "000000", "abcdef"] {
            assert_eq!(matching_step(&totp, bad, 59_000), None);
        }
    }
}
