# Torn Note — Non-Rust Reference Implementations

[`rust/`](../rust/) is the **canonical, Lean 4-verified production core** for Torn Note (`v0.2.0`–`v0.6.0`), containing the `Plonky3` zero-knowledge STARK ratchet prover (`zk-stark`), the non-orientable Klein Bottle verification state machine (`vc-envelope`), the OAuth 2.0 / RFC 8693 passwordless sidecar (`adapter`), the epoch-sharded nullifier & surgical leaf decoy store (`nullifier-registry`), the witnessed transparency log (`trust-log`), the entangled state-vector mesh (`mesh`), and the deployable proxy binary (`server`).

This directory houses **cross-language reference bindings, client libraries, and classical golden-vector parity implementations**:

- [`java/`](java/) — Java 21 core protocol verifier and the `business-identity-wallet` demonstration application verified against [`vectors/v1_golden.json`](../vectors/v1_golden.json).
- [`node/`](node/) — Node.js 20+ reference implementation of canonical tuple encoding, domain-separated Merkle trees, Bound Shamir secret sharing over $\mathbb{F}_{2^8}$, Identity Vault, and end-to-end golden-vector scenario tests.
