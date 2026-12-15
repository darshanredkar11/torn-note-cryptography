# Torn Note `v0.2.0` Attack Nullification Playbook ("Let the Attacker Attack")

This playbook traces **6 real-world cyberattack scenarios** end-to-end against Torn Note `v0.2.0`. Instead of assuming perimeter firewalls will prevent compromise, Torn Note assumes **the attacker already holds stolen endpoints, relays, or issuer keys**—and uses cryptography so every attack collapses into zero utility.

---

## Attack 1: Infostealer RAM Scraping (Pre-Spend & Post-Spend)

**Attacker Playbook:** Malware infects Host 1 and dumps `master` signing keys from RAM, or infects signing hosts immediately after an authorization to harvest `(skA_i, skB_i)`.

```mermaid
sequenceDiagram
    autonumber
    participant Att as Attacker (Malware RAM Dump)
    participant H1 as Host 1 (master)
    participant H2 as Host 2 (Half A_i)
    participant Ver as Verifier & Shard Mesh

    Note over Att,H1: Attack 1A — Pre-Spend Master Theft
    Att->>Att: Exfiltrate master key from Host 1
    Att->>Ver: Forge spend with master + synthetic (A', B')
    Ver-->>Att: REJECT (InvalidInnerProof / not in Merkle root)

    Note over H1,Ver: Legitimate Spend
    H1 & H2->>Ver: Honest 3-of-3 AuthorizationVp + STARK
    Ver->>Ver: Shard u32_be(eta[0..4]) mod M -> commitCount = 1

    Note over Att,Ver: Attack 1B — Post-Spend Key Scraping
    Att->>Att: Dump (skA_i, skB_i) after spend
    Att->>Ver: Re-sign payment to attacker account
    Ver-->>Att: REJECT 409 DoubleSpendConflict (post-spend keys are dead)
```

**Why It Fails:** Strict key subsets carry zero utility (`strict_subset_insufficiency`), unapproved keys fail Merkle membership (`no_out_of_inventory_fabrication`), and single-use leaf keys die permanently on the first commit (`reachable_store_invariant`).

---

## Attack 2: Control-Plane / Relay Takeover

**Attacker Playbook:** An adversary gains root access to the coordinator relay routing approval challenges between `master`, `Half A_i`, and `Half B_i`, attempting to read transaction details and tamper with one device's payload.

```mermaid
flowchart LR
    M["Master Device"] -->|"Encrypted Envelope (role=Master)"| RELAY["Compromised BlindRelay\n(Sees Ciphertext + MAC Only)"]
    A["Half A Device"] -->|"Encrypted Envelope (role=HalfA)"| RELAY
    B["Half B Device"] -->|"Encrypted Envelope (role=HalfB)"| RELAY
    RELAY -->|"Tampered Ciphertext OR Field Swap"| CHECK{"FactorDevice::review_and_sign"}
    CHECK -->|"Altered Bits"| E1["AuthenticationTagFailed"]
    CHECK -->|"Recipient Changed vs Preview"| E2["BlindSigningMismatch (No Blind Signing)"]
```

**Why It Fails:** `BlindRelay` routes domain-separated encrypted envelopes without decryption keys, zero plaintext fields leak inside relay structs (`oblivious_relay_e2e_catches_blind_signing_and_hides_plaintext`), and `FactorDevice::review_and_sign` refuses to sign whenever any field in `CanonicalTxPreview` diverges from user-inspected values.

---

## Attack 3: Cloud KMS Delegated Issuer Heist

**Attacker Playbook:** An attacker compromises a regional delegated issuer's KMS (`HybridKeypair`) and scripts rapid-fire batch creation to drain total supply before NOC/SOC teams revoke the delegate.

```mermaid
stateDiagram-v2
    [*] --> Admitted: "Batch <= max_notes_per_window & seq < max_batches"
    Admitted --> Quarantined: "Batch size >= quarantine_threshold"
    Quarantined --> Admitted: "epoch >= cooldown_until (Witnesses Verified)"
    Admitted --> Blocked_Velocity: "Burst exceeds max_notes_per_window"
    Quarantined --> Blocked_Quarantine: "Attempted spend during cooldown"
    Admitted --> Blocked_Quota: "batch_seq >= max_batches OR total_notes > max_note_count"
```

**Why It Fails:** Even with the delegate's genuine `HybridPq` private key, `TrustLog` enforces hard RFC 9943 quotas (`delegation_quota_invariant`) and sliding-window velocity + cooldown breakers (`velocity_bound_invariant`), rejecting anomalous bursts with `PolicyError::VelocityCircuitBreakerTripped` and `QuarantineCooldownActive`.

---

## Attack 4: Signing SDK Supply-Chain Poisoning & Bulk Dump Replay

**Attacker Playbook:** A compromised client dependency silently steals an entire pre-issued batch's leaf secrets from disk and tries to spend remaining unspent notes across multiple shards.

```mermaid
sequenceDiagram
    autonumber
    participant Att as Attacker (Stole Full Batch Secrets)
    participant S1 as Shard 3
    participant All as All 8 Shards + TrustLog

    Note over Att: Attacker probes indistinguishable leaf (happens to be tripwire decoy)
    Att->>S1: Spend nullifier eta_decoy
    S1->>S1: Match eta_decoy against registered tripwire_commitment
    S1->>All: Broadcast BATCH_REVOKED(batch_id) + TrustLog RevocationEvent
    S1-->>Att: Err(TripwireTriggeredBatchRevoked)
    Att->>All: Try spending remaining real notes in same batch
    All-->>Att: REJECT every note across all shards permanently
```

**Why It Fails:** Batches embed indistinguishable `tripwire_commitments` committed in `BatchManifest`. Hitting any decoy leaf triggers `tripwire_spend_revokes_batch`, atomically killing all remaining notes in the batch (`revoked_batch_blocks_all_future_spends`) and publishing a verifiable `RevocationEvent` to `TrustLog`.

---

## Attack 5: Nullifier Shard DDoS, Double-Spend Race & Crash Corruption

**Attacker Playbook:** An attacker floods shards with simultaneous conflicting double-spend requests, induces power-loss/SIGKILL crashes mid-flush, and replays retries across restarted nodes.

```mermaid
flowchart TB
    STORM["Concurrent Requests\n(Valid + Retries + Double-Spend Races)"] --> ROUTE["u32_be(eta[0..4]) mod M"]
    ROUTE --> WAL["ShardWal (TNWL Magic + CBOR + SHA-256 + sync_data)"]
    WAL -->|"Normal"| IDEM{"Already Consumed?"}
    IDEM -->|No| COMMIT["Commit CONSUMED -> Signed SpendReceipt"]
    IDEM -->|"Same tx_digest"| RETRY["Return Original SpendReceipt"]
    IDEM -->|"Different tx_digest"| DBL["409 DoubleSpendConflict"]
    WAL -->|"SIGKILL Partial Tail"| RECOVER["Truncate Incomplete Tail -> Replay Preserves CONSUMED"]
```

**Why It Fails:** Every nullifier maps deterministically to one shard's atomic lock + persistent SHA-256 WAL (`ShardWal`), preserving consumed nullifiers and tripwire batch bans across hard restarts while rejecting corrupt mid-file bytes (`WalError::CorruptedFrame`).

---

## Attack 6: Quantum & BN254 Cryptographic Curve Breaks

**Attacker Playbook:** A "harvest-now, decrypt/forge-later" adversary or classical exTNFS cryptanalyst uses broken BN254 pairings or discrete-log breaks on Ed25519/BabyJubjub to forge spend proofs and witness checkpoints.

```mermaid
flowchart LR
    Q["Adversary Breaks Elliptic Curve Discrete Log\n(Forges ed25519_sig)"] --> V1{"Check Classical Ed25519"}
    V1 -->|"Passes"| V2{"Check SLH-DSA-SHA2-FORS PQ Gate"}
    V2 -->|"Cannot Forge Hash Tree"| REJ1["PqcError::InvalidPqSignature"]
    Q --> ZK{"Inspect torn-note-zk-stark Spend Proof"}
    ZK -->|"Zero Curves (Goldilocks Poseidon2 + FRI)"| REJ2["Requires Breaking SHA-256 / Poseidon2 Preimage"]
```

**Why It Fails:** `torn-note-zk-stark` contains zero elliptic curves (`elliptic_curves: 0`), and `SignatureSuite::HybridPq` requires valid **SLH-DSA-SHA2-FORS** hash-tree openings alongside Ed25519 on every credential, witness checkpoint, and receipt.
