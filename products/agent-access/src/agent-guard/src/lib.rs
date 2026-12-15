use serde::{Deserialize, Serialize};
use torn_note_klein_edge::{KleinEdgeEngine, KleinTransitionOutput};
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::NullifierRegistry;
use torn_note_nullifier_registry::surgical_decoy::{LeafAddress, SurgicalDecoyTable};

use crate::hash_native_inner::HashNativeVerifyError;

pub mod hash_native_inner {
    use thiserror::Error;

    #[derive(Debug, Error)]
    pub enum HashNativeVerifyError {
        #[error("{0}")]
        Failed(String),
    }
}

use torn_note_vc_envelope::hash_native::{
    derive_hash_native_action_digest, derive_hash_native_nullifier, verify_hash_native_spend,
    HashNativeSpendProof,
};

/// RFC 8693 / IETF Transaction Token request for a single AI Agent MCP tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTransactionRequest {
    pub agent_id: String,
    pub tool_name: String,
    pub args_canonical_json: String,
    pub aud: String,
    pub nonce: String,
    pub channel_binding: [u8; 32],
    pub root_c0: [u8; 32],
    pub nullifier: [u8; 32],
    pub proof: HashNativeSpendProof,
    pub delegation_depth: u32,
    pub now_ms: u64,
}

/// Verified IETF Transaction Token (`txn_token`) claim summary (emitted only when `active == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTxnToken {
    pub active: bool,
    pub txn_id: String,
    pub sub: String,
    pub aud: String,
    pub tool_name: String,
    pub args_digest_hex: String,
    pub delegation_depth: u32,
    pub expires_at_ms: u64,
}

/// Stateful-window AI Agent & MCP Execution Guard backing single-use Transaction Tokens
/// with `01-core` Hash-Native capabilities and `02-klein-bottle` non-orientable absorption.
pub struct McpAgentAccessGuard {
    pub klein: KleinEdgeEngine,
    pub registry: NullifierRegistry,
    pub decoys: SurgicalDecoyTable,
    pub window: EpochWindow,
    pub max_delegation_depth: u32,
    pub route_scope: String,
    trusted_c0_roots: std::collections::BTreeSet<[u8; 32]>,
}

impl McpAgentAccessGuard {
    pub fn new(
        klein: KleinEdgeEngine,
        registry: NullifierRegistry,
        window: EpochWindow,
        max_delegation_depth: u32,
    ) -> Self {
        Self {
            klein,
            registry,
            decoys: SurgicalDecoyTable::new(window.delta),
            window,
            max_delegation_depth,
            route_scope: "/mcp/tools/call".to_string(),
            trusted_c0_roots: std::collections::BTreeSet::new(),
        }
    }

    pub fn register_agent_root(&mut self, c0: [u8; 32]) {
        self.trusted_c0_roots.insert(c0);
    }

    pub fn decoy_agent_leaf(&mut self, aud: &str, epoch_t: u64, note_j: u64) -> LeafAddress {
        let addr = LeafAddress::derive(aud, &self.route_scope, epoch_t, note_j);
        self.decoys.decoy_leaf(addr, epoch_t);
        addr
    }

    /// Evaluate an MCP tool execution request.
    /// Valid single-use capabilities consume 1 nullifier on `sigma = +1` (`203 B` token).
    /// Replays, tampered args, depth escalation, or decoyed leaves silently twist to `sigma = -1`
    /// with zero registry mutations.
    pub fn authorize_tool_call(
        &mut self,
        req: &McpTransactionRequest,
        session_ttl_ms: u64,
    ) -> Result<(KleinTransitionOutput, Option<VerifiedTxnToken>), HashNativeVerifyError> {
        let leaf_addr = LeafAddress::derive(
            &req.aud,
            &self.route_scope,
            req.proof.epoch_t as u64,
            req.proof.note_j as u64,
        );
        let pre_blocked = self.registry.is_nullifier_spent(&req.nullifier)
            || self.decoys.is_decoyed(leaf_addr, req.proof.epoch_t as u64)
            || !self.trusted_c0_roots.contains(&req.root_c0)
            || req.delegation_depth > self.max_delegation_depth
            || self.window.validate(req.proof.epoch_t as u64, 0).is_err();

        let (aud_dig, nonce_dig) =
            derive_hash_native_action_digest(&req.aud, &req.nonce, &req.tool_name, req.args_canonical_json.as_bytes());
        let expected_eta = derive_hash_native_nullifier(
            &req.proof.leaf_secret,
            &aud_dig,
            &nonce_dig,
            &req.channel_binding,
        );

        let verify_ok = !pre_blocked
            && expected_eta == req.nullifier
            && verify_hash_native_spend(
                &req.proof,
                &req.root_c0,
                &aud_dig,
                &nonce_dig,
                &req.channel_binding,
                &req.nullifier,
            )
            .is_ok();

        let chan_fp =
            KleinEdgeEngine::channel_fingerprint(&req.aud, &req.nonce, &req.channel_binding);
        let salt = *blake3::hash(req.args_canonical_json.as_bytes()).as_bytes();
        let provenance_ok = self.trusted_c0_roots.contains(&req.root_c0);

        let admitted = if verify_ok {
            let tx_digest = *blake3::hash(&[&aud_dig[..], &nonce_dig[..]].concat()).as_bytes();
            let batch_label = format!("mcp:{}", req.tool_name);
            self.registry
                .commit_in_window(
                    req.nullifier,
                    tx_digest,
                    &batch_label,
                    req.proof.epoch_t as u64,
                    &self.window,
                    None,
                )
                .is_ok()
        } else {
            false
        };

        let scope = format!("mcp:{}", req.tool_name);
        let (orientation, session_key, has_sealed, issued, expires, verified_txn) = if admitted {
            let key = self.klein.derive_real_key(&req.nullifier, 0);
            let args_digest_hex = hex::encode(blake3::hash(req.args_canonical_json.as_bytes()).as_bytes());
            let txn = VerifiedTxnToken {
                active: true,
                txn_id: hex::encode(&req.nullifier[..12]),
                sub: format!("agent:{}", req.agent_id),
                aud: req.aud.clone(),
                tool_name: req.tool_name.clone(),
                args_digest_hex,
                delegation_depth: req.delegation_depth,
                expires_at_ms: req.now_ms.saturating_add(session_ttl_ms),
            };
            (
                torn_note_klein_edge::Orientation::RealPlusOne,
                key,
                true,
                req.now_ms,
                txn.expires_at_ms,
                Some(txn),
            )
        } else {
            let key = self.klein.derive_shadow_key(&req.nullifier, 0);
            (
                torn_note_klein_edge::Orientation::ShadowMinusOne,
                key,
                false,
                0,
                0,
                None,
            )
        };

        let tok = self
            .klein
            .seal_token(
                orientation,
                0,
                &req.root_c0,
                &req.nullifier,
                &chan_fp,
                &session_key,
                &salt,
                provenance_ok,
                false,
                has_sealed,
                issued,
                expires,
                req.proof.epoch_t as u64,
                &req.aud,
                &scope,
                "hash-native",
            )
            .map_err(|e| HashNativeVerifyError::Failed(e.to_string()))?;

        let (chall, _) = self
            .klein
            .build_challenge_envelope_with_mirror(
                &session_key,
                &req.nullifier,
                (req.proof.epoch_t as u64).saturating_add(1),
                torn_note_klein_edge::INITIAL_SCOPE_BLOB_LEN,
                0,
                false,
            )
            .map_err(|e| HashNativeVerifyError::Failed(e.to_string()))?;

        Ok((
            KleinTransitionOutput {
                http_status: 200,
                opaque_token_cbor: tok,
                next_challenge_cbor: chall,
            },
            verified_txn,
        ))
    }
}
