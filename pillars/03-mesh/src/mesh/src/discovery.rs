use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

const NODE_ID_DOMAIN: &[u8] = b"TORN-NODE/v6\0";

/// Deterministic 32-byte XOR-metric node identity:
/// `NodeId = BLAKE3("TORN-NODE/v6\0" || node_public_key)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_public_key(node_public_key: &[u8; 32]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(NODE_ID_DOMAIN);
        h.update(node_public_key);
        Self(*h.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact big-endian XOR metric `d(a, b) = a XOR b` for deterministic peer discovery.
pub fn xor_distance(a: &NodeId, b: &NodeId) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a.0[i] ^ b.0[i];
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDescriptor {
    pub node_id: NodeId,
    pub node_public_key: [u8; 32],
    pub endpoint: String,
}

impl PeerDescriptor {
    pub fn new(node_public_key: [u8; 32], endpoint: impl Into<String>) -> Self {
        Self {
            node_id: NodeId::from_public_key(&node_public_key),
            node_public_key,
            endpoint: endpoint.into(),
        }
    }
}

/// Deterministic XOR-metric routing table requiring zero central coordinator.
/// Peers are always ordered strictly by ascending `xor_distance(local_id, peer.node_id)`.
#[derive(Debug, Clone)]
pub struct XorRoutingTable {
    local_id: NodeId,
    peers_by_distance: BTreeMap<[u8; 32], PeerDescriptor>,
}

impl XorRoutingTable {
    pub fn new(local_id: NodeId) -> Self {
        Self {
            local_id,
            peers_by_distance: BTreeMap::new(),
        }
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn len(&self) -> usize {
        self.peers_by_distance.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers_by_distance.is_empty()
    }

    pub fn insert(&mut self, peer: PeerDescriptor) -> bool {
        if peer.node_id == self.local_id {
            return false;
        }
        let dist = xor_distance(&self.local_id, &peer.node_id);
        self.peers_by_distance.insert(dist, peer).is_none()
    }

    pub fn contains(&self, node_id: &NodeId) -> bool {
        let dist = xor_distance(&self.local_id, node_id);
        self.peers_by_distance.contains_key(&dist)
    }

    pub fn remove(&mut self, node_id: &NodeId) -> Option<PeerDescriptor> {
        let dist = xor_distance(&self.local_id, node_id);
        self.peers_by_distance.remove(&dist)
    }

    pub fn closest_peers(&self, target: &NodeId, k: usize) -> Vec<PeerDescriptor> {
        let mut sorted: BTreeMap<[u8; 32], &PeerDescriptor> = BTreeMap::new();
        for peer in self.peers_by_distance.values() {
            sorted.insert(xor_distance(target, &peer.node_id), peer);
        }
        sorted.into_values().take(k).cloned().collect()
    }

    pub fn all_peers(&self) -> Vec<PeerDescriptor> {
        self.peers_by_distance.values().cloned().collect()
    }
}
