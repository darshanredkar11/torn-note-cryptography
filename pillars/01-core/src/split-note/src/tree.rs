//! The inventory tree of chapter 2: tagged leaves, nodes and padding, with strict bounds.

use sha2::{Digest, Sha256};

use crate::Hash;

pub fn note_id(pk_seed: &Hash, position: u32) -> [u8; 36] {
    let mut id = [0; 36];
    id[..32].copy_from_slice(pk_seed);
    id[32..].copy_from_slice(&position.to_be_bytes());
    id
}

pub fn leaf(id: &[u8], half_a: &Hash, half_b: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    for part in [b"TORN-NOTE/leaf/v1".as_slice(), id, half_a, half_b] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn empty_leaf() -> Hash {
    Sha256::digest(b"\x02TORN-NOTE/empty-leaf/v1").into()
}

pub struct Tree(Vec<Vec<Hash>>);

impl Tree {
    /// `leaves` must not be empty.
    pub fn new(leaves: &[Hash]) -> Self {
        let mut level = leaves.to_vec();
        level.resize(leaves.len().next_power_of_two(), empty_leaf());
        let mut levels = vec![level];
        while levels[levels.len() - 1].len() > 1 {
            levels.push(levels[levels.len() - 1].chunks_exact(2).map(|p| node(&p[0], &p[1])).collect());
        }
        Self(levels)
    }

    pub fn root(&self) -> Hash {
        self.0[self.0.len() - 1][0]
    }

    pub fn path(&self, index: usize) -> Vec<Hash> {
        (0..self.0.len() - 1).map(|d| self.0[d][(index >> d) ^ 1]).collect()
    }
}

pub fn verify_path(leaf: &Hash, index: u32, count: u32, path: &[Hash], root: &Hash) -> bool {
    if index >= count || path.len() != count.next_power_of_two().trailing_zeros() as usize {
        return false;
    }
    let step = |(at, i): (Hash, u32), sibling: &Hash| {
        (if i & 1 == 0 { node(&at, sibling) } else { node(sibling, &at) }, i >> 1)
    };
    path.iter().fold((*leaf, index), step).0 == *root
}
