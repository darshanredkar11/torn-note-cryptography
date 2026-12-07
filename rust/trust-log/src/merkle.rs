use sha2::{Digest as _, Sha256};
use thiserror::Error;

pub type Digest = [u8; 32];

pub const TILE_HEIGHT: usize = 8;
pub const TILE_WIDTH: usize = 1 << TILE_HEIGHT; // 256 leaves per C2SP tile

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MerkleError {
    #[error("empty log has no root")]
    EmptyLog,
    #[error("leaf index {index} out of bounds for tree size {size}")]
    IndexOutOfBounds { index: usize, size: usize },
    #[error("invalid tree size interval: old={old_size}, new={new_size}")]
    InvalidTreeSizes { old_size: usize, new_size: usize },
    #[error("malformed inclusion proof")]
    InvalidInclusionProof,
    #[error("malformed consistency proof")]
    InvalidConsistencyProof,
    #[error("invalid tile request: level={level}, index={index}, partial={partial:?}")]
    InvalidTile {
        level: usize,
        index: usize,
        partial: Option<usize>,
    },
}

/// Pinned LogCRHF leaf hash: `SHA-256(0x00 || payload)`.
pub fn hash_leaf(payload: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(payload);
    hasher.finalize().into()
}

/// Pinned LogCRHF internal node hash: `SHA-256(0x01 || left || right)`.
pub fn hash_node(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Largest power of 2 strictly less than `n` (for `n >= 2`).
/// Matches `TornNoteFormal.TrustLog.largestPow2Lt`.
pub fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut p = 1usize;
    while p.saturating_mul(2) < n {
        p *= 2;
    }
    p
}

/// Append-only RFC 6962 / C2SP Merkle tree root over pre-hashed leaves.
pub fn tlog_root(leaf_hashes: &[Digest]) -> Option<Digest> {
    match leaf_hashes.len() {
        0 => None,
        1 => Some(leaf_hashes[0]),
        n => {
            let k = largest_pow2_lt(n);
            let left = tlog_root(&leaf_hashes[..k])?;
            let right = tlog_root(&leaf_hashes[k..])?;
            Some(hash_node(&left, &right))
        }
    }
}

/// RFC 6962 inclusion proof (`PATH`) for `index` in `leaf_hashes`.
pub fn prove_inclusion(leaf_hashes: &[Digest], index: usize) -> Result<Vec<Digest>, MerkleError> {
    let n = leaf_hashes.len();
    if n == 0 {
        return Err(MerkleError::EmptyLog);
    }
    if index >= n {
        return Err(MerkleError::IndexOutOfBounds { index, size: n });
    }
    Ok(path_recursive(index, leaf_hashes))
}

fn path_recursive(index: usize, hashes: &[Digest]) -> Vec<Digest> {
    let n = hashes.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = largest_pow2_lt(n);
    if index < k {
        let mut p = path_recursive(index, &hashes[..k]);
        p.push(tlog_root(&hashes[k..]).expect("non-empty right subtree"));
        p
    } else {
        let mut p = path_recursive(index - k, &hashes[k..]);
        p.push(tlog_root(&hashes[..k]).expect("non-empty left subtree"));
        p
    }
}

/// Verify an RFC 6962 inclusion proof for `leaf_hash` at `index` under `tree_size` and `root`.
pub fn verify_inclusion(
    leaf_hash: &Digest,
    index: usize,
    tree_size: usize,
    proof: &[Digest],
    expected_root: &Digest,
) -> Result<(), MerkleError> {
    if tree_size == 0 {
        return Err(MerkleError::EmptyLog);
    }
    if index >= tree_size {
        return Err(MerkleError::IndexOutOfBounds {
            index,
            size: tree_size,
        });
    }
    let (computed, remaining) = eval_inclusion(leaf_hash, index, tree_size, proof)?;
    if !remaining.is_empty() || &computed != expected_root {
        return Err(MerkleError::InvalidInclusionProof);
    }
    Ok(())
}

fn eval_inclusion<'a>(
    leaf_hash: &Digest,
    index: usize,
    size: usize,
    proof: &'a [Digest],
) -> Result<(Digest, &'a [Digest]), MerkleError> {
    if size == 1 {
        if !proof.is_empty() {
            return Err(MerkleError::InvalidInclusionProof);
        }
        return Ok((*leaf_hash, proof));
    }
    let (sibling, rest) = proof
        .split_last()
        .ok_or(MerkleError::InvalidInclusionProof)?;
    let k = largest_pow2_lt(size);
    if index < k {
        let (left, rem) = eval_inclusion(leaf_hash, index, k, rest)?;
        Ok((hash_node(&left, sibling), rem))
    } else {
        let (right, rem) = eval_inclusion(leaf_hash, index - k, size - k, rest)?;
        Ok((hash_node(sibling, &right), rem))
    }
}

/// RFC 6962 consistency proof (`SUBPROOF`) from `old_size` to `leaf_hashes.len()`.
pub fn prove_consistency(
    leaf_hashes: &[Digest],
    old_size: usize,
) -> Result<Vec<Digest>, MerkleError> {
    let new_size = leaf_hashes.len();
    if old_size == 0 || new_size == 0 || old_size > new_size {
        return Err(MerkleError::InvalidTreeSizes { old_size, new_size });
    }
    Ok(subproof(old_size, leaf_hashes, true))
}

fn subproof(m: usize, hashes: &[Digest], complete: bool) -> Vec<Digest> {
    let n = hashes.len();
    if m == n {
        if complete {
            Vec::new()
        } else {
            vec![tlog_root(hashes).expect("non-empty subtree")]
        }
    } else {
        let k = largest_pow2_lt(n);
        if m <= k {
            let mut p = subproof(m, &hashes[..k], complete);
            p.push(tlog_root(&hashes[k..]).expect("non-empty right subtree"));
            p
        } else {
            let mut p = subproof(m - k, &hashes[k..], false);
            p.push(tlog_root(&hashes[..k]).expect("non-empty left subtree"));
            p
        }
    }
}

/// Verify an RFC 6962 consistency proof between `(old_size, old_root)` and `(new_size, new_root)`.
pub fn verify_consistency(
    old_size: usize,
    old_root: &Digest,
    new_size: usize,
    new_root: &Digest,
    proof: &[Digest],
) -> Result<(), MerkleError> {
    if old_size == 0 || new_size == 0 || old_size > new_size {
        return Err(MerkleError::InvalidTreeSizes { old_size, new_size });
    }
    if old_size == new_size {
        if proof.is_empty() && old_root == new_root {
            return Ok(());
        }
        return Err(MerkleError::InvalidConsistencyProof);
    }

    let (old_opt, computed_new) = eval_consistency(old_size, new_size, true, old_root, proof)?;
    if let Some(computed_old) = old_opt {
        if &computed_old != old_root {
            return Err(MerkleError::InvalidConsistencyProof);
        }
    }
    if &computed_new != new_root {
        return Err(MerkleError::InvalidConsistencyProof);
    }
    Ok(())
}

fn eval_consistency(
    m: usize,
    n: usize,
    complete: bool,
    known_old_root: &Digest,
    proof: &[Digest],
) -> Result<(Option<Digest>, Digest), MerkleError> {
    if m == n {
        if complete {
            if !proof.is_empty() {
                return Err(MerkleError::InvalidConsistencyProof);
            }
            return Ok((None, *known_old_root));
        }
        if proof.len() != 1 {
            return Err(MerkleError::InvalidConsistencyProof);
        }
        return Ok((Some(proof[0]), proof[0]));
    }

    let (sibling, rest) = proof
        .split_last()
        .ok_or(MerkleError::InvalidConsistencyProof)?;
    let k = largest_pow2_lt(n);
    if m <= k {
        let (sub_old, sub_new) = eval_consistency(m, k, complete, known_old_root, rest)?;
        Ok((sub_old, hash_node(&sub_new, sibling)))
    } else {
        let (sub_old, sub_new) = eval_consistency(m - k, n - k, false, known_old_root, rest)?;
        let sub_old = sub_old.ok_or(MerkleError::InvalidConsistencyProof)?;
        Ok((Some(hash_node(sibling, &sub_old)), hash_node(sibling, &sub_new)))
    }
}

/// C2SP `tlog-tiles` tile path helper (e.g. `tile/0/000` or `tile/0/000.p/3`).
pub fn tile_path(level: usize, index: usize, partial_width: Option<usize>) -> Result<String, MerkleError> {
    if level > 63 {
        return Err(MerkleError::InvalidTile {
            level,
            index,
            partial: partial_width,
        });
    }
    let mut parts: Vec<String> = Vec::new();
    let mut rem = index;
    parts.push(format!("{:03}", rem % 1000));
    rem /= 1000;
    while rem > 0 {
        parts.push(format!("x{:03}", rem % 1000));
        rem /= 1000;
    }
    parts.reverse();
    let index_path = parts.join("/");
    match partial_width {
        None => Ok(format!("tile/{level}/{index_path}")),
        Some(w) if (1..TILE_WIDTH).contains(&w) => Ok(format!("tile/{level}/{index_path}.p/{w}")),
        Some(_) => Err(MerkleError::InvalidTile {
            level,
            index,
            partial: partial_width,
        }),
    }
}

/// Compute a C2SP Merkle tile at `(level, index)` containing complete `2^(level*TILE_HEIGHT)` subtrees.
pub fn compute_tile(
    leaf_hashes: &[Digest],
    level: usize,
    index: usize,
    partial_width: Option<usize>,
) -> Result<Vec<Digest>, MerkleError> {
    let tree_size = leaf_hashes.len();
    if tree_size == 0 {
        return Err(MerkleError::EmptyLog);
    }
    if level >= 8 {
        return Err(MerkleError::InvalidTile {
            level,
            index,
            partial: partial_width,
        });
    }
    let subtree_leaves = 1usize << (level * TILE_HEIGHT);
    let total_nodes_at_level = tree_size / subtree_leaves;
    let start_node = index.checked_mul(TILE_WIDTH).ok_or(MerkleError::InvalidTile {
        level,
        index,
        partial: partial_width,
    })?;
    if start_node >= total_nodes_at_level {
        return Err(MerkleError::InvalidTile {
            level,
            index,
            partial: partial_width,
        });
    }
    let available = total_nodes_at_level - start_node;
    let width = match partial_width {
        None => {
            if available < TILE_WIDTH {
                return Err(MerkleError::InvalidTile {
                    level,
                    index,
                    partial: partial_width,
                });
            }
            TILE_WIDTH
        }
        Some(w) => {
            if w == 0 || w >= TILE_WIDTH || available < w {
                return Err(MerkleError::InvalidTile {
                    level,
                    index,
                    partial: partial_width,
                });
            }
            w
        }
    };

    let mut hashes = Vec::with_capacity(width);
    for offset in 0..width {
        let leaf_start = (start_node + offset) * subtree_leaves;
        let leaf_end = leaf_start + subtree_leaves;
        let root = tlog_root(&leaf_hashes[leaf_start..leaf_end]).expect("power-of-two slice");
        hashes.push(root);
    }
    Ok(hashes)
}
