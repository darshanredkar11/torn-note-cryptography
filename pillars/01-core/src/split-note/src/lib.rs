//! A note torn in two.
//!
//! Each note commits to two single-use keys: Half A, held by a device, and Half B, held by the
//! server. A spend needs both to sign the same transaction. The server destroys Half B in the act,
//! so a used note is dead, and destroying a whole book's halves makes a stolen device's notes
//! worthless. There is no list of used notes: a note is spendable only while its Half B exists.
//!
//! A book covers `epochs` periods with `notes_per_epoch` notes each. Both sides hold one secret for
//! the current epoch and ratchet it forward one way, so neither can go back to an epoch it has left.
//!
//! The Merkle leaf, node and padding rules are the ones in `MATHEMATICAL_OPERABILITY_REFERENCE.md`,
//! chapter 2, so the Node and Java verifiers accept the same paths.

mod tree;
#[cfg(target_arch = "wasm32")]
mod wasm;
mod wire;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use torn_note_trust_log::pqc::{half_public_key, half_recover_public_key, half_sign, HalfSignature, NoteHalf};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use tree::{verify_path, Tree};
pub use wire::hex32;

pub type Hash = [u8; 32];

/// How many past epochs stay spendable, for a note in flight while the epoch changes.
pub const GRACE_EPOCHS: u32 = 1;
const MAX_NOTES: u32 = 1 << 16;

const RATCHET_DOMAIN: &[u8] = b"TORN-SPLIT/ratchet/v1\0";
const HALF_SEED_DOMAIN: &[u8] = b"TORN-SPLIT/half-seed/v1\0";
const TX_DOMAIN: &[u8] = b"TORN-SPLIT/tx/v1\0";
const ETA_DOMAIN: &[u8] = b"TORN-SPLIT/eta/v1\0";

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SplitError {
    #[error("a book needs at least one epoch and one note, and at most 65,536 notes")]
    BadShape,
    #[error("the two sides disagree about this book")]
    BadOffer,
    #[error("epochs only move forward")]
    PastEpoch,
    #[error("the book has ended")]
    BookEnded,
    #[error("no notes left in this epoch")]
    EpochSpent,
    #[error("the note is malformed")]
    Malformed,
    #[error("the note is not from this book, or was made for something else")]
    NotThisNote,
    #[error("the other half of this note is gone")]
    HalfGone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shape {
    pub epochs: u32,
    pub notes_per_epoch: u32,
}

impl Shape {
    fn check(self) -> Result<Self, SplitError> {
        match self.epochs.checked_mul(self.notes_per_epoch) {
            Some(1..=MAX_NOTES) => Ok(self),
            _ => Err(SplitError::BadShape),
        }
    }

    pub fn total(self) -> u32 {
        self.epochs * self.notes_per_epoch
    }

    /// Zero-based place of note `number` (from 1) of `epoch` (from 1) in the book.
    fn position(self, epoch: u32, number: u32) -> Option<u32> {
        let valid = (1..=self.epochs).contains(&epoch) && (1..=self.notes_per_epoch).contains(&number);
        valid.then(|| (epoch - 1) * self.notes_per_epoch + (number - 1))
    }
}

/// What a note is spent on: the four anchors. Changing any of them makes both signatures useless.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anchors {
    pub audience: String,
    pub nonce: String,
    #[serde(with = "hex32")]
    pub channel_binding: Hash,
    #[serde(with = "hex32")]
    pub action: Hash,
}

/// `encodeTuple`, chapter 1: every part is preceded by its length.
fn hash_tuple(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update(domain);
    for part in parts {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn tx_digest(root: &Hash, epoch: u32, number: u32, a: &Anchors) -> Hash {
    hash_tuple(
        TX_DOMAIN,
        &[
            root,
            &epoch.to_be_bytes(),
            &number.to_be_bytes(),
            a.audience.as_bytes(),
            a.nonce.as_bytes(),
            &a.channel_binding,
            &a.action,
        ],
    )
}

/// Identifies a note across transactions, for receipts and audit.
fn nullifier(root: &Hash, epoch: u32, number: u32) -> Hash {
    hash_tuple(ETA_DOMAIN, &[root, &epoch.to_be_bytes(), &number.to_be_bytes()])
}

/// One side's secret for one epoch.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct EpochSecret(#[serde(with = "hex32")] Hash);

impl EpochSecret {
    /// Replace this secret by the next epoch's. The old one cannot be recovered from it.
    fn ratchet(&mut self) {
        self.0 = hash_tuple(RATCHET_DOMAIN, &[&self.0]);
    }

    fn half_seed(&self, half: NoteHalf, position: u32) -> Hash {
        hash_tuple(HALF_SEED_DOMAIN, &[&self.0, &[half as u8], &position.to_be_bytes()])
    }

    /// Public keys of every half this side will hold, for all epochs.
    fn public_halves(&self, half: NoteHalf, pk_seed: &Hash, shape: Shape) -> Vec<Hash> {
        let mut secret = self.clone();
        let mut out = Vec::with_capacity(shape.total() as usize);
        for epoch in 0..shape.epochs {
            for slot in 0..shape.notes_per_epoch {
                let position = epoch * shape.notes_per_epoch + slot;
                let mut seed = secret.half_seed(half, position);
                out.push(half_public_key(&seed, pk_seed, half, position));
                seed.zeroize();
            }
            secret.ratchet();
        }
        out
    }
}

fn leaves(pk_seed: &Hash, a: &[Hash], b: &[Hash]) -> Vec<Hash> {
    a.iter().zip(b).enumerate().map(|(i, (a, b))| tree::leaf(&tree::note_id(pk_seed, i as u32), a, b)).collect()
}

/// Sent by a device to open a book.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Offer {
    #[serde(with = "hex32")]
    pub pk_seed: Hash,
    pub shape: Shape,
    #[serde(with = "wire::hex_list")]
    pub half_a: Vec<Hash>,
}

/// The server's answer: its public halves, and the root both sides must agree on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Acceptance {
    #[serde(with = "wire::hex_list")]
    pub half_b: Vec<Hash>,
    #[serde(with = "hex32")]
    pub root: Hash,
}

/// A torn-off note: Half A's signature and the note's place in the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub epoch: u32,
    pub number: u32,
    pub signature: HalfSignature,
    pub path: Vec<Hash>,
}

/// The device's side of a book.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceBook {
    #[serde(with = "hex32")]
    pk_seed: Hash,
    shape: Shape,
    epoch: u32,
    next_number: u32,
    secret: EpochSecret,
    /// Public halves until the server answers, then the leaves of the tree.
    #[serde(with = "wire::hex_list")]
    leaves: Vec<Hash>,
    #[serde(with = "hex32")]
    root: Hash,
}

impl DeviceBook {
    /// Start a book. `secret` and `pk_seed` must be fresh random bytes.
    pub fn offer(secret: Hash, pk_seed: Hash, shape: Shape) -> Result<(Self, Offer), SplitError> {
        let shape = shape.check()?;
        let secret = EpochSecret(secret);
        let half_a = secret.public_halves(NoteHalf::A, &pk_seed, shape);
        let offer = Offer { pk_seed, shape, half_a: half_a.clone() };
        Ok((Self { pk_seed, shape, epoch: 1, next_number: 1, secret, leaves: half_a, root: [0; 32] }, offer))
    }

    /// Join the server's halves to ours. Fails if the server committed to different ones.
    pub fn accept(mut self, answer: &Acceptance) -> Result<Self, SplitError> {
        if self.root != [0; 32] || answer.half_b.len() != self.leaves.len() {
            return Err(SplitError::BadOffer);
        }
        self.leaves = leaves(&self.pk_seed, &self.leaves, &answer.half_b);
        self.root = Tree::new(&self.leaves).root();
        if self.root == answer.root { Ok(self) } else { Err(SplitError::BadOffer) }
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    /// Notes left in the epoch this book is in.
    pub fn notes_left(&self) -> u32 {
        self.shape.notes_per_epoch + 1 - self.next_number
    }

    /// Move to `epoch`, erasing the secrets of every epoch before it.
    pub fn move_to(&mut self, epoch: u32) -> Result<(), SplitError> {
        if epoch < self.epoch {
            return Err(SplitError::PastEpoch);
        }
        if epoch > self.shape.epochs {
            return Err(SplitError::BookEnded);
        }
        while self.epoch < epoch {
            self.secret.ratchet();
            self.epoch += 1;
            self.next_number = 1;
        }
        Ok(())
    }

    /// Tear off the next note for one use. Save the book before letting the note leave the device:
    /// a half that signs twice gives away its key.
    pub fn tear(&mut self, epoch: u32, anchors: &Anchors) -> Result<Note, SplitError> {
        self.move_to(epoch)?;
        let number = self.next_number;
        let position = self.shape.position(epoch, number).ok_or(SplitError::EpochSpent)?;
        self.next_number += 1;
        let mut seed = self.secret.half_seed(NoteHalf::A, position);
        let digest = tx_digest(&self.root, epoch, number, anchors);
        let signature = half_sign(&seed, &self.pk_seed, NoteHalf::A, position, &digest);
        seed.zeroize();
        Ok(Note { epoch, number, signature, path: Tree::new(&self.leaves).path(position as usize) })
    }
}

/// The server's side of a book. Holds Half B only for epochs in the window, plus one secret that
/// leads to the epochs after it.
#[derive(Clone, Serialize, Deserialize)]
pub struct ServerBook {
    #[serde(with = "hex32")]
    pk_seed: Hash,
    #[serde(with = "hex32")]
    root: Hash,
    shape: Shape,
    /// The newest epoch whose halves have been laid out.
    epoch: u32,
    /// Secret of the epoch after `epoch`. `None` once the book is destroyed.
    next_secret: Option<EpochSecret>,
    /// Half B seeds, by epoch.
    halves: Vec<(u32, wire::Slots)>,
}

/// Proof that both halves signed. Anyone holding the book's root can check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub nullifier: Hash,
    pub tx_digest: Hash,
    pub half_b: HalfSignature,
}

impl ServerBook {
    /// Answer a device's offer with halves only this server knows. `secret` must be fresh random bytes.
    pub fn accept(secret: Hash, offer: &Offer) -> Result<(Self, Acceptance), SplitError> {
        let shape = offer.shape.check()?;
        if offer.half_a.len() != shape.total() as usize {
            return Err(SplitError::BadOffer);
        }
        let secret = EpochSecret(secret);
        let half_b = secret.public_halves(NoteHalf::B, &offer.pk_seed, shape);
        let root = Tree::new(&leaves(&offer.pk_seed, &offer.half_a, &half_b)).root();
        let mut book = Self {
            pk_seed: offer.pk_seed,
            root,
            shape,
            epoch: 0,
            next_secret: Some(secret),
            halves: Vec::new(),
        };
        book.move_to(1);
        Ok((book, Acceptance { half_b, root }))
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    /// Lay out the halves of each epoch up to `epoch` and destroy those that have left the window.
    /// Returns whether anything changed.
    pub fn move_to(&mut self, epoch: u32) -> bool {
        let before = (self.epoch, self.halves.len());
        while self.epoch < epoch.min(self.shape.epochs) {
            let Some(secret) = &mut self.next_secret else { break };
            self.epoch += 1;
            if self.epoch + GRACE_EPOCHS >= epoch {
                let first = (self.epoch - 1) * self.shape.notes_per_epoch;
                let seeds = (0..self.shape.notes_per_epoch).map(|i| Some(secret.half_seed(NoteHalf::B, first + i)));
                self.halves.push((self.epoch, wire::Slots(seeds.collect())));
            }
            secret.ratchet();
        }
        if self.epoch == self.shape.epochs {
            self.next_secret = None;
        }
        self.halves.retain(|(e, _)| e + GRACE_EPOCHS >= epoch);
        before != (self.epoch, self.halves.len())
    }

    /// Halves still held for `epoch`.
    pub fn halves_left(&self, epoch: u32) -> u32 {
        let slots = self.halves.iter().find(|(e, _)| *e == epoch);
        slots.map_or(0, |(_, s)| s.0.iter().flatten().count() as u32)
    }

    /// Destroy every half of this book, now and for all later epochs. What the device holds is then
    /// worth nothing, and nothing kept here can bring it back.
    pub fn destroy(&mut self) {
        self.next_secret = None;
        self.halves.clear();
    }

    /// Check a note, sign with its other half, and destroy that half. A note that fails the check
    /// uses nothing up. The caller must store the changed book before acting on the receipt.
    pub fn spend(&mut self, note: &Note, anchors: &Anchors) -> Result<Receipt, SplitError> {
        let position = self.shape.position(note.epoch, note.number).ok_or(SplitError::Malformed)?;
        let slots = self.halves.iter_mut().find(|(e, _)| *e == note.epoch);
        let slot = slots.map(|(_, s)| &mut s.0[note.number as usize - 1]);
        let digest = tx_digest(&self.root, note.epoch, note.number, anchors);
        // Do the same work whether or not the half is there, so timing does not tell them apart.
        let mut seed = slot.as_ref().and_then(|s| **s).unwrap_or(digest);
        let half_a = half_recover_public_key(&self.pk_seed, NoteHalf::A, position, &digest, &note.signature)
            .map_err(|_| SplitError::Malformed)?;
        let half_b_key = half_public_key(&seed, &self.pk_seed, NoteHalf::B, position);
        let half_b = half_sign(&seed, &self.pk_seed, NoteHalf::B, position, &digest);
        seed.zeroize();
        let leaf = tree::leaf(&tree::note_id(&self.pk_seed, position), &half_a, &half_b_key);
        let in_book = verify_path(&leaf, position, self.shape.total(), &note.path, &self.root);
        match slot {
            Some(half) if half.is_some() => {
                if !in_book {
                    return Err(SplitError::NotThisNote);
                }
                half.zeroize();
                Ok(Receipt {
                    nullifier: nullifier(&self.root, note.epoch, note.number),
                    tx_digest: digest,
                    half_b,
                })
            }
            _ => Err(SplitError::HalfGone),
        }
    }
}

/// Check, without any secret, that both halves of one note in this book signed exactly these anchors.
pub fn verify_receipt(root: &Hash, pk_seed: &Hash, shape: Shape, note: &Note, receipt: &Receipt, anchors: &Anchors) -> bool {
    let Some(position) = shape.position(note.epoch, note.number) else { return false };
    let digest = tx_digest(root, note.epoch, note.number, anchors);
    let key = |half, signature| half_recover_public_key(pk_seed, half, position, &digest, signature);
    let (Ok(a), Ok(b)) = (key(NoteHalf::A, &note.signature), key(NoteHalf::B, &receipt.half_b)) else { return false };
    receipt.tx_digest == digest
        && receipt.nullifier == nullifier(root, note.epoch, note.number)
        && verify_path(&tree::leaf(&tree::note_id(pk_seed, position), &a, &b), position, shape.total(), &note.path, root)
}
