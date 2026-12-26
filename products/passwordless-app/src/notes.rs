//! This server's side of every device's book: the other halves of its notes.

use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use torn_note_klein_edge::ConstantTimeTwistPadder;
use torn_note_split_note::{Acceptance, Anchors, Note, Offer, ServerBook, Shape, SplitError, GRACE_EPOCHS};

use crate::config::Config;
use crate::limits::MINUTE;
use crate::{random, seal};

/// Thirty days of 32 notes.
pub const SHAPE: Shape = Shape { epochs: 30, notes_per_epoch: 32 };
pub const EPOCH_MS: u64 = 24 * 60 * MINUTE;
pub const BOOK_MS: u64 = SHAPE.epochs as u64 * EPOCH_MS;
const CHALLENGE_MS: u64 = 5 * MINUTE;
/// Every answer to a note takes at least this long, so an attacker can't time the difference between
/// a note that worked and one that was quietly thrown away.
const ANSWER_FLOOR: Duration = Duration::from_millis(60);

/// What a note is spent on. A note torn off for one purpose is refused for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Renew,
    Approve,
    /// Let a new device in.
    Join,
    /// Replace this device's book with a new one.
    Book,
}

impl Purpose {
    fn audience(self) -> &'static str {
        match self {
            Purpose::Renew => "app:renew",
            Purpose::Approve => "app:approve",
            Purpose::Join => "app:join",
            Purpose::Book => "app:book",
        }
    }
}

/// Channel binding of a renewal: the session being renewed.
pub fn session_binding(session_ref: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"torn-note-app/v2/session\0");
    h.update(session_ref.as_bytes());
    h.finalize().into()
}

/// Channel binding of an approval: the exact passkey answer, which is the note's third key holder.
pub fn passkey_binding(authenticator_data: &[u8], client_data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"torn-note-app/v2/passkey\0");
    h.update(Sha256::digest(authenticator_data));
    h.update(Sha256::digest(client_data));
    h.finalize().into()
}

/// The day a book is in, counted from 1.
pub fn epoch_at(created_at: u64, now: u64) -> u32 {
    let days = now.saturating_sub(created_at) / EPOCH_MS;
    1 + days.min(SHAPE.epochs as u64) as u32
}

pub struct Notes {
    seal_key: [u8; 32],
    challenge_key: [u8; 32],
    trap_key: [u8; 32],
    padder: ConstantTimeTwistPadder,
}

impl Notes {
    pub fn new(cfg: &Config) -> Self {
        Self {
            seal_key: cfg.subkey("notes/halves"),
            challenge_key: cfg.subkey("notes/challenge"),
            trap_key: cfg.subkey("notes/trap"),
            padder: ConstantTimeTwistPadder::fixed_floor(ANSWER_FLOOR),
        }
    }

    /// Answer a device's halves with fresh ones of our own.
    pub fn open_book(&self, offer: &Offer) -> Option<(ServerBook, Acceptance)> {
        (offer.shape == SHAPE).then(|| ServerBook::accept(random(), offer).ok()).flatten()
    }

    pub fn seal(&self, id: &str, book: &ServerBook) -> Vec<u8> {
        let plain = serde_json::to_vec(book).expect("a book is plain data");
        seal::seal(&self.seal_key, id, &plain)
    }

    pub fn unseal(&self, id: &str, stored: &[u8]) -> Option<ServerBook> {
        serde_json::from_slice(&seal::open(&self.seal_key, id, stored)?).ok()
    }

    /// A nonce that is only good for one session and purpose, for five minutes.
    pub fn challenge(&self, purpose: Purpose, session_ref: &str, now: u64) -> String {
        let mut nonce = [0u8; 40];
        nonce[..8].copy_from_slice(&(now + CHALLENGE_MS).to_be_bytes());
        nonce[8..24].copy_from_slice(&random::<16>());
        let tag = self.challenge_tag(purpose, session_ref, &nonce[..24]);
        nonce[24..].copy_from_slice(&tag);
        hex::encode(nonce)
    }

    fn challenge_tag(&self, purpose: Purpose, session_ref: &str, head: &[u8]) -> [u8; 16] {
        let mut h = blake3::Hasher::new_keyed(&self.challenge_key);
        h.update(head);
        h.update(purpose.audience().as_bytes());
        h.update(b"\0");
        h.update(session_ref.as_bytes());
        h.finalize().as_bytes()[..16].try_into().expect("16 bytes")
    }

    pub fn challenge_valid(&self, purpose: Purpose, session_ref: &str, nonce: &str, now: u64) -> bool {
        let mut bytes = [0u8; 40];
        if nonce.len() != 80 || hex::decode_to_slice(nonce, &mut bytes).is_err() {
            return false;
        }
        let until = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        // Compared as hashes so the comparison takes the same time wherever they differ.
        let same = blake3::hash(&bytes[24..]) == blake3::hash(&self.challenge_tag(purpose, session_ref, &bytes[..24]));
        same && until > now
    }

    /// Spend one note. On success the half it used no longer exists in `book`, which must be stored.
    pub fn spend(
        &self,
        book: &mut ServerBook,
        epoch: u32,
        note_hex: &str,
        purpose: Purpose,
        nonce: &str,
        channel_binding: [u8; 32],
        action: [u8; 32],
    ) -> Result<(), SplitError> {
        if epoch > SHAPE.epochs + GRACE_EPOCHS {
            return Err(SplitError::BookEnded);
        }
        book.move_to(epoch);
        let note = Note::from_bytes(&hex::decode(note_hex).map_err(|_| SplitError::Malformed)?)?;
        let anchors = Anchors { audience: purpose.audience().into(), nonce: nonce.into(), channel_binding, action };
        book.spend(&note, &anchors).map(drop)
    }

    /// Hold an answer back until the floor. Blocks, so call it off the async threads.
    pub fn level(&self, started: Instant) {
        // Sleep through most of it; the padder spins, which is precise but busy.
        let most = ANSWER_FLOOR.saturating_sub(Duration::from_millis(1));
        std::thread::sleep(most.saturating_sub(started.elapsed()));
        self.padder.pad_since(started, &self.trap_key, &random());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notes() -> Notes {
        Notes { seal_key: [1; 32], challenge_key: [2; 32], trap_key: [3; 32], padder: ConstantTimeTwistPadder::disabled() }
    }

    #[test]
    fn a_challenge_is_for_one_session_one_purpose_and_five_minutes() {
        let n = notes();
        let c = n.challenge(Purpose::Renew, "s1", 1000);
        assert!(n.challenge_valid(Purpose::Renew, "s1", &c, 1000));
        assert!(!n.challenge_valid(Purpose::Approve, "s1", &c, 1000));
        assert!(!n.challenge_valid(Purpose::Renew, "s2", &c, 1000));
        assert!(!n.challenge_valid(Purpose::Renew, "s1", &c, 1000 + CHALLENGE_MS));
        assert!(!n.challenge_valid(Purpose::Renew, "s1", &c.replace(&c[..2], "ff"), 1000));
        assert!(!n.challenge_valid(Purpose::Renew, "s1", "", 1000));
    }

    #[test]
    fn days_count_from_when_the_book_was_made() {
        assert_eq!(epoch_at(5000, 5000), 1);
        assert_eq!(epoch_at(5000, 4999 + EPOCH_MS), 1);
        assert_eq!(epoch_at(5000, 5000 + EPOCH_MS), 2);
        assert_eq!(epoch_at(5000, 0), 1, "a clock that went back");
        assert_eq!(epoch_at(0, u64::MAX), SHAPE.epochs + 1);
    }

    #[test]
    fn sealed_halves_open_only_for_their_own_book() {
        let n = notes();
        let (_, offer) = torn_note_split_note::DeviceBook::offer([1; 32], [2; 32], SHAPE).unwrap();
        let (book, _) = n.open_book(&offer).unwrap();
        let sealed = n.seal("a", &book);
        assert_eq!(n.unseal("a", &sealed).unwrap().halves_left(1), SHAPE.notes_per_epoch);
        assert!(n.unseal("b", &sealed).is_none());
        let small = Offer { shape: Shape { epochs: 1, notes_per_epoch: 1 }, half_a: vec![[0; 32]], ..offer };
        assert!(n.open_book(&small).is_none(), "devices don't choose the size");
    }
}
