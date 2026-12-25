//! Byte and JSON forms.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use torn_note_trust_log::pqc::HalfSignature;
use zeroize::Zeroize;

use crate::{Hash, Note, SplitError};

const NOTE_MAGIC: &[u8; 4] = b"TNS1";

impl Note {
    /// Magic, epoch, number, Half A's signature, then the path.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = NOTE_MAGIC.to_vec();
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out.extend(self.path.iter().flatten());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SplitError> {
        let (head, rest) = bytes.split_at_checked(12).ok_or(SplitError::Malformed)?;
        let (signature, path) = rest.split_at_checked(HalfSignature::BYTES).ok_or(SplitError::Malformed)?;
        if head[..4] != *NOTE_MAGIC || path.len() % 32 != 0 || path.len() > 16 * 32 {
            return Err(SplitError::Malformed);
        }
        let number = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("four bytes"));
        Ok(Self {
            epoch: number(4),
            number: number(8),
            signature: HalfSignature::from_bytes(signature).map_err(|_| SplitError::Malformed)?,
            path: path.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect(),
        })
    }
}

pub mod hex32 {
    use super::*;

    pub fn serialize<S: Serializer>(hash: &Hash, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(hash))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hash, D::Error> {
        let mut out = [0; 32];
        hex::decode_to_slice(String::deserialize(d)?, &mut out).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

/// A list of hashes as one hex string.
pub mod hex_list {
    use super::*;

    pub fn serialize<S: Serializer>(list: &[Hash], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(list.concat()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Hash>, D::Error> {
        let bytes = hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)?;
        if bytes.len() % 32 != 0 {
            return Err(serde::de::Error::custom("not a list of 32-byte values"));
        }
        Ok(bytes.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect())
    }
}

/// Half B seeds of one epoch. A destroyed half is `None`, stored as `-`.
#[derive(Clone)]
pub struct Slots(pub Vec<Option<Hash>>);

impl Drop for Slots {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Serialize for Slots {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let text: Vec<String> = self.0.iter().map(|h| h.map_or("-".into(), hex::encode)).collect();
        s.serialize_str(&text.join(","))
    }
}

impl<'de> Deserialize<'de> for Slots {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let slot = |text: &str| {
            let mut out = [0; 32];
            match text {
                "-" => Ok(None),
                _ => hex::decode_to_slice(text, &mut out).map(|()| Some(out)).map_err(serde::de::Error::custom),
            }
        };
        String::deserialize(d)?.split(',').map(slot).collect::<Result<_, _>>().map(Slots)
    }
}
