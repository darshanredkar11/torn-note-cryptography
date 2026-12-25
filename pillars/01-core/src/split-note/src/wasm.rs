//! One JSON entry point for browsers. The device's operations serve the app; the server's let a page
//! without a server show both halves at work.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::{hex32, Acceptance, Anchors, DeviceBook, Hash, Note, Offer, ServerBook, Shape};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Call {
    Offer {
        #[serde(with = "hex32")]
        secret: Hash,
        #[serde(with = "hex32")]
        pk_seed: Hash,
        shape: Shape,
    },
    Accept { book: DeviceBook, answer: Acceptance },
    Tear { book: DeviceBook, epoch: u32, anchors: Anchors },
    ServerAccept {
        #[serde(with = "hex32")]
        secret: Hash,
        offer: Offer,
    },
    ServerSpend { book: ServerBook, epoch: u32, note_hex: String, anchors: Anchors },
    ServerDestroy { book: ServerBook },
}

fn run(input: &[u8]) -> Result<Value, String> {
    let text = |e: crate::SplitError| e.to_string();
    Ok(match serde_json::from_slice(input).map_err(|e| e.to_string())? {
        Call::Offer { secret, pk_seed, shape } => {
            let (book, offer) = DeviceBook::offer(secret, pk_seed, shape).map_err(text)?;
            json!({ "book": book, "offer": offer })
        }
        Call::Accept { book, answer } => {
            let book = book.accept(&answer).map_err(text)?;
            json!({ "book": book })
        }
        Call::Tear { mut book, epoch, anchors } => {
            let note = book.tear(epoch, &anchors).map_err(text)?;
            json!({ "book": book, "note_hex": hex::encode(note.to_bytes()), "number": note.number })
        }
        Call::ServerAccept { secret, offer } => {
            let (book, answer) = ServerBook::accept(secret, &offer).map_err(text)?;
            json!({ "book": book, "answer": answer })
        }
        Call::ServerSpend { mut book, epoch, note_hex, anchors } => {
            book.move_to(epoch);
            let note = Note::from_bytes(&hex::decode(note_hex).map_err(|e| e.to_string())?).map_err(text)?;
            let accepted = book.spend(&note, &anchors).is_ok();
            json!({ "book": book, "accepted": accepted })
        }
        Call::ServerDestroy { mut book } => {
            book.destroy();
            json!({ "book": book })
        }
    })
}

#[no_mangle]
pub extern "C" fn torn_note_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// # Safety
/// `ptr` and `len` must come from `torn_note_alloc` or `torn_note_call`, and be freed once.
#[no_mangle]
pub unsafe extern "C" fn torn_note_free(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Takes a JSON request and returns `pointer << 32 | length` of a JSON reply, `{"ok": …}` or
/// `{"error": …}`, which the caller frees.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn torn_note_call(ptr: *const u8, len: usize) -> u64 {
    let reply = match run(std::slice::from_raw_parts(ptr, len)) {
        Ok(ok) => json!({ "ok": ok }),
        Err(error) => json!({ "error": error }),
    };
    let bytes = reply.to_string().into_bytes().into_boxed_slice();
    let len = bytes.len() as u64;
    (Box::into_raw(bytes).cast::<u8>() as u64) << 32 | len
}
