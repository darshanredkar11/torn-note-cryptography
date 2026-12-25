use std::sync::{Arc, Barrier, Mutex};

use torn_note_split_note::*;

const SHAPE: Shape = Shape { epochs: 4, notes_per_epoch: 3 };

fn pair(tag: u8) -> (DeviceBook, ServerBook) {
    let (device, offer) = DeviceBook::offer([tag; 32], [tag + 1; 32], SHAPE).unwrap();
    let (server, answer) = ServerBook::accept([tag + 2; 32], &offer).unwrap();
    let device = device.accept(&answer).unwrap();
    assert_eq!(device.root(), server.root());
    (device, server)
}

fn pay(amount: u8) -> Anchors {
    Anchors { audience: "bank".into(), nonce: "n1".into(), channel_binding: [9; 32], action: [amount; 32] }
}

#[test]
fn both_halves_sign_once_and_leave_a_receipt_anyone_can_check() {
    let (mut device, mut server) = pair(1);
    let note = device.tear(1, &pay(5)).unwrap();
    let note = Note::from_bytes(&note.to_bytes()).unwrap();
    let receipt = server.spend(&note, &pay(5)).unwrap();
    assert!(verify_receipt(&server.root(), &[2; 32], SHAPE, &note, &receipt, &pay(5)));
    assert!(!verify_receipt(&server.root(), &[2; 32], SHAPE, &note, &receipt, &pay(6)));
    assert_eq!(server.spend(&note, &pay(5)), Err(SplitError::HalfGone), "a used note is dead");
    assert_eq!((device.notes_left(), server.halves_left(1)), (2, 2));
}

#[test]
fn changing_any_anchor_is_refused_and_uses_nothing_up() {
    let (mut device, mut server) = pair(1);
    let note = device.tear(1, &pay(5)).unwrap();
    let base = pay(5);
    let changed = [
        Anchors { audience: "shop".into(), ..base.clone() },
        Anchors { nonce: "n2".into(), ..base.clone() },
        Anchors { channel_binding: [8; 32], ..base.clone() },
        Anchors { action: [6; 32], ..base.clone() },
        // The boundary between two fields must matter too.
        Anchors { audience: "bankn".into(), nonce: "1".into(), ..base.clone() },
    ];
    for anchors in changed {
        assert_eq!(server.spend(&note, &anchors), Err(SplitError::NotThisNote));
    }
    assert!(server.spend(&note, &base).is_ok());
}

#[test]
fn a_note_does_not_work_in_another_book_or_another_place() {
    let (mut device, mut server) = pair(1);
    let (mut other, _) = pair(50);
    let foreign = other.tear(1, &pay(5)).unwrap();
    assert_eq!(server.spend(&foreign, &pay(5)), Err(SplitError::NotThisNote));
    let mut moved = device.tear(1, &pay(5)).unwrap();
    moved.number = 2;
    assert_eq!(server.spend(&moved, &pay(5)), Err(SplitError::NotThisNote));
    moved.epoch = 0;
    assert_eq!(server.spend(&moved, &pay(5)), Err(SplitError::Malformed));
    for number in [0, 4, u32::MAX] {
        moved.epoch = 1;
        moved.number = number;
        assert_eq!(server.spend(&moved, &pay(5)), Err(SplitError::Malformed));
    }
}

/// The reason for tearing the note: report the theft, and what the thief holds is worth nothing.
#[test]
fn destroying_the_servers_halves_kills_everything_on_a_stolen_device() {
    let (mut thief, mut server) = pair(1);
    let torn_before = thief.tear(1, &pay(1)).unwrap();
    server.destroy();
    let stored = serde_json::to_string(&server).unwrap();
    assert!(stored.contains(r#""next_secret":null"#) && stored.contains(r#""halves":[]"#), "{stored}");
    // Undoing it means more than flipping a flag: nothing is left to restore from.
    let mut server: ServerBook = serde_json::from_str(&stored).unwrap();
    assert_eq!(server.spend(&torn_before, &pay(1)), Err(SplitError::HalfGone));
    for epoch in 1..=SHAPE.epochs {
        server.move_to(epoch);
        let note = thief.tear(epoch, &pay(1)).unwrap();
        assert_eq!(server.spend(&note, &pay(1)), Err(SplitError::HalfGone), "epoch {epoch}");
    }
}

/// Everything the server stores is not enough to make a note.
#[test]
fn a_leaked_server_cannot_spend() {
    let (_, server) = pair(1);
    let leaked = serde_json::to_string(&server).unwrap();
    // Use the server's own secret as if it were the device's.
    let secret = leaked.split(r#""next_secret":""#).nth(1).unwrap()[..64].to_string();
    let guess: [u8; 32] = hex::decode(secret).unwrap().try_into().unwrap();
    let (forger, offer) = DeviceBook::offer(guess, [2; 32], SHAPE).unwrap();
    let (_, answer) = ServerBook::accept([3; 32], &offer).unwrap();
    let mut forger = forger.accept(&answer).unwrap();
    let mut server = server;
    assert_eq!(server.spend(&forger.tear(1, &pay(1)).unwrap(), &pay(1)), Err(SplitError::NotThisNote));
}

#[test]
fn the_window_moves_forgets_and_never_goes_back() {
    let (mut device, mut server) = pair(1);
    let early = device.tear(1, &pay(1)).unwrap();
    let late = device.tear(1, &pay(2)).unwrap();
    assert!(server.move_to(2));
    assert!(server.spend(&early, &pay(1)).is_ok(), "a note in flight survives one change of epoch");
    server.move_to(3);
    assert_eq!(server.spend(&late, &pay(2)), Err(SplitError::HalfGone), "then it is forgotten");
    assert!(!server.move_to(2), "the server does not go back");
    assert_eq!(server.halves_left(1), 0);

    device.move_to(3).unwrap();
    assert_eq!(device.tear(2, &pay(1)).unwrap_err(), SplitError::PastEpoch);
    let note = device.tear(3, &pay(1)).unwrap();
    assert!(server.spend(&note, &pay(1)).is_ok());
    assert_eq!(device.tear(5, &pay(1)).unwrap_err(), SplitError::BookEnded);
}

#[test]
fn a_note_from_a_future_epoch_is_refused() {
    let (mut device, mut server) = pair(1);
    let note = device.tear(2, &pay(1)).unwrap();
    assert_eq!(server.spend(&note, &pay(1)), Err(SplitError::HalfGone));
    server.move_to(2);
    assert!(server.spend(&note, &pay(1)).is_ok());
}

#[test]
fn an_epoch_has_a_fixed_number_of_notes() {
    let (mut device, mut server) = pair(1);
    for _ in 0..SHAPE.notes_per_epoch {
        let note = device.tear(1, &pay(1)).unwrap();
        server.spend(&note, &pay(1)).unwrap();
    }
    assert_eq!(device.tear(1, &pay(1)).unwrap_err(), SplitError::EpochSpent);
    assert_eq!(server.halves_left(1), 0);
    assert!(device.tear(2, &pay(1)).is_ok(), "the next epoch has its own");
}

/// The server's storage stays the same size however long a book is used.
#[test]
fn storage_does_not_grow() {
    let (mut device, mut server) = pair(1);
    let size = |s: &ServerBook| serde_json::to_string(s).unwrap().len();
    let start = size(&server);
    for epoch in 1..=SHAPE.epochs {
        server.move_to(epoch);
        for _ in 0..SHAPE.notes_per_epoch {
            server.spend(&device.tear(epoch, &pay(1)).unwrap(), &pay(1)).unwrap();
            assert!(size(&server) <= 2 * start);
        }
    }
    server.move_to(SHAPE.epochs + GRACE_EPOCHS + 1);
    assert!(size(&server) < start);
}

#[test]
fn many_racing_copies_of_one_note_have_one_winner() {
    let (mut device, server) = pair(1);
    let note = Arc::new(device.tear(1, &pay(1)).unwrap());
    let (server, gate) = (Arc::new(Mutex::new(server)), Arc::new(Barrier::new(16)));
    let runs: Vec<_> = (0..16)
        .map(|_| {
            let (note, server, gate) = (note.clone(), server.clone(), gate.clone());
            std::thread::spawn(move || {
                gate.wait();
                server.lock().unwrap().spend(&note, &pay(1)).is_ok()
            })
        })
        .collect();
    let winners: usize = runs.into_iter().map(|r| usize::from(r.join().unwrap())).sum();
    assert_eq!(winners, 1);
}

#[test]
fn a_server_that_commits_to_other_halves_is_caught() {
    let (device, offer) = DeviceBook::offer([1; 32], [2; 32], SHAPE).unwrap();
    let mut swapped = offer.clone();
    swapped.half_a[0] = [0; 32];
    let (_, answer) = ServerBook::accept([3; 32], &swapped).unwrap();
    assert_eq!(device.accept(&answer).err(), Some(SplitError::BadOffer));
    let short = Offer { half_a: vec![[0; 32]; 2], ..offer };
    assert!(ServerBook::accept([3; 32], &short).is_err());
    for (epochs, notes_per_epoch) in [(0, 1), (1, 0), (65_537, 1), (u32::MAX, 2)] {
        assert!(DeviceBook::offer([1; 32], [2; 32], Shape { epochs, notes_per_epoch }).is_err());
    }
}

#[test]
fn any_flipped_byte_of_a_note_is_refused() {
    let (mut device, mut server) = pair(1);
    let bytes = device.tear(1, &pay(1)).unwrap().to_bytes();
    for at in (0..bytes.len()).step_by(97) {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(Note::from_bytes(&bad).and_then(|n| server.spend(&n, &pay(1))).is_err(), "byte {at}");
    }
    for cut in [0, 11, 12, 5000, bytes.len() - 1] {
        assert!(Note::from_bytes(&bytes[..cut]).is_err());
    }
    assert!(server.spend(&Note::from_bytes(&bytes).unwrap(), &pay(1)).is_ok());
}

/// Shared with `implementations/node/split-note.test.js`, which checks it with the original verifier.
#[test]
fn matches_the_shared_vector() {
    let (mut device, mut server) = pair(1);
    let note = device.tear(2, &pay(5)).unwrap();
    server.move_to(2);
    let receipt = server.spend(&note, &pay(5)).unwrap();
    let vector = serde_json::json!({
        "pkSeedHex": hex::encode([2u8; 32]),
        "epochs": SHAPE.epochs,
        "notesPerEpoch": SHAPE.notes_per_epoch,
        "position": 3,
        "rootHex": hex::encode(server.root()),
        "halfAHex": hex::encode(half_a(3)),
        "halfBHex": hex::encode(half_b(3)),
        "pathHex": note.path.iter().map(hex::encode).collect::<Vec<_>>(),
        "txDigestHex": hex::encode(receipt.tx_digest),
        "nullifierHex": hex::encode(receipt.nullifier),
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../vectors/split_note_v1.json");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(path, format!("{vector:#}\n")).unwrap();
    }
    let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(stored, vector);
}

fn half_a(position: usize) -> [u8; 32] {
    DeviceBook::offer([1; 32], [2; 32], SHAPE).unwrap().1.half_a[position]
}

fn half_b(position: usize) -> [u8; 32] {
    let offer = DeviceBook::offer([1; 32], [2; 32], SHAPE).unwrap().1;
    ServerBook::accept([3; 32], &offer).unwrap().1.half_b[position]
}
