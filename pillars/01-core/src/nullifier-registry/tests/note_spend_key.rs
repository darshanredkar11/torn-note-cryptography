use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::{
    batch_lifetime_note_spend_key, note_spend_key, NullifierRegistry,
};
use torn_note_nullifier_registry::shard::RegistryError;
use torn_note_trust_log::pqc::HybridKeypair;

const C0: [u8; 32] = [7u8; 32];
const WINDOW: EpochWindow = EpochWindow {
    active_epoch: 1,
    delta: 2,
};

fn registry() -> NullifierRegistry {
    let keys = (0..4u8).map(|i| SigningKey::from_bytes(&[i + 1; 32])).collect();
    NullifierRegistry::new("note-key", keys).unwrap()
}

#[test]
fn spend_keys_separate_notes_and_only_notes() {
    let keys = [
        note_spend_key(&C0, 1, 1),
        note_spend_key(&C0, 1, 2),
        note_spend_key(&C0, 2, 1),
        note_spend_key(&[8u8; 32], 1, 1),
        batch_lifetime_note_spend_key(&C0, 1, 20),
        batch_lifetime_note_spend_key(&C0, 2, 20),
    ];
    let distinct: std::collections::BTreeSet<_> = keys.iter().collect();
    assert_eq!(distinct.len(), keys.len());
}

#[test]
fn identical_retry_is_a_double_spend() {
    let mut reg = registry();
    let key = note_spend_key(&C0, 1, 1);
    reg.spend_note_once(key, [1; 32], "b", Some((1, &WINDOW, None))).unwrap();
    for tx in [[1u8; 32], [2u8; 32]] {
        assert!(matches!(
            reg.spend_note_once(key, tx, "b", Some((1, &WINDOW, None))),
            Err(RegistryError::DoubleSpendConflict { .. })
        ));
    }
}

/// Partitioned nodes accept one note with different transactions (and claimed epochs). Merging
/// must converge, survive a restart, and keep the note spent until its last bucket expires.
#[test]
fn conflicting_spends_merge_and_stay_spent() {
    let dir = std::env::temp_dir().join(format!("note-spend-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let kps = (0..4u8).map(|i| HybridKeypair::from_seed([i + 1; 32])).collect();
        NullifierRegistry::open_with_wal_dir(&dir, "note-key", kps).unwrap()
    };
    let key = note_spend_key(&C0, 1, 1);
    let etas = |r: &NullifierRegistry, ep| -> Vec<_> {
        r.export_epoch_records(ep).into_iter().map(|x| x.eta).collect()
    };

    let mut a = open();
    let mut b = registry();
    a.spend_note_once(key, [1; 32], "b", Some((1, &WINDOW, None))).unwrap();
    b.spend_note_once(key, [2; 32], "b", Some((2, &WINDOW, None))).unwrap();
    for r in b.export_epoch_records(2) {
        assert!(!a.merge_epoch_record(2, r).unwrap());
    }
    for r in a.export_epoch_records(1) {
        assert!(!b.merge_epoch_record(1, r).unwrap());
    }

    drop(a);
    let mut a = open();
    for ep in [1, 2] {
        assert_eq!(etas(&a, ep), [key]);
        assert_eq!(etas(&b, ep), [key]);
    }
    for reg in [&mut a, &mut b] {
        assert_eq!(reg.advance_epoch(4, 2), 0);
        assert!(reg.is_nullifier_spent(&key), "evicted while epoch 2 is still accepted");
        assert_eq!(reg.advance_epoch(5, 2), 1);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Hash-Native leaves carry no epoch, so moving the window must not make one spendable again while
/// its batch lives. Once the batch has ended, its records go like all the others.
#[test]
fn hash_native_spends_are_kept_exactly_as_long_as_their_batch() {
    let dir = std::env::temp_dir().join(format!("note-batch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let kps = (0..4u8).map(|i| HybridKeypair::from_seed([i + 1; 32])).collect();
        NullifierRegistry::open_with_wal_dir(&dir, "note-key", kps).unwrap()
    };
    let (hash_native, ratcheted) = (batch_lifetime_note_spend_key(&C0, 1, 20), note_spend_key(&C0, 1, 1));
    let mut reg = open();
    for key in [hash_native, ratcheted] {
        reg.spend_note_once(key, [1; 32], "b", Some((1, &WINDOW, None))).unwrap();
    }
    for active in [10u64, 20, 22] {
        reg.advance_epoch(active, 2);
        assert!(!reg.is_nullifier_spent(&ratcheted));
        drop(reg);
        reg = open();
        let live = EpochWindow { active_epoch: active, delta: 2 };
        assert!(matches!(
            reg.spend_note_once(hash_native, [2; 32], "b", Some((active, &live, None))),
            Err(RegistryError::DoubleSpendConflict { .. })
        ));
        // Still visible to peers inside the synced window.
        assert_eq!(reg.export_epoch_records(live.min_accepted()).len(), 1);
    }
    reg.advance_epoch(23, 2);
    assert_eq!(reg.total_retained_nullifiers(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The papers promise bounded state on disk as well as in memory.
#[test]
fn the_log_on_disk_shrinks_when_the_window_moves_and_survives_restarts() {
    let dir = std::env::temp_dir().join(format!("note-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let kps = (0..2u8).map(|i| HybridKeypair::from_seed([i + 1; 32])).collect();
        NullifierRegistry::open_with_wal_dir(&dir, "note-key", kps).unwrap()
    };
    let bytes = || -> u64 { std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().metadata().unwrap().len()).sum() };
    let mut reg = open();
    reg.register_batch_tripwires("b", vec![[5; 32]]).unwrap();
    let mut sizes = Vec::new();
    for epoch in 1..=6u64 {
        reg.advance_epoch(epoch, 1);
        let window = EpochWindow { active_epoch: epoch, delta: 1 };
        for note in 0..6 {
            reg.spend_note_once(note_spend_key(&C0, epoch, note), [1; 32], "b", Some((epoch, &window, None))).unwrap();
        }
        sizes.push(bytes());
    }
    assert!(sizes[5] < sizes[1] * 11 / 10, "bounded: {sizes:?}");

    drop(reg);
    let mut reg = open();
    assert_eq!(reg.total_retained_nullifiers(), 12, "the last two epochs");
    let window = EpochWindow { active_epoch: 6, delta: 1 };
    for epoch in [5, 6] {
        let again = reg.spend_note_once(note_spend_key(&C0, epoch, 0), [2; 32], "b", Some((epoch, &window, None)));
        assert!(matches!(again, Err(RegistryError::DoubleSpendConflict { .. })));
    }
    assert!(reg.spend_note_once(note_spend_key(&C0, 1, 0), [2; 32], "b", Some((1, &window, None))).is_err());
    // Spends no anchor has covered yet are still owed to the transparency log.
    let owed: usize = (0..2).map(|s| reg.shard(s).unwrap().unanchored_count()).sum();
    assert_eq!(owed, 36);
    let _ = std::fs::remove_dir_all(&dir);
}
