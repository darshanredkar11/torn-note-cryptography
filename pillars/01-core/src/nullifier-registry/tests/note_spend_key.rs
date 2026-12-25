use ed25519_dalek::SigningKey;
use torn_note_nullifier_registry::epoch::EpochWindow;
use torn_note_nullifier_registry::registry::{
    epochless_note_spend_key, note_spend_key, NullifierRegistry,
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
        epochless_note_spend_key(&C0, 1),
        epochless_note_spend_key(&C0, 2),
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

/// Hash-Native leaves carry no epoch, so moving the window on must never make one spendable again.
#[test]
fn epochless_notes_survive_epoch_eviction_and_restart() {
    let dir = std::env::temp_dir().join(format!("note-epochless-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let kps = (0..4u8).map(|i| HybridKeypair::from_seed([i + 1; 32])).collect();
        NullifierRegistry::open_with_wal_dir(&dir, "note-key", kps).unwrap()
    };
    let (hash_native, ratcheted) = (epochless_note_spend_key(&C0, 1), note_spend_key(&C0, 1, 1));
    let mut reg = open();
    for key in [hash_native, ratcheted] {
        reg.spend_note_once(key, [1; 32], "b", Some((1, &WINDOW, None))).unwrap();
    }
    for active in [10u64, 20] {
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
    let _ = std::fs::remove_dir_all(&dir);
}
