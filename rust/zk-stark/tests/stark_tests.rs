use torn_note_zk_stark::{
    derive_note_key, derive_nullifier_pq, hash_leaf_pq, hash_pair_pq, hash_tx_pq, prove_spend,
    verify_spend, GoldilocksField, StarkError, StarkPublicStatement, StarkWitness, GOLDILOCKS_PRIME,
};

fn build_pq_merkle_tree(leaves: &[[u8; 32]]) -> (Vec<Vec<[u8; 32]>>, [u8; 32]) {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_pair_pq(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    (levels, root)
}

fn path_for(levels: &[Vec<[u8; 32]>], mut idx: usize) -> (Vec<[u8; 32]>, Vec<bool>) {
    let mut sibs = Vec::new();
    let mut bits = Vec::new();
    for lvl in &levels[..levels.len() - 1] {
        bits.push((idx & 1) == 1);
        sibs.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    (sibs, bits)
}

fn fixture(index: usize) -> (StarkWitness, StarkPublicStatement) {
    let batch_id = [GoldilocksField(9001), GoldilocksField(0), GoldilocksField(0), GoldilocksField(0)];
    let batch_u64 = [9001, 0, 0, 0];
    let mut leaves = Vec::with_capacity(8);
    let mut secrets = Vec::with_capacity(8);

    for i in 0..8usize {
        let x = [100 + i as u64, 2, 3, 4];
        let z_a = [200 + i as u64, 5, 6, 7];
        let z_b = [300 + i as u64, 8, 9, 10];
        let note_id = [5000 + i as u64, 0, 0, 0];
        let salt = [7000 + i as u64, 1, 0, 0];

        let xf = x.map(GoldilocksField);
        let af = z_a.map(GoldilocksField);
        let bf = z_b.map(GoldilocksField);
        let nf = note_id.map(GoldilocksField);
        let sf = salt.map(GoldilocksField);

        let key_n = derive_note_key(&xf, &af, &bf, &nf, &batch_id);
        let leaf = hash_leaf_pq(&key_n, &nf, &sf, false);
        leaves.push(leaf);
        secrets.push((x, z_a, z_b, note_id, salt, key_n));
    }

    let (levels, root) = build_pq_merkle_tree(&leaves);
    let (siblings, path_bits) = path_for(&levels, index);
    let (x, z_a, z_b, note_id, salt, key_n) = secrets[index];
    let message_hash = [888_777, 1, 2, 3];
    let msg_f = message_hash.map(GoldilocksField);
    let nullifier = derive_nullifier_pq(&key_n, &note_id.map(GoldilocksField), &batch_id);
    let tx_digest = hash_tx_pq(&root, &batch_id, &nullifier, &msg_f);

    (
        StarkWitness {
            x,
            z_a,
            z_b,
            note_id,
            salt,
            is_tripwire: false,
            siblings,
            path_bits,
            message_hash,
        },
        StarkPublicStatement {
            merkle_root: root,
            batch_id: batch_u64,
            nullifier,
            tx_digest,
        },
    )
}

#[test]
fn valid_curve_free_goldilocks_stark_proves_and_verifies() {
    for idx in 0..8 {
        let (w, stmt) = fixture(idx);
        let proof = prove_spend(&w, &stmt).expect("valid STARK proof");
        verify_spend(&proof, &stmt).expect("valid STARK proof verifies cleanly");
    }
}

#[test]
fn rejects_out_of_range_goldilocks_limb_alias_and_zero_secrets() {
    let (mut w, stmt) = fixture(3);
    w.x[0] = GOLDILOCKS_PRIME; // >= p wrap-around alias!
    assert!(matches!(prove_spend(&w, &stmt), Err(StarkError::Field(_))));

    let (mut w2, stmt2) = fixture(3);
    w2.x = [0, 0, 0, 0];
    assert!(matches!(prove_spend(&w2, &stmt2), Err(StarkError::Field(_))));
}

#[test]
fn rejects_tripwire_leaf_wrong_batch_id_tampered_tx_digest_and_tampered_fri() {
    let (mut w, stmt) = fixture(2);
    w.is_tripwire = true;
    assert_eq!(prove_spend(&w, &stmt), Err(StarkError::TripwireWitnessRejected));

    let (w2, mut bad_batch) = fixture(2);
    bad_batch.batch_id[0] += 1;
    // Changing batch_id invalidates both K_N -> Merkle membership AND nullifier binding!
    assert_eq!(prove_spend(&w2, &bad_batch), Err(StarkError::MerkleRootMismatch));

    let (w3, mut bad_tx) = fixture(2);
    let mut proof = prove_spend(&w3, &bad_tx).unwrap();
    bad_tx.tx_digest[0] ^= 0xff;
    assert_eq!(verify_spend(&proof, &bad_tx), Err(StarkError::TxDigestMismatch));

    // Mutate FRI polynomial opening -> verifier must catch it
    let (w4, good_stmt) = fixture(2);
    proof = prove_spend(&w4, &good_stmt).unwrap();
    proof.openings[0].layer_evals[0][0] ^= 1;
    assert!(matches!(
        verify_spend(&proof, &good_stmt),
        Err(StarkError::VerificationFailed(_))
    ));
}
