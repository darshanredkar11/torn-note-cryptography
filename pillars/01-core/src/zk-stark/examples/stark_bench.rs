//! Size and time of each proof type. Run with `--release`.
use std::time::Instant;
use torn_note_zk_stark::*;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let s0: [KoalaBear; 8] = core::array::from_fn(|i| KoalaBear::new(1000 + i as u32));
    let (aud, nonce, cb) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let runs = 31;
    println!("proof,outer_hash,prove_ms,verify_ms,proof_bytes");
    for h in [OuterHash::Blake3, OuterHash::Shake256] {
        for t in [3u32, 365] {
            let (c0, eta) = derive_channel_nullifier_bytes(&s0, t, 3, 365, 16, &aud, &nonce, &cb);
            let stmt = RatchetPublicStatement {
                c0, epoch_t: t, note_j: 3, t_max: 365, max_k: 16,
                aud_digest: aud, nonce_digest: nonce, channel_binding: cb, nullifier: eta,
            };
            let w = RatchetWitness { s0, note_j: 3 };
            let (mut p, mut v, mut n) = (vec![], vec![], 0);
            for _ in 0..runs {
                let a = Instant::now();
                let proof = prove_ratchet_spend(&w, &stmt, h).unwrap();
                p.push(a.elapsed().as_secs_f64() * 1e3);
                n = proof.proof_cbor.len();
                let a = Instant::now();
                verify_ratchet_spend(&proof, &stmt, Some(h)).unwrap();
                v.push(a.elapsed().as_secs_f64() * 1e3);
            }
            println!("ratchet t={t},{h:?},{:.2},{:.2},{n}", median(p), median(v));
        }
        let (mut fp, mut fv, mut p, mut v, mut n, mut fnn) = (vec![], vec![], vec![], vec![], 0, 0);
        for _ in 0..runs {
            let (mut s, cp0) = init_epoch_checkpoint(s0, 365, 16, h).unwrap();
            let a = Instant::now();
            let cp = advance_epoch_checkpoint(&mut s, &cp0).unwrap();
            fp.push(a.elapsed().as_secs_f64() * 1e3);
            fnn = cp.step_proof_cbor.as_ref().unwrap().len();
            let a = Instant::now();
            verify_epoch_checkpoint(&cp).unwrap();
            fv.push(a.elapsed().as_secs_f64() * 1e3);
            let (_, eta) = derive_channel_nullifier_bytes(&s0, 1, 3, 365, 16, &aud, &nonce, &cb);
            let stmt = SpendStepStatement {
                c0: cp.c0, epoch_state_commit: cp.state_commit, epoch_t: 1, note_j: 3, t_max: 365,
                max_k: 16, aud_digest: aud, nonce_digest: nonce, channel_binding: cb, nullifier: eta,
            };
            let a = Instant::now();
            let proof = prove_spend_step(&s, 3, &stmt, h).unwrap();
            p.push(a.elapsed().as_secs_f64() * 1e3);
            n = proof.proof_cbor.len();
            let a = Instant::now();
            verify_spend_step(&proof, &stmt, Some(h)).unwrap();
            v.push(a.elapsed().as_secs_f64() * 1e3);
        }
        println!("epoch fold,{h:?},{:.2},{:.2},{fnn}", median(fp), median(fv));
        println!("spend step,{h:?},{:.2},{:.2},{n}", median(p), median(v));
    }
}
