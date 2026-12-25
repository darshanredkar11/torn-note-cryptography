//! `cargo run --release -p torn-note-split-note --example split_note_bench`

use std::time::Instant;

use torn_note_split_note::*;

fn main() {
    let shape = Shape { epochs: 30, notes_per_epoch: 32 };
    let anchors = Anchors { audience: "bank".into(), nonce: "n".into(), channel_binding: [1; 32], action: [2; 32] };
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let (device, offer) = DeviceBook::offer([1; 32], [2; 32], shape).unwrap();
    let offered = ms(t);
    let t = Instant::now();
    let (mut server, answer) = ServerBook::accept([3; 32], &offer).unwrap();
    let accepted = ms(t);
    let mut device = device.accept(&answer).unwrap();
    let t = Instant::now();
    let notes: Vec<_> = (0..32).map(|_| device.tear(1, &anchors).unwrap()).collect();
    let torn = ms(t) / 32.0;
    let t = Instant::now();
    notes.iter().for_each(|n| drop(server.spend(n, &anchors).unwrap()));
    let spent = ms(t) / 32.0;
    let stored = |s: &ServerBook| serde_json::to_vec(s).unwrap().len();
    server.move_to(2);
    println!(
        "SPLIT_NOTE notes={} device_open_ms={offered:.1} server_open_ms={accepted:.1} tear_ms={torn:.3} spend_ms={spent:.3} note_bytes={} server_bytes={}",
        shape.total(),
        notes[0].to_bytes().len(),
        stored(&server),
    );
}
