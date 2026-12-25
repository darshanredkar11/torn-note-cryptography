import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { leaf, verifyMerkle } from './index.js';

const v = JSON.parse(fs.readFileSync(new URL('../../vectors/split_note_v1.json', import.meta.url)));
const hex = (s) => Buffer.from(s, 'hex');

/** The Rust split note must be a leaf of the same inventory tree this implementation defines. */
test('split notes from the Rust core verify with the original Merkle rules', () => {
  const position = Buffer.alloc(4);
  position.writeUInt32BE(v.position);
  const id = Buffer.concat([hex(v.pkSeedHex), position]);
  const path = v.pathHex.map((h, level) => ({ side: (v.position >> level) & 1 ? 'L' : 'R', hash: hex(h) }));
  const count = v.epochs * v.notesPerEpoch;
  const check = (a, b) => verifyMerkle(leaf(id, hex(a), hex(b)), path, hex(v.rootHex), count, v.position);
  assert.equal(check(v.halfAHex, v.halfBHex), true);
  assert.equal(check(v.halfBHex, v.halfAHex), false, 'the halves are not interchangeable');
  assert.equal(check(v.halfAHex, '00'.repeat(32)), false, 'one half alone is worth nothing');
});
