import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  EMPTY_LEAF, buildInventory, buildPublicStatement, canonicalTransactionBytes,
  deriveNullifier, expectedDepth, hashLeaf, makeNote, merkleProof, merkleRoot,
  publicPoint, relation, transactionDigest, verifyMerkle, NullifierSet
} from './reference.js';

const MESSAGE = { amount: 42, to: 'bob', metadata: { purpose: 'test', sequence: 1 } };

function relationInput(note, batchId, path, root, noteCount, index, message = MESSAGE, overrides = {}) {
  const nullifier = overrides.nullifier ?? deriveNullifier({ ...note, batchId });
  const txDigest = overrides.txDigest ?? transactionDigest({ root, batchId, nullifier, message });
  return { note, batchId, path, root, noteCount, index, nullifier, txDigest, message };
}

test('same note and batch always derive the same nullifier', () => {
  const { batchId, notes } = buildInventory(4);
  assert.deepEqual(
    deriveNullifier({ ...notes[2], batchId }),
    deriveNullifier({ ...notes[2], batchId })
  );
});

test('changing batchId changes both nullifier and transactionDigest', () => {
  const { batchId, notes, leaves, root } = buildInventory(4);
  const note = notes[2];
  const otherBatch = Buffer.from('batch-v2');
  const eta1 = deriveNullifier({ ...note, batchId });
  const eta2 = deriveNullifier({ ...note, batchId: otherBatch });
  assert.notDeepEqual(eta1, eta2);
  assert.notDeepEqual(
    transactionDigest({ root, batchId, nullifier: eta1, message: MESSAGE }),
    transactionDigest({ root, batchId: otherBatch, nullifier: eta1, message: MESSAGE })
  );
  // Proof generated for batchId fails if verified under otherBatch.
  const input = relationInput(note, batchId, merkleProof(leaves, 2), root, 4, 2);
  assert.equal(relation({ ...input, batchId: otherBatch }), false);
});

test('different notes derive different nullifiers', () => {
  const { batchId, notes } = buildInventory(16);
  const values = notes.map(n => deriveNullifier({ ...n, batchId })).map(x => x.toString('hex'));
  assert.equal(new Set(values).size, values.length);
});

test('valid witness satisfies the complete reference relation', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const index = 3;
  const note = notes[index];
  assert.equal(relation(relationInput(note, batchId, merkleProof(leaves, index), root, noteCount, index)), true);
});

test('public statement exposes only root, batchId, nullifier and transaction digest', () => {
  const { batchId, notes, root } = buildInventory(8);
  const note = notes[3];
  const statement = buildPublicStatement({
    root, batchId, nullifier: deriveNullifier({ ...note, batchId }), message: MESSAGE
  });
  assert.deepEqual(Object.keys(statement).sort(), ['batchId', 'nullifier', 'root', 'txDigest']);
  const encoded = JSON.stringify(statement);
  assert.equal(encoded.includes(note.noteId.toString()), false);
  assert.equal(encoded.includes(note.X.toString('hex')), false);
  assert.equal(encoded.includes(note.ZA.toString('hex')), false);
  assert.equal(encoded.includes(note.ZB.toString('hex')), false);
});

test('odd-leaf inventories use EMPTY_LEAF padding and reject out-of-range or depth-mismatched paths', () => {
  const expectedEmpty = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x02]), Buffer.from('TORN-NOTE/empty-leaf/v1', 'utf8')]))
    .digest();
  assert.deepEqual(EMPTY_LEAF, expectedEmpty);
  assert.equal(expectedDepth(1), 0);
  assert.equal(expectedDepth(3), 2);

  const { batchId, notes, leaves, noteCount, root } = buildInventory(3);
  assert.equal(noteCount, 3);
  assert.notDeepEqual(root, merkleRoot([leaves[0], leaves[1], leaves[2], leaves[2]]));

  const proof2 = merkleProof(leaves, 2);
  assert.equal(proof2.length, 2);
  assert.equal(verifyMerkle(leaves[2], proof2, root, 3, 2), true);
  assert.equal(relation(relationInput(notes[2], batchId, proof2, root, 3, 2)), true);

  // Reject padding slot index >= noteCount, wrong noteCount, wrong depth, or bad side bit.
  assert.equal(verifyMerkle(EMPTY_LEAF, proof2, root, 3, 3), false);
  assert.equal(verifyMerkle(leaves[2], proof2, root, 4, 3), false);
  assert.equal(verifyMerkle(leaves[2], proof2, root, 2, 2), false);
  assert.equal(verifyMerkle(leaves[2], proof2.slice(0, 1), root, 3, 2), false);
  assert.equal(verifyMerkle(leaves[2], [{ side: 'L', hash: proof2[0].hash }, proof2[1]], root, 3, 2), false);
});

test('canonical transaction encoding ignores object insertion order recursively', () => {
  const a = { z: 1, nested: { b: 2, a: 3 }, a: 'first' };
  const b = { a: 'first', nested: { a: 3, b: 2 }, z: 1 };
  assert.deepEqual(canonicalTransactionBytes(a), canonicalTransactionBytes(b));
  const root = Buffer.alloc(32, 1), batchId = Buffer.from('batch-v1'), nullifier = Buffer.alloc(32, 2);
  assert.deepEqual(
    transactionDigest({ root, batchId, nullifier, message: a }),
    transactionDigest({ root, batchId, nullifier, message: b })
  );
});

test('canonical transaction encoding rejects ambiguous or unsupported values', () => {
  assert.throws(() => canonicalTransactionBytes({ amount: undefined }), /undefined/);
  assert.throws(() => canonicalTransactionBytes({ amount: Number.NaN }), /finite/);
  assert.throws(() => canonicalTransactionBytes({ amount: Infinity }), /finite/);
  assert.throws(() => canonicalTransactionBytes({ amount: Number.MAX_SAFE_INTEGER + 1 }), /safe integers/);
  const sparse = [];
  sparse.length = 1;
  assert.throws(() => canonicalTransactionBytes({ items: sparse }), /holes/);
  assert.throws(() => canonicalTransactionBytes(new Date()), /plain object/);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalTransactionBytes(cyclic), /cycles/);
});

test('wrong note id cannot reuse an inventory witness even with a recomputed nullifier', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const note = { ...notes[3], noteId: Buffer.from('attacker-note') };
  assert.equal(relation(relationInput(note, batchId, merkleProof(leaves, 3), root, noteCount, 3)), false);
});

test('wrong blinding salt breaks membership', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const note = { ...notes[3], r: Buffer.from(notes[3].r) };
  note.r[0] ^= 1;
  assert.equal(relation(relationInput(note, batchId, merkleProof(leaves, 3), root, noteCount, 3)), false);
});

test('wrong private scalar is rejected even when nullifier and transaction digest are recomputed', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const note = { ...notes[3], zA: Buffer.from(notes[3].zA) };
  note.zA[0] ^= 1;
  const path = merkleProof(leaves, 3);
  const forgedNullifier = deriveNullifier({ ...note, batchId });
  const forgedDigest = transactionDigest({ root, batchId, nullifier: forgedNullifier, message: MESSAGE });
  assert.equal(relation({
    note, batchId, path, root, noteCount, index: 3, nullifier: forgedNullifier, txDigest: forgedDigest, message: MESSAGE
  }), false);
});

test('mismatched scalar-to-public-point binding is rejected', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const note = { ...notes[3], zA: Buffer.from(notes[3].zA) };
  note.zA[0] ^= 1;
  assert.equal(relation(relationInput(note, batchId, merkleProof(leaves, 3), root, noteCount, 3)), false);
});

test('master-only attacker cannot fabricate an inventory member', () => {
  const { batchId, leaves, noteCount, root } = buildInventory(8);
  const attacker = makeNote(Buffer.from('invented-note'));
  assert.equal(relation(relationInput(attacker, batchId, merkleProof(leaves, 0), root, noteCount, 0)), false);
  assert.notDeepEqual(hashLeaf(attacker), leaves[0]);
});

test('changing the transaction changes the expected public digest', () => {
  const { batchId, notes, root } = buildInventory(4);
  const nullifier = deriveNullifier({ ...notes[1], batchId });
  const a = transactionDigest({ root, batchId, nullifier, message: { amount: 10, to: 'bob' } });
  const b = transactionDigest({ root, batchId, nullifier, message: { amount: 11, to: 'bob' } });
  assert.notDeepEqual(a, b);
});

test('reference relation rejects a substituted public transaction digest', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(4);
  const note = notes[1];
  const input = relationInput(note, batchId, merkleProof(leaves, 1), root, noteCount, 1);
  const altered = Buffer.from(input.txDigest);
  altered[0] ^= 1;
  assert.equal(relation({ ...input, txDigest: altered }), false);
});

test('reference relation rejects a changed transaction while retaining the old digest', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(4);
  const note = notes[1];
  const input = relationInput(note, batchId, merkleProof(leaves, 1), root, noteCount, 1);
  assert.equal(relation({ ...input, message: { ...MESSAGE, amount: 999 } }), false);
});

test('nullifier cannot be replaced with another note nullifier', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(4);
  const note = notes[1];
  const wrongNullifier = deriveNullifier({ ...notes[2], batchId });
  const wrongDigest = transactionDigest({ root, batchId, nullifier: wrongNullifier, message: MESSAGE });
  assert.equal(relation({
    note, batchId, path: merkleProof(leaves, 1), root, noteCount, index: 1,
    nullifier: wrongNullifier, txDigest: wrongDigest, message: MESSAGE
  }), false);
});

test('malformed membership path is rejected', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const path = merkleProof(leaves, 3);
  path[0].hash = Buffer.from(path[0].hash);
  path[0].hash[0] ^= 1;
  assert.equal(relation(relationInput(notes[3], batchId, path, root, noteCount, 3)), false);
});

test('invalid Merkle path directions are rejected', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const path = merkleProof(leaves, 3);
  path[0] = { ...path[0], side: 'invalid' };
  assert.equal(relation(relationInput(notes[3], batchId, path, root, noteCount, 3)), false);
});

test('root changes invalidate the membership relation', () => {
  const { batchId, notes, leaves, noteCount, root } = buildInventory(8);
  const otherRoot = Buffer.from(root);
  otherRoot[0] ^= 1;
  assert.equal(relation(relationInput(notes[3], batchId, merkleProof(leaves, 3), otherRoot, noteCount, 3)), false);
});

test('P-256 scalar conversion rejects zero and out-of-range scalars', () => {
  assert.throws(() => publicPoint(Buffer.alloc(32)), /out of range/);
  const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
  const scalar = Buffer.from(order.toString(16).padStart(64, '0'), 'hex');
  assert.throws(() => publicPoint(scalar), /out of range/);
});

test('nullifier registry rejects replay', () => {
  const { batchId, notes } = buildInventory(4);
  const eta = deriveNullifier({ ...notes[1], batchId });
  const set = new NullifierSet();
  assert.equal(set.consumeAtomically(eta, () => {}), true);
  assert.equal(set.consumeAtomically(eta, () => {}), false);
});

test('nullifier registry rolls back on failed settlement', () => {
  const { batchId, notes } = buildInventory(4);
  const eta = deriveNullifier({ ...notes[1], batchId });
  const set = new NullifierSet();
  assert.throws(() => set.consumeAtomically(eta, () => { throw new Error('settlement failed'); }));
  assert.equal(set.has(eta), false);
  assert.equal(set.consumeAtomically(eta, () => {}), true);
});

test('matches cross-language v1_golden.json zkReference vector', () => {
  const golden = JSON.parse(
    fs.readFileSync(new URL('../vectors/v1_golden.json', import.meta.url), 'utf8'),
  );
  const z = golden.zkReference;
  assert.equal(EMPTY_LEAF.toString('hex'), z.emptyLeafHex);
  assert.equal(expectedDepth(z.noteCount), z.expectedDepth);

  const notes = z.notes.map(n => {
    const note = {
      noteId: Buffer.from(n.noteIdUtf8, 'utf8'),
      x: Buffer.from(n.xHex, 'hex'),
      zA: Buffer.from(n.zAHex, 'hex'),
      zB: Buffer.from(n.zBHex, 'hex'),
      r: Buffer.from(n.rHex, 'hex'),
      X: publicPoint(Buffer.from(n.xHex, 'hex')),
      ZA: publicPoint(Buffer.from(n.zAHex, 'hex')),
      ZB: publicPoint(Buffer.from(n.zBHex, 'hex')),
    };
    assert.equal(note.X.toString('hex'), n.XHex);
    assert.equal(note.ZA.toString('hex'), n.ZAHex);
    assert.equal(note.ZB.toString('hex'), n.ZBHex);
    assert.equal(hashLeaf(note).toString('hex'), n.leafHex);
    return note;
  });

  const leaves = notes.map(hashLeaf);
  const root = merkleRoot(leaves);
  assert.equal(root.toString('hex'), z.rootHex);

  const proof = merkleProof(leaves, z.selectedIndex);
  assert.deepEqual(
    proof.map(s => ({ side: s.side, hashHex: s.hash.toString('hex') })),
    z.proofForSelectedIndex,
  );

  const batchId = Buffer.from(z.batchIdUtf8, 'utf8');
  const sel = notes[z.selectedIndex];
  const nullifier = deriveNullifier({ ...sel, batchId });
  assert.equal(nullifier.toString('hex'), z.nullifierHex);

  const digest = transactionDigest({ root, batchId, nullifier, message: z.message });
  assert.equal(digest.toString('hex'), z.txDigestHex);
  assert.equal(
    relation({
      note: sel,
      batchId,
      path: proof,
      root,
      noteCount: z.noteCount,
      index: z.selectedIndex,
      nullifier,
      txDigest: digest,
      message: z.message,
    }),
    true,
  );
});
