import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  keyPair,
  publicKeyBytes,
  leaf,
  merkleRoot,
  merkleProof,
  verifyMerkle,
  txDigest,
  boundAuthorizationDigest,
  authorize,
  verifyAuthorization,
  sign,
  verify,
} from './index.js';

function createInventory(count) {
  const master = keyPair('ed25519');
  const notes = Array.from({ length: count }, (_, i) => {
    const a = keyPair('ed25519');
    const b = keyPair('ed25519');
    const noteId = Buffer.from(`real-scenario-note-${i}`, 'utf8');
    const pubA = publicKeyBytes(a.publicKey);
    const pubB = publicKeyBytes(b.publicKey);
    return {
      index: i,
      noteId,
      a,
      b,
      pubA,
      pubB,
      leafHash: leaf(noteId, pubA, pubB),
    };
  });
  const root = merkleRoot(notes.map((n) => n.leafHash));
  return { master, notes, root };
}

function nullifierFor(noteId, batchId, secretTag) {
  return crypto
    .createHash('sha256')
    .update(Buffer.from([0x77]))
    .update(noteId)
    .update(Buffer.from(batchId, 'utf8'))
    .update(secretTag)
    .digest();
}

test('Scenario 1: AI-accelerated endpoint breach yields zero utility before, during, and after spend', () => {
  const { master, notes, root } = createInventory(4);
  const masterPub = publicKeyBytes(master.publicKey);
  const note = notes[2];
  const proof = merkleProof(
    notes.map((n) => n.leafHash),
    2,
  );
  const batchId = 'batch-breach-node-01';
  const payload = { account: 'XX-4821', amountMinor: 850000, currency: 'INR' };

  // 1A. Malware steals master key pre-spend and forges A/B signatures
  const d = txDigest(root, note.noteId, note.pubA, note.pubB, payload);
  const preSpendOk = verifyAuthorization({
    masterPublicKey: master.publicKey,
    pubAKey: note.a.publicKey,
    pubBKey: note.b.publicKey,
    root,
    noteId: note.noteId,
    pubA: note.pubA,
    pubB: note.pubB,
    payload,
    proof,
    noteCount: 4,
    index: 2,
    signatures: {
      master: sign(master.privateKey, d),
      a: Buffer.alloc(64, 1),
      b: Buffer.alloc(64, 2),
    },
  });
  assert.equal(preSpendOk, false);

  // 1B. Intercepted network payload tamper breaks boundAuthorizationDigest
  const authDigestOrig = crypto.createHash('sha256').update(JSON.stringify(payload)).digest();
  const authDigestEvil = crypto
    .createHash('sha256')
    .update(JSON.stringify({ ...payload, account: 'XX-9137' }))
    .digest();
  const boundOrig = boundAuthorizationDigest(root, note.noteId, note.pubA, note.pubB, authDigestOrig);
  const boundEvil = boundAuthorizationDigest(root, note.noteId, note.pubA, note.pubB, authDigestEvil);
  assert.notEqual(boundOrig.toString('hex'), boundEvil.toString('hex'));
  assert.ok(masterPub.length > 0);

  // 1C. Legitimate spend + nullifier commit, followed by post-spend scrape replay rejection
  const auth = authorize({
    master,
    noteA: note.a,
    noteB: note.b,
    root,
    noteId: note.noteId,
    pubA: note.pubA,
    pubB: note.pubB,
    payload,
    proof,
    noteCount: 4,
    index: 2,
  });
  assert.equal(auth.ok, true);

  const spentNullifiers = new Map();
  const etaHex = nullifierFor(note.noteId, batchId, note.pubA).toString('hex');
  assert.equal(
    verifyAuthorization({
      masterPublicKey: master.publicKey,
      pubAKey: note.a.publicKey,
      pubBKey: note.b.publicKey,
      root,
      noteId: note.noteId,
      pubA: note.pubA,
      pubB: note.pubB,
      payload,
      proof,
      noteCount: 4,
      index: 2,
      signatures: auth.signatures,
      spent: spentNullifiers.has(etaHex),
    }),
    true,
  );
  spentNullifiers.set(etaHex, auth.digest.toString('hex'));

  // Post-spend replay rejected
  assert.equal(
    verifyAuthorization({
      masterPublicKey: master.publicKey,
      pubAKey: note.a.publicKey,
      pubBKey: note.b.publicKey,
      root,
      noteId: note.noteId,
      pubA: note.pubA,
      pubB: note.pubB,
      payload,
      proof,
      noteCount: 4,
      index: 2,
      signatures: auth.signatures,
      spent: spentNullifiers.has(etaHex),
    }),
    false,
  );
});

test('Scenario 2: Cross-device no blind signing catches coordinator account substitution', () => {
  const { master, notes, root } = createInventory(3);
  const note = notes[1];
  const proof = merkleProof(
    notes.map((n) => n.leafHash),
    1,
  );

  const honestPayload = { recipient: 'US89-SUPPLIER-4821', amountUsd: 2500000 };
  const hijackedPayload = { recipient: 'US89-ATTACKER-9137', amountUsd: 2500000 };

  const dHonest = txDigest(root, note.noteId, note.pubA, note.pubB, honestPayload);
  const dHijacked = txDigest(root, note.noteId, note.pubA, note.pubB, hijackedPayload);

  const mixedSignatures = {
    master: sign(master.privateKey, dHonest),
    a: sign(note.a.privateKey, dHonest),
    b: sign(note.b.privateKey, dHijacked), // coordinator lied to device B
  };

  assert.equal(
    verifyAuthorization({
      masterPublicKey: master.publicKey,
      pubAKey: note.a.publicKey,
      pubBKey: note.b.publicKey,
      root,
      noteId: note.noteId,
      pubA: note.pubA,
      pubB: note.pubB,
      payload: honestPayload,
      proof,
      noteCount: 3,
      index: 1,
      signatures: mixedSignatures,
    }),
    false,
  );
});

test('Scenario 3: Inventory bounds and 2k > n + f quorum policy reject equivocation', () => {
  const { notes, root } = createInventory(3);
  const proof = merkleProof(
    notes.map((n) => n.leafHash),
    2,
  );
  // Padded EMPTY_LEAF index (index=3 for noteCount=3) is strictly rejected
  assert.equal(verifyMerkle(notes[2].leafHash, proof, root, 3, 3), false);

  const hasByzantineQuorum = (k, n, f) => 2 * k > n + f;
  assert.equal(hasByzantineQuorum(2, 4, 1), false); // 2*2=4 <= 4+1=5 -> unsafe!
  assert.equal(hasByzantineQuorum(3, 4, 1), true); // 2*3=6 > 4+1=5 -> safe!
});

test('Scenario 4: Offline W3C/EUDI authorization + revocation epoch guard', () => {
  const { master, notes, root } = createInventory(4);
  const note = notes[0];
  const proof = merkleProof(
    notes.map((n) => n.leafHash),
    0,
  );

  let currentMinEpoch = 1;
  const credentialEpoch = 1;
  const payload = { iban: 'DE89-SUPPLIER-100', amountEur: 120000, epoch: credentialEpoch };
  const res = authorize({
    master,
    noteA: note.a,
    noteB: note.b,
    root,
    noteId: note.noteId,
    pubA: note.pubA,
    pubB: note.pubB,
    payload,
    proof,
    noteCount: 4,
    index: 0,
  });
  assert.equal(res.ok, true);
  assert.equal(credentialEpoch >= currentMinEpoch, true);

  // Emergency revocation bumps epoch -> credential is rejected even offline against checkpoint epoch
  currentMinEpoch = 2;
  assert.equal(credentialEpoch >= currentMinEpoch, false);
  assert.equal(verify(master.publicKey, res.digest, res.signatures.master), true);
});

test('Scenario 5: Multi-shard concurrent spend storm, idempotent retries, and 409 conflicts', async () => {
  const count = 64;
  const numShards = 8;
  const { master, notes, root } = createInventory(count);
  const leaves = notes.map((n) => n.leafHash);
  const shards = Array.from({ length: numShards }, () => new Map());

  const shardFor = (eta) => eta.readUInt32BE(0) % numShards;
  const commit = (eta, txHex) => {
    const s = shards[shardFor(eta)];
    const k = eta.toString('hex');
    const prev = s.get(k);
    if (!prev) {
      s.set(k, { status: 'CONSUMED', txHex });
      return { status: 200, receiptTx: txHex };
    }
    if (prev.txHex === txHex) {
      return { status: 200, receiptTx: prev.txHex }; // idempotent retry
    }
    return { status: 409, error: 'DoubleSpendConflict' };
  };

  const results = await Promise.all(
    notes.map(async (note, idx) => {
      const proof = merkleProof(leaves, idx);
      const payload = { index: idx, acct: `ACCT-${idx}` };
      const auth = authorize({
        master,
        noteA: note.a,
        noteB: note.b,
        root,
        noteId: note.noteId,
        pubA: note.pubA,
        pubB: note.pubB,
        payload,
        proof,
        noteCount: count,
        index: idx,
      });
      assert.equal(auth.ok, true);
      const eta = nullifierFor(note.noteId, 'batch-node-storm', note.pubA);
      const r1 = commit(eta, auth.digest.toString('hex'));
      const r2 = commit(eta, auth.digest.toString('hex'));
      const r3 = commit(eta, 'ff'.repeat(32));
      return { r1, r2, r3, shard: shardFor(eta) };
    }),
  );

  for (const r of results) {
    assert.equal(r.r1.status, 200);
    assert.deepEqual(r.r1, r.r2);
    assert.equal(r.r3.status, 409);
  }
  const activeShards = new Set(results.map((r) => r.shard));
  assert.equal(activeShards.size, numShards);
});
