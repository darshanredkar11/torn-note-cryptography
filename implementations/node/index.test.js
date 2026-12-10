import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  EMPTY_LEAF,
  expectedDepth,
  keyPair,
  publicKeyBytes,
  leaf,
  hashNode,
  merkleRoot,
  merkleProof,
  verifyMerkle,
  txDigest,
  boundAuthorizationDigest,
  authorize,
  verifyAuthorization,
} from './index.js';

for (const curve of ['ed25519', 'p256']) {
  test(`${curve} torn note authorize and verify`, () => {
    const master = keyPair(curve);
    const ns = [];
    for (let i = 0; i < 8; i++) {
      ns.push({ id: Buffer.from('note-' + i), A: keyPair(curve), B: keyPair(curve) });
    }
    const ls = ns.map(n =>
      leaf(n.id, publicKeyBytes(n.A.publicKey), publicKeyBytes(n.B.publicKey)),
    );
    const root = merkleRoot(ls);
    const index = 3;
    const n = ns[index];
    const proof = merkleProof(ls, index);
    const a = publicKeyBytes(n.A.publicKey);
    const b = publicKeyBytes(n.B.publicKey);
    const payload = { amount: 42, currency: 'EUR', nonce: 'offline-001' };

    const x = authorize({
      master,
      noteA: n.A,
      noteB: n.B,
      root,
      noteId: n.id,
      pubA: a,
      pubB: b,
      payload,
      proof,
      noteCount: ls.length,
      index,
    });
    assert.equal(x.ok, true);

    const base = {
      masterPublicKey: master.publicKey,
      pubAKey: n.A.publicKey,
      pubBKey: n.B.publicKey,
      root,
      noteId: n.id,
      pubA: a,
      pubB: b,
      payload,
      proof,
      noteCount: ls.length,
      index,
      signatures: x.signatures,
    };
    assert.equal(verifyAuthorization(base), true);

    for (const role of ['master', 'a', 'b']) {
      assert.equal(
        verifyAuthorization({
          ...base,
          signatures: { ...x.signatures, [role]: Buffer.alloc(x.signatures[role].length) },
        }),
        false,
      );
    }
    assert.equal(verifyAuthorization({ ...base, payload: { ...payload, amount: 43 } }), false);
    assert.equal(verifyAuthorization({ ...base, spent: true }), false);
    assert.equal(
      verifyAuthorization({ ...base, pubB: publicKeyBytes(ns[4].B.publicKey) }),
      false,
    );
    assert.equal(verifyAuthorization({ ...base, index: 4 }), false);
    assert.equal(verifyAuthorization({ ...base, noteCount: 9 }), false);
  });
}

test('odd-leaf Merkle padding uses domain-separated EMPTY_LEAF and rejects padding slots', () => {
  const expectedEmpty = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x02]), Buffer.from('TORN-NOTE/empty-leaf/v1', 'utf8')]))
    .digest();
  assert.equal(EMPTY_LEAF.equals(expectedEmpty), true);
  assert.equal(expectedDepth(1), 0);
  assert.equal(expectedDepth(2), 1);
  assert.equal(expectedDepth(3), 2);
  assert.equal(expectedDepth(4), 2);
  assert.equal(expectedDepth(5), 3);

  const l0 = leaf('n0', 'a0', 'b0');
  const l1 = leaf('n1', 'a1', 'b1');
  const l2 = leaf('n2', 'a2', 'b2');

  const root3 = merkleRoot([l0, l1, l2]);
  const manualRoot3 = hashNode(hashNode(l0, l1), hashNode(l2, EMPTY_LEAF));
  assert.equal(root3.equals(manualRoot3), true);

  // Distinct from duplicating trailing leaf l2.
  const dupRoot = merkleRoot([l0, l1, l2, l2]);
  assert.equal(root3.equals(dupRoot), false);

  const proof2 = merkleProof([l0, l1, l2], 2);
  assert.equal(proof2.length, 2);
  assert.equal(verifyMerkle(l2, proof2, root3, 3, 2), true);

  // Reject padding slot (index 3 >= noteCount 3), negative, wrong noteCount, wrong depth.
  const fakePaddingProof = [
    { side: 'L', hash: l2 },
    { side: 'L', hash: hashNode(l0, l1) },
  ];
  assert.equal(verifyMerkle(EMPTY_LEAF, fakePaddingProof, root3, 3, 3), false);
  assert.equal(verifyMerkle(l2, proof2, root3, 2, 2), false);
  assert.equal(verifyMerkle(l2, proof2, root3, 0, 2), false);
  assert.equal(verifyMerkle(l2, proof2.slice(0, 1), root3, 3, 2), false);
  assert.equal(verifyMerkle(root3, [], root3, 3, 0), false);
  assert.equal(verifyMerkle(l0, [], l0, 1, 0), true);

  // Flipping side bit breaks index-side binding.
  const flipped = [{ side: 'L', hash: proof2[0].hash }, proof2[1]];
  assert.equal(verifyMerkle(l2, flipped, root3, 3, 2), false);
});

test('leaf and txDigest use injective length-prefixed encoding and gate legacy raw concat', () => {
  assert.equal(leaf('ab', 'c', 'd').equals(leaf('a', 'bc', 'd')), false);
  const r = Buffer.alloc(32, 0x11);
  assert.equal(
    txDigest(r, 'ab', 'c', 'd', 'e').equals(txDigest(r, 'a', 'bc', 'd', 'e')),
    false,
  );
  assert.throws(() => leaf('a', 'b', 'c', { legacyRawConcat: true }), /legacy-raw-concat-disabled/);
});

test('matches cross-language v1_golden.json core and bound vectors', () => {
  const golden = JSON.parse(
    fs.readFileSync(new URL('../../vectors/v1_golden.json', import.meta.url), 'utf8'),
  );
  assert.equal(EMPTY_LEAF.toString('hex'), golden.emptyLeafHex);

  const { core, walletV1 } = golden;
  const masterPriv = crypto.createPrivateKey({
    key: Buffer.from(core.master.pkcs8Hex, 'hex'),
    format: 'der',
    type: 'pkcs8',
  });
  const masterPub = crypto.createPublicKey({
    key: Buffer.from(core.master.spkiHex, 'hex'),
    format: 'der',
    type: 'spki',
  });

  const leaves = core.notes.map(n =>
    leaf(
      Buffer.from(n.noteIdHex, 'hex'),
      Buffer.from(n.aSpkiHex, 'hex'),
      Buffer.from(n.bSpkiHex, 'hex'),
    ),
  );
  leaves.forEach((l, i) => assert.equal(l.toString('hex'), core.notes[i].leafHex));

  const root = merkleRoot(leaves);
  assert.equal(root.toString('hex'), core.rootHex);
  assert.equal(expectedDepth(core.noteCount), core.expectedDepth);

  const proof = merkleProof(leaves, core.selectedIndex);
  assert.deepEqual(
    proof.map(s => ({ side: s.side, hashHex: s.hash.toString('hex') })),
    core.proofForSelectedIndex,
  );

  const sel = core.notes[core.selectedIndex];
  const noteA = {
    privateKey: crypto.createPrivateKey({
      key: Buffer.from(sel.aPkcs8Hex, 'hex'),
      format: 'der',
      type: 'pkcs8',
    }),
    publicKey: crypto.createPublicKey({
      key: Buffer.from(sel.aSpkiHex, 'hex'),
      format: 'der',
      type: 'spki',
    }),
  };
  const noteB = {
    privateKey: crypto.createPrivateKey({
      key: Buffer.from(sel.bPkcs8Hex, 'hex'),
      format: 'der',
      type: 'pkcs8',
    }),
    publicKey: crypto.createPublicKey({
      key: Buffer.from(sel.bSpkiHex, 'hex'),
      format: 'der',
      type: 'spki',
    }),
  };

  const auth = authorize({
    master: { privateKey: masterPriv, publicKey: masterPub },
    noteA,
    noteB,
    root,
    noteId: Buffer.from(sel.noteIdHex, 'hex'),
    pubA: Buffer.from(sel.aSpkiHex, 'hex'),
    pubB: Buffer.from(sel.bSpkiHex, 'hex'),
    payload: core.transactionUtf8,
    proof,
    noteCount: core.noteCount,
    index: core.selectedIndex,
  });
  assert.equal(auth.ok, true);
  assert.equal(auth.digest.toString('hex'), core.txDigestHex);
  assert.equal(auth.signatures.master.toString('hex'), core.signatures.masterHex);
  assert.equal(auth.signatures.a.toString('hex'), core.signatures.aHex);
  assert.equal(auth.signatures.b.toString('hex'), core.signatures.bHex);

  assert.equal(
    verifyAuthorization({
      masterPublicKey: masterPub,
      pubAKey: noteA.publicKey,
      pubBKey: noteB.publicKey,
      root,
      noteId: Buffer.from(sel.noteIdHex, 'hex'),
      pubA: Buffer.from(sel.aSpkiHex, 'hex'),
      pubB: Buffer.from(sel.bSpkiHex, 'hex'),
      payload: core.transactionUtf8,
      proof,
      noteCount: core.noteCount,
      index: core.selectedIndex,
      signatures: auth.signatures,
    }),
    true,
  );

  const boundDigest = boundAuthorizationDigest(
    root,
    Buffer.from(sel.noteIdHex, 'hex'),
    Buffer.from(sel.aSpkiHex, 'hex'),
    Buffer.from(sel.bSpkiHex, 'hex'),
    Buffer.from(walletV1.noteAuthorizationDigestHex, 'hex'),
  );
  assert.equal(boundDigest.toString('hex'), walletV1.boundAuthorizationDigestHex);
});
