import crypto from 'node:crypto';

const LEAF_DOMAIN = Buffer.from('TORN-NOTE/leaf/v1', 'utf8');
const TX_DOMAIN = Buffer.from('TORN-NOTE/tx/v1', 'utf8');
const EMPTY_LEAF_DOMAIN = Buffer.from('TORN-NOTE/empty-leaf/v1', 'utf8');
const BOUND_AUTHORIZATION_DOMAIN = Buffer.from('TORN-NOTE/bound-authorization/v1\0', 'ascii');

const TAG_LEAF = 0x00;
const TAG_NODE = 0x01;
const TAG_EMPTY_LEAF = 0x02;

function toBytes(value, field = 'value') {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  throw new TypeError(`${field} must be Buffer, Uint8Array, or string`);
}

function sha256(...chunks) {
  const hash = crypto.createHash('sha256');
  for (const chunk of chunks) {
    hash.update(chunk);
  }
  return hash.digest();
}

export function encodeTuple(parts) {
  const encoded = [];
  for (const part of parts) {
    const buf = toBytes(part, 'tuple part');
    if (buf.length > 0xffffffff) throw new RangeError('tuple element exceeds 4 GiB');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(buf.length);
    encoded.push(len, buf);
  }
  return Buffer.concat(encoded);
}

export const EMPTY_LEAF = sha256(Buffer.from([TAG_EMPTY_LEAF]), EMPTY_LEAF_DOMAIN);

function requireLegacyOptIn(options) {
  if (options && options.legacyRawConcat === true && options.allowLegacyRawConcat !== true) {
    throw new Error('legacy-raw-concat-disabled: set allowLegacyRawConcat: true to opt in');
  }
  return Boolean(options && options.allowLegacyRawConcat === true);
}

function legacyHash(...xs) {
  return sha256(...xs.map(x => toBytes(x)));
}

export function keyPair(c = 'ed25519') {
  if (c === 'ed25519') return crypto.generateKeyPairSync('ed25519');
  if (c === 'p256') return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  throw Error('curve must be ed25519 or p256');
}

export const publicKeyBytes = k => k.export({ type: 'spki', format: 'der' });

export function expectedDepth(noteCount) {
  if (!Number.isInteger(noteCount) || noteCount < 1) {
    throw new RangeError('noteCount must be an integer >= 1');
  }
  let depth = 0;
  let capacity = 1;
  while (capacity < noteCount) {
    capacity *= 2;
    depth += 1;
  }
  return depth;
}

export function padLeaves(leaves) {
  if (!Array.isArray(leaves) || leaves.length < 1) {
    throw new Error('empty tree');
  }
  const depth = expectedDepth(leaves.length);
  const target = 2 ** depth;
  const padded = leaves.map(item => {
    const buf = toBytes(item, 'leaf');
    if (buf.length !== 32) throw new RangeError('each leaf must be 32 bytes');
    return Buffer.from(buf);
  });
  while (padded.length < target) {
    padded.push(Buffer.from(EMPTY_LEAF));
  }
  return padded;
}

export function hashNode(left, right) {
  const l = toBytes(left, 'left');
  const r = toBytes(right, 'right');
  if (l.length !== 32 || r.length !== 32) {
    throw new RangeError('Merkle node children must each be 32 bytes');
  }
  return sha256(Buffer.from([TAG_NODE]), l, r);
}

export function leaf(id, a, b, options = {}) {
  if (requireLegacyOptIn(options)) {
    return legacyHash(LEAF_DOMAIN, id, a, b);
  }
  return sha256(
    Buffer.from([TAG_LEAF]),
    encodeTuple([
      LEAF_DOMAIN,
      toBytes(id, 'noteId'),
      toBytes(a, 'pubA'),
      toBytes(b, 'pubB'),
    ]),
  );
}

export function merkleRoot(ls, options = {}) {
  if (!Array.isArray(ls) || ls.length === 0) throw Error('empty tree');
  if (requireLegacyOptIn(options)) {
    let l = ls.slice();
    while (l.length > 1) {
      const n = [];
      for (let i = 0; i < l.length; i += 2) {
        n.push(l[i + 1] ? legacyHash(l[i], l[i + 1]) : legacyHash(l[i], l[i]));
      }
      l = n;
    }
    return l[0];
  }
  let level = padLeaves(ls);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(hashNode(level[i], level[i + 1]));
    }
    level = next;
  }
  return level[0];
}

export function merkleProof(ls, index, options = {}) {
  if (!Array.isArray(ls) || ls.length === 0) throw Error('empty tree');
  if (!Number.isInteger(index) || index < 0 || index >= ls.length) {
    throw new RangeError('merkle index out of range');
  }
  if (requireLegacyOptIn(options)) {
    let l = ls.slice();
    let i = index;
    const p = [];
    while (l.length > 1) {
      const q = i ^ 1;
      p.push({ side: q < l.length ? (q < i ? 'L' : 'R') : 'R', hash: l[q] ?? l[i] });
      const n = [];
      for (let j = 0; j < l.length; j += 2) {
        n.push(l[j + 1] ? legacyHash(l[j], l[j + 1]) : legacyHash(l[j], l[j]));
      }
      i = Math.floor(i / 2);
      l = n;
    }
    return p;
  }
  let level = padLeaves(ls);
  let i = index;
  const proof = [];
  while (level.length > 1) {
    const sibling = i ^ 1;
    proof.push({
      side: (i & 1) === 0 ? 'R' : 'L',
      hash: Buffer.from(level[sibling]),
    });
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(hashNode(level[j], level[j + 1]));
    }
    i = Math.floor(i / 2);
    level = next;
  }
  return proof;
}

function unsignedRightShiftMatchesZero(index, depth) {
  if (depth < 32) {
    return (index >>> depth) === 0;
  }
  return Math.floor(index / (2 ** depth)) === 0;
}

export function verifyMerkle(leafHash, proof, root, noteCount, index, options = {}) {
  if (requireLegacyOptIn(options)) {
    if (!Buffer.isBuffer(leafHash) || !Buffer.isBuffer(root) || !Array.isArray(proof)) return false;
    let x = leafHash;
    for (const q of proof) {
      if (!q || !Buffer.isBuffer(q.hash)) return false;
      x = q.side === 'L' ? legacyHash(q.hash, x) : legacyHash(x, q.hash);
    }
    return x.equals(root);
  }
  if (!Buffer.isBuffer(leafHash) || leafHash.length !== 32) return false;
  if (!Buffer.isBuffer(root) || root.length !== 32) return false;
  if (!Array.isArray(proof)) return false;
  if (!Number.isInteger(noteCount) || noteCount < 1) return false;
  if (!Number.isInteger(index) || index < 0 || index >= noteCount) return false;

  const depth = expectedDepth(noteCount);
  if (proof.length !== depth) return false;
  if (!unsignedRightShiftMatchesZero(index, proof.length)) return false;

  let cur = leafHash;
  let curIndex = index;
  for (const step of proof) {
    if (!step || !Buffer.isBuffer(step.hash) || step.hash.length !== 32) return false;
    const expectedSide = (curIndex & 1) === 0 ? 'R' : 'L';
    if (step.side !== expectedSide) return false;
    cur = step.side === 'L' ? hashNode(step.hash, cur) : hashNode(cur, step.hash);
    curIndex = Math.floor(curIndex / 2);
  }
  return crypto.timingSafeEqual(cur, root);
}

function payloadBytes(payload) {
  if (Buffer.isBuffer(payload)) return payload;
  if (typeof payload === 'string') return Buffer.from(payload, 'utf8');
  return Buffer.from(JSON.stringify(payload), 'utf8');
}

export function txDigest(root, id, a, b, payload, options = {}) {
  const payloadBuf = payloadBytes(payload);
  if (requireLegacyOptIn(options)) {
    return legacyHash(TX_DOMAIN, root, id, a, b, payloadBuf);
  }
  return sha256(
    encodeTuple([
      TX_DOMAIN,
      toBytes(root, 'root'),
      toBytes(id, 'noteId'),
      toBytes(a, 'pubA'),
      toBytes(b, 'pubB'),
      payloadBuf,
    ]),
  );
}

export function boundAuthorizationDigest(root, id, pubA, pubB, noteAuthorizationDigest) {
  const rootBuf = toBytes(root, 'root');
  const idBuf = toBytes(id, 'noteId');
  const aBuf = toBytes(pubA, 'pubA');
  const bBuf = toBytes(pubB, 'pubB');
  const noteAuthBuf = toBytes(noteAuthorizationDigest, 'noteAuthorizationDigest');
  if (rootBuf.length !== 32) throw new RangeError('root must be 32 bytes');
  if (idBuf.length === 0) throw new RangeError('noteId required');
  if (aBuf.length === 0) throw new RangeError('pubA required');
  if (bBuf.length === 0) throw new RangeError('pubB required');
  if (noteAuthBuf.length !== 32) throw new RangeError('noteAuthorizationDigest must be 32 bytes');
  return sha256(
    BOUND_AUTHORIZATION_DOMAIN,
    encodeTuple([rootBuf, idBuf, aBuf, bBuf, noteAuthBuf]),
  );
}

export const sign = (k, d) => crypto.sign(null, d, k);
export const verify = (k, d, s) => crypto.verify(null, d, k, s);

export function authorize({
  master,
  noteA,
  noteB,
  root,
  noteId,
  pubA,
  pubB,
  payload,
  proof,
  noteCount,
  index,
  allowLegacyRawConcat = false,
}) {
  const opts = { allowLegacyRawConcat };
  const l = leaf(noteId, pubA, pubB, opts);
  if (!verifyMerkle(l, proof, root, noteCount, index, opts)) {
    return { ok: false, reason: 'invalid-note-membership' };
  }
  const d = txDigest(root, noteId, pubA, pubB, payload, opts);
  return {
    ok: true,
    digest: d,
    signatures: {
      master: sign(master.privateKey, d),
      a: sign(noteA.privateKey, d),
      b: sign(noteB.privateKey, d),
    },
  };
}

export function verifyAuthorization({
  masterPublicKey,
  pubAKey,
  pubBKey,
  root,
  noteId,
  pubA,
  pubB,
  payload,
  proof,
  noteCount,
  index,
  signatures,
  spent = false,
  allowLegacyRawConcat = false,
}) {
  const opts = { allowLegacyRawConcat };
  if (spent || !verifyMerkle(leaf(noteId, pubA, pubB, opts), proof, root, noteCount, index, opts)) {
    return false;
  }
  if (!signatures) return false;
  const d = txDigest(root, noteId, pubA, pubB, payload, opts);
  return (
    verify(masterPublicKey, d, signatures.master) &&
    verify(pubAKey, d, signatures.a) &&
    verify(pubBKey, d, signatures.b)
  );
}
