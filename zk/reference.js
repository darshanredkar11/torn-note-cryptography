import crypto from 'node:crypto';

const DOMAIN = {
  leaf: Buffer.from('TORN-LEAF/v2'),
  merkleNode: Buffer.from('TORN-MERKLE-NODE/v2'),
  nullKey: Buffer.from('TORN-NULLIFIER-KEY/v2'),
  nullifier: Buffer.from('TORN-NULLIFIER/v2'),
  tx: Buffer.from('TORN-TX/v2')
};
const EMPTY_LEAF_DOMAIN = Buffer.from('TORN-NOTE/empty-leaf/v1', 'utf8');
export const EMPTY_LEAF = crypto
  .createHash('sha256')
  .update(Buffer.concat([Buffer.from([0x02]), EMPTY_LEAF_DOMAIN]))
  .digest();
const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

function bytes(value, field) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new TypeError(field + ' must be bytes');
}

// Length-prefix every hash input to make tuple boundaries unambiguous.
const H = (...parts) => {
  const hash = crypto.createHash('sha256');
  for (const part of parts) {
    const value = bytes(part, 'hash input');
    if (value.length > 0xffffffff) throw new RangeError('hash input is too large');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(value.length);
    hash.update(length);
    hash.update(value);
  }
  return hash.digest();
};

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

// Deterministic JSON subset for transactions: recursively sorted keys and
// rejection of values that JSON.stringify would silently omit or coerce.
function canonicalize(value, ancestors = new Set()) {
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('transaction numbers must be finite');
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new TypeError('transaction integers must be safe integers');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value !== 'object') throw new TypeError('transaction contains an unsupported value');
  if (ancestors.has(value)) throw new TypeError('transaction must not contain cycles');
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype ||
          Object.getOwnPropertySymbols(value).length !== 0) {
        throw new TypeError('transaction arrays must be ordinary arrays');
      }
      const items = [];
      for (let i = 0; i < value.length; i++) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          throw new TypeError('transaction arrays must not contain holes');
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
        if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
          throw new TypeError('transaction arrays must not contain getters or setters');
        }
        if (descriptor.value === undefined) {
          throw new TypeError('transaction arrays must not contain undefined');
        }
        items.push(canonicalize(descriptor.value, ancestors));
      }
      const extraKeys = Object.keys(value).filter(key =>
        !/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length
      );
      if (extraKeys.length !== 0) throw new TypeError('transaction arrays must not contain extra properties');
      return '[' + items.join(',') + ']';
    }
    if (!isPlainObject(value)) throw new TypeError('transaction objects must be plain objects');
    if (Object.getOwnPropertySymbols(value).length !== 0) throw new TypeError('symbol keys are not supported');
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const fields = [];
    for (const key of Object.keys(descriptors).sort()) {
      const descriptor = descriptors[key];
      if (!descriptor.enumerable) continue;
      if (!Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
        throw new TypeError('transaction objects must not contain getters or setters');
      }
      if (descriptor.value === undefined) throw new TypeError('transaction objects must not contain undefined');
      fields.push(JSON.stringify(key) + ':' + canonicalize(descriptor.value, ancestors));
    }
    return '{' + fields.join(',') + '}';
  } finally {
    ancestors.delete(value);
  }
}

export function canonicalTransactionBytes(message) {
  if (!isPlainObject(message)) throw new TypeError('transaction must be a plain object');
  return Buffer.from(canonicalize(message), 'utf8');
}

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

export const hashLeaf = ({ noteId, X, ZA, ZB, r }) =>
  H(DOMAIN.leaf, bytes(noteId, 'noteId'), bytes(X, 'X'),
    bytes(ZA, 'ZA'), bytes(ZB, 'ZB'), bytes(r, 'r'));

export const deriveNullifierKey = ({ x, zA, zB }) =>
  H(DOMAIN.nullKey, bytes(x, 'x'), bytes(zA, 'zA'), bytes(zB, 'zB'));

export const deriveNullifier = ({ noteId, batchId, x, zA, zB }) =>
  H(
    DOMAIN.nullifier,
    deriveNullifierKey({ x, zA, zB }),
    bytes(noteId, 'noteId'),
    bytes(batchId, 'batchId')
  );

export const transactionDigest = ({ root, batchId, nullifier, message }) =>
  H(
    DOMAIN.tx,
    bytes(root, 'root'),
    bytes(batchId, 'batchId'),
    bytes(nullifier, 'nullifier'),
    canonicalTransactionBytes(message)
  );

function hashPair(left, right) {
  return H(DOMAIN.merkleNode, bytes(left, 'left Merkle node'), bytes(right, 'right Merkle node'));
}

export function padLeaves(leaves) {
  if (!Array.isArray(leaves) || !leaves.length) throw new Error('empty tree');
  if (leaves.some(leaf => !Buffer.isBuffer(leaf) || leaf.length !== 32)) {
    throw new TypeError('Merkle leaves must be 32-byte hashes');
  }
  const target = 2 ** expectedDepth(leaves.length);
  const padded = leaves.map(leaf => Buffer.from(leaf));
  while (padded.length < target) {
    padded.push(Buffer.from(EMPTY_LEAF));
  }
  return padded;
}

export function merkleRoot(leaves) {
  let level = padLeaves(leaves);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(hashPair(level[i], level[i + 1]));
    }
    level = next;
  }
  return level[0];
}

export function merkleProof(leaves, index) {
  if (!Array.isArray(leaves) || !leaves.length ||
      !Number.isInteger(index) || index < 0 || index >= leaves.length) {
    throw new Error('invalid index or empty tree');
  }
  let level = padLeaves(leaves);
  let i = index;
  const path = [];
  while (level.length > 1) {
    const sibling = i ^ 1;
    path.push({ side: (i & 1) === 0 ? 'R' : 'L', hash: Buffer.from(level[sibling]) });
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(hashPair(level[j], level[j + 1]));
    }
    i = Math.floor(i / 2);
    level = next;
  }
  return path;
}

export function verifyMerkle(leaf, path, root, noteCount, index) {
  if (!Buffer.isBuffer(leaf) || leaf.length !== 32 ||
      !Buffer.isBuffer(root) || root.length !== 32 || !Array.isArray(path)) return false;
  if (!Number.isInteger(noteCount) || noteCount < 1) return false;
  if (!Number.isInteger(index) || index < 0 || index >= noteCount) return false;

  const depth = expectedDepth(noteCount);
  if (path.length !== depth) return false;
  const highBits = depth < 32 ? (index >>> depth) : Math.floor(index / (2 ** depth));
  if (highBits !== 0) return false;

  let current = leaf;
  let curIndex = index;
  for (const step of path) {
    if (!step || !Buffer.isBuffer(step.hash) || step.hash.length !== 32) return false;
    const expectedSide = (curIndex & 1) === 0 ? 'R' : 'L';
    if (step.side !== expectedSide) return false;
    current = step.side === 'L' ? hashPair(step.hash, current) : hashPair(current, step.hash);
    curIndex = Math.floor(curIndex / 2);
  }
  return crypto.timingSafeEqual(current, root);
}

export function publicPoint(scalar) {
  if (!Buffer.isBuffer(scalar) || scalar.length !== 32) throw new TypeError('P-256 scalar must be exactly 32 bytes');
  const value = BigInt('0x' + scalar.toString('hex'));
  if (value <= 0n || value >= P256_ORDER) throw new RangeError('P-256 scalar is out of range');
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(scalar);
  return ecdh.getPublicKey(undefined, 'compressed');
}

export function randomScalar() {
  while (true) {
    const candidate = crypto.randomBytes(32);
    const value = BigInt('0x' + candidate.toString('hex'));
    if (value > 0n && value < P256_ORDER) return candidate;
  }
}

export function makeNote(noteId = crypto.randomBytes(16)) {
  const x = randomScalar(), zA = randomScalar(), zB = randomScalar(), r = randomScalar();
  return { noteId, x, zA, zB, r, X: publicPoint(x), ZA: publicPoint(zA), ZB: publicPoint(zB) };
}

export function buildInventory(count = 8, batchId = Buffer.from('batch-v1')) {
  if (!Number.isInteger(count) || count < 1) throw new Error('count must be a positive integer');
  const batchBytes = bytes(batchId, 'batchId');
  const notes = Array.from({ length: count }, (_, i) => makeNote(Buffer.from('note-' + i)));
  const leaves = notes.map(hashLeaf);
  return { batchId: batchBytes, notes, leaves, noteCount: leaves.length, root: merkleRoot(leaves) };
}

/*
 * Executable reference relation for the future SNARK; deliberately NOT a ZK proof.
 * It checks scalar-to-point ownership, committed note membership, batch-bound
 * nullifier derivation, and exact canonical transaction binding.
 */
export function relation({ note, batchId, path, root, noteCount, index, nullifier, txDigest, message }) {
  try {
    if (!note || !Buffer.isBuffer(note.x) || !Buffer.isBuffer(note.zA) ||
        !Buffer.isBuffer(note.zB) || !Buffer.isBuffer(note.r) ||
        !Buffer.isBuffer(note.noteId) || !Buffer.isBuffer(note.X) ||
        !Buffer.isBuffer(note.ZA) || !Buffer.isBuffer(note.ZB) || note.r.length !== 32) return false;

    const batchBytes = bytes(batchId, 'batchId');
    if (!publicPoint(note.x).equals(note.X) ||
        !publicPoint(note.zA).equals(note.ZA) ||
        !publicPoint(note.zB).equals(note.ZB)) return false;

    if (!verifyMerkle(hashLeaf(note), path, root, noteCount, index)) return false;
    if (!deriveNullifier({ ...note, batchId: batchBytes }).equals(nullifier)) return false;
    return Buffer.isBuffer(txDigest) && txDigest.length === 32 &&
      transactionDigest({ root, batchId: batchBytes, nullifier, message }).equals(txDigest);
  } catch {
    return false;
  }
}

export function buildPublicStatement({ root, batchId, nullifier, message }) {
  const batchBytes = bytes(batchId, 'batchId');
  return {
    root: root.toString('hex'),
    batchId: batchBytes.toString('hex'),
    nullifier: nullifier.toString('hex'),
    txDigest: transactionDigest({ root, batchId: batchBytes, nullifier, message }).toString('hex')
  };
}

export class NullifierSet {
  constructor() { this.used = new Set(); }
  consumeAtomically(nullifier, commit) {
    const key = nullifier.toString('hex');
    if (this.used.has(key)) return false;
    this.used.add(key);
    try { commit(); return true; }
    catch (e) { this.used.delete(key); throw e; }
  }
  has(nullifier) { return this.used.has(nullifier.toString('hex')); }
}
