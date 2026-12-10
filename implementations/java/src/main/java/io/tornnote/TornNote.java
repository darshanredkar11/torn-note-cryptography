package io.tornnote;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

public final class TornNote {
    private TornNote() {}

    static final byte[] L = "TORN-NOTE/leaf/v1".getBytes(StandardCharsets.UTF_8);
    static final byte[] T = "TORN-NOTE/tx/v1".getBytes(StandardCharsets.UTF_8);
    static final byte[] EMPTY_LEAF_DOMAIN = "TORN-NOTE/empty-leaf/v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] BOUND_AUTHORIZATION_DOMAIN =
            "TORN-NOTE/bound-authorization/v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte TAG_LEAF = 0x00;
    private static final byte TAG_NODE = 0x01;
    private static final byte TAG_EMPTY_LEAF = 0x02;
    private static final byte[] EMPTY_LEAF_BYTES = computeEmptyLeaf();

    public record Keys(KeyPair pair, String algorithm) {}
    public record Note(byte[] id, Keys a, Keys b) {}
    public record SignatureSet(byte[] master, byte[] a, byte[] b) {}

    private static byte[] computeEmptyLeaf() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(TAG_EMPTY_LEAF);
            digest.update(EMPTY_LEAF_DOMAIN);
            return digest.digest();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("sha256-unavailable", impossible);
        }
    }

    public static byte[] emptyLeaf() {
        return EMPTY_LEAF_BYTES.clone();
    }

    public static int expectedDepth(int noteCount) {
        if (noteCount < 1) throw new IllegalArgumentException("note-count-must-be-at-least-1");
        int depth = 0;
        long capacity = 1;
        while (capacity < noteCount) {
            capacity <<= 1;
            depth++;
        }
        return depth;
    }

    public static Keys keys(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator;
        if (curve.equals("ed25519")) generator = KeyPairGenerator.getInstance("Ed25519");
        else if (curve.equals("p256")) {
            generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
        } else throw new IllegalArgumentException("unsupported-key-algorithm");
        return new Keys(generator.generateKeyPair(), curve);
    }

    static byte[] h(byte[]... values) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (byte[] value : values) digest.update(value);
        return digest.digest();
    }

    public static byte[] hashNode(byte[] left, byte[] right) throws GeneralSecurityException {
        if (left == null || left.length != 32 || right == null || right.length != 32) {
            throw new IllegalArgumentException("merkle-node-children-must-be-32-bytes");
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(TAG_NODE);
        digest.update(left);
        digest.update(right);
        return digest.digest();
    }

    private static byte[] encodeAndHashTuple(Byte tag, byte[]... parts) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        if (tag != null) digest.update(tag);
        for (byte[] part : parts) {
            if (part == null) throw new IllegalArgumentException("tuple-element-required");
            updateLengthPrefixed(digest, part);
        }
        return digest.digest();
    }

    public static byte[] pub(KeyPair pair) { return pair.getPublic().getEncoded(); }

    public static byte[] leaf(byte[] id, byte[] a, byte[] b) throws GeneralSecurityException {
        return encodeAndHashTuple(TAG_LEAF, L, id, a, b);
    }

    public static byte[] leaf(byte[] id, byte[] a, byte[] b, boolean allowLegacyRawConcat)
            throws GeneralSecurityException {
        if (!allowLegacyRawConcat) {
            throw new IllegalStateException("legacy-raw-concat-disabled");
        }
        return h(L, id, a, b);
    }

    public static List<byte[]> padLeaves(List<byte[]> leaves) {
        if (leaves == null || leaves.isEmpty()) throw new IllegalArgumentException("empty-merkle-tree");
        int depth = expectedDepth(leaves.size());
        if (depth > 30) throw new IllegalArgumentException("merkle-tree-too-large");
        int targetSize = 1 << depth;
        List<byte[]> padded = new ArrayList<>(targetSize);
        for (byte[] item : leaves) {
            if (item == null || item.length != 32) {
                throw new IllegalArgumentException("merkle-leaf-must-be-32-bytes");
            }
            padded.add(item.clone());
        }
        while (padded.size() < targetSize) {
            padded.add(emptyLeaf());
        }
        return padded;
    }

    public static byte[] root(List<byte[]> leaves) throws GeneralSecurityException {
        List<byte[]> level = padLeaves(leaves);
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>(level.size() / 2);
            for (int i = 0; i < level.size(); i += 2) {
                next.add(hashNode(level.get(i), level.get(i + 1)));
            }
            level = next;
        }
        return level.get(0);
    }

    public static List<byte[]> proof(List<byte[]> leaves, int index) throws GeneralSecurityException {
        if (leaves == null || leaves.isEmpty()) throw new IllegalArgumentException("empty-merkle-tree");
        if (index < 0 || index >= leaves.size()) throw new IllegalArgumentException("merkle-index-out-of-range");
        List<byte[]> level = padLeaves(leaves);
        List<byte[]> proof = new ArrayList<>(expectedDepth(leaves.size()));
        int curIndex = index;
        while (level.size() > 1) {
            int sibling = curIndex ^ 1;
            proof.add(level.get(sibling).clone());
            List<byte[]> next = new ArrayList<>(level.size() / 2);
            for (int i = 0; i < level.size(); i += 2) {
                next.add(hashNode(level.get(i), level.get(i + 1)));
            }
            curIndex /= 2;
            level = next;
        }
        return proof;
    }

    public static boolean verifyMerkle(byte[] value, List<byte[]> proof, byte[] root, int noteCount, int index)
            throws GeneralSecurityException {
        if (value == null || value.length != 32 || proof == null || root == null || root.length != 32) {
            return false;
        }
        if (noteCount < 1 || index < 0 || index >= noteCount) return false;
        int depth = expectedDepth(noteCount);
        if (proof.size() != depth) return false;
        if (depth < Integer.SIZE && (index >>> depth) != 0) return false;

        byte[] current = value;
        int curIndex = index;
        for (byte[] sibling : proof) {
            if (sibling == null || sibling.length != 32) return false;
            current = (curIndex & 1) == 0 ? hashNode(current, sibling) : hashNode(sibling, current);
            curIndex >>>= 1;
        }
        return MessageDigest.isEqual(current, root);
    }

    public static byte[] digest(byte[] root, byte[] id, byte[] a, byte[] b, String transaction)
            throws GeneralSecurityException {
        if (transaction == null) throw new IllegalArgumentException("transaction-required");
        return encodeAndHashTuple(null, T, root, id, a, b, transaction.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] digest(
            byte[] root, byte[] id, byte[] a, byte[] b, String transaction, boolean allowLegacyRawConcat)
            throws GeneralSecurityException {
        if (!allowLegacyRawConcat) {
            throw new IllegalStateException("legacy-raw-concat-disabled");
        }
        return h(T, root, id, a, b, transaction.getBytes(StandardCharsets.UTF_8));
    }

    private static void updateLengthPrefixed(MessageDigest digest, byte[] value) {
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
        digest.update(value);
    }

    /**
     * V1 authorization digest. It is deliberately domain-separated from the legacy
     * transaction-signature profile and length-prefixes every variable-size field.
     */
    public static byte[] boundAuthorizationDigest(
            byte[] root, byte[] id, byte[] publicA, byte[] publicB, byte[] noteAuthorizationDigest)
            throws GeneralSecurityException {
        if (root == null || root.length != 32) throw new IllegalArgumentException("root-must-be-32-bytes");
        if (id == null || id.length == 0) throw new IllegalArgumentException("note-id-required");
        if (publicA == null || publicA.length == 0) throw new IllegalArgumentException("factor-a-key-required");
        if (publicB == null || publicB.length == 0) throw new IllegalArgumentException("factor-b-key-required");
        if (noteAuthorizationDigest == null || noteAuthorizationDigest.length != 32)
            throw new IllegalArgumentException("note-authorization-digest-must-be-32-bytes");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(BOUND_AUTHORIZATION_DOMAIN);
        updateLengthPrefixed(digest, root);
        updateLengthPrefixed(digest, id);
        updateLengthPrefixed(digest, publicA);
        updateLengthPrefixed(digest, publicB);
        updateLengthPrefixed(digest, noteAuthorizationDigest);
        return digest.digest();
    }

    public static SignatureSet authorizeBound(
            Keys master, Keys a, Keys b, byte[] root, byte[] id, byte[] publicA, byte[] publicB,
            byte[] noteAuthorizationDigest, List<byte[]> proof, int noteCount, int index)
            throws GeneralSecurityException {
        if (master == null || a == null || b == null) throw new IllegalArgumentException("all-three-keys-required");
        if (!verifyMerkle(leaf(id, publicA, publicB), proof, root, noteCount, index))
            throw new SecurityException("note-not-in-inventory");
        byte[] digest = boundAuthorizationDigest(root, id, publicA, publicB, noteAuthorizationDigest);
        return new SignatureSet(sign(master.pair().getPrivate(), digest),
                sign(a.pair().getPrivate(), digest), sign(b.pair().getPrivate(), digest));
    }

    public static boolean verifyBoundAuthorization(
            PublicKey master, PublicKey a, PublicKey b, byte[] root, byte[] id,
            byte[] publicA, byte[] publicB, byte[] noteAuthorizationDigest,
            List<byte[]> proof, int noteCount, int index, SignatureSet signatures, boolean spent)
            throws GeneralSecurityException {
        if (spent || master == null || a == null || b == null || signatures == null
                || signatures.master() == null || signatures.a() == null || signatures.b() == null)
            return false;
        if (!verifyMerkle(leaf(id, publicA, publicB), proof, root, noteCount, index)) return false;
        byte[] digest = boundAuthorizationDigest(root, id, publicA, publicB, noteAuthorizationDigest);
        return verify(master, digest, signatures.master())
                && verify(a, digest, signatures.a())
                && verify(b, digest, signatures.b());
    }

    static byte[] sign(PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature signer = signatureFor(key);
        signer.initSign(key);
        signer.update(data);
        return signer.sign();
    }

    static boolean verify(PublicKey key, byte[] data, byte[] signature) throws GeneralSecurityException {
        Signature verifier = signatureFor(key);
        verifier.initVerify(key);
        verifier.update(data);
        return verifier.verify(signature);
    }

    private static Signature signatureFor(Key key) throws GeneralSecurityException {
        String algorithm = key.getAlgorithm();
        return algorithm.equalsIgnoreCase("EdDSA") || algorithm.equalsIgnoreCase("Ed25519")
                ? Signature.getInstance("Ed25519") : Signature.getInstance("SHA256withECDSA");
    }

    public static SignatureSet authorize(
            Keys master, Keys a, Keys b, byte[] root, byte[] id, byte[] publicA, byte[] publicB,
            String transaction, List<byte[]> proof, int noteCount, int index)
            throws GeneralSecurityException {
        return authorizeAvailable(master, a, b, root, id, publicA, publicB,
                transaction, proof, noteCount, index, true, true, true);
    }

    public static SignatureSet authorizeAvailable(
            Keys master, Keys a, Keys b, byte[] root, byte[] id, byte[] publicA, byte[] publicB,
            String transaction, List<byte[]> proof, int noteCount, int index,
            boolean useMaster, boolean useA, boolean useB) throws GeneralSecurityException {
        if (!verifyMerkle(leaf(id, publicA, publicB), proof, root, noteCount, index))
            throw new SecurityException("note-not-in-inventory");
        byte[] digest = digest(root, id, publicA, publicB, transaction);
        return new SignatureSet(useMaster ? sign(master.pair().getPrivate(), digest) : null,
                useA ? sign(a.pair().getPrivate(), digest) : null,
                useB ? sign(b.pair().getPrivate(), digest) : null);
    }

    public static boolean verifyAuthorization(
            PublicKey master, PublicKey a, PublicKey b, byte[] root, byte[] id,
            byte[] publicA, byte[] publicB, String transaction, List<byte[]> proof,
            int noteCount, int index, SignatureSet signatures, boolean spent)
            throws GeneralSecurityException {
        if (spent || signatures == null || signatures.master() == null
                || signatures.a() == null || signatures.b() == null
                || !verifyMerkle(leaf(id, publicA, publicB), proof, root, noteCount, index)) return false;
        byte[] digest = digest(root, id, publicA, publicB, transaction);
        return verify(master, digest, signatures.master())
                && verify(a, digest, signatures.a()) && verify(b, digest, signatures.b());
    }
}
