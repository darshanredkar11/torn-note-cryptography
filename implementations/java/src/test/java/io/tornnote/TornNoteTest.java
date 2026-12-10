package io.tornnote;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

class TornNoteTest {
    @Test void bothBackends() throws Exception {
        for (String c : List.of("ed25519", "p256")) {
            var m = TornNote.keys(c);
            var ns = new ArrayList<TornNote.Note>();
            for (int i = 0; i < 8; i++) {
                ns.add(new TornNote.Note(("note-" + i).getBytes(StandardCharsets.UTF_8), TornNote.keys(c), TornNote.keys(c)));
            }
            var ls = new ArrayList<byte[]>();
            for (var n : ns) {
                ls.add(TornNote.leaf(n.id(), TornNote.pub(n.a().pair()), TornNote.pub(n.b().pair())));
            }
            var r = TornNote.root(ls);
            var n = ns.get(3);
            var pr = TornNote.proof(ls, 3);
            var a = TornNote.pub(n.a().pair());
            var b = TornNote.pub(n.b().pair());
            var s = TornNote.authorize(m, n.a(), n.b(), r, n.id(), a, b, "amount=42&currency=EUR", pr, ls.size(), 3);
            assertTrue(TornNote.verifyAuthorization(
                    m.pair().getPublic(), n.a().pair().getPublic(), n.b().pair().getPublic(),
                    r, n.id(), a, b, "amount=42&currency=EUR", pr, ls.size(), 3, s, false));
            assertFalse(TornNote.verifyAuthorization(
                    m.pair().getPublic(), n.a().pair().getPublic(), n.b().pair().getPublic(),
                    r, n.id(), a, b, "amount=43&currency=EUR", pr, ls.size(), 3, s, false));
            assertFalse(TornNote.verifyAuthorization(
                    m.pair().getPublic(), n.a().pair().getPublic(), n.b().pair().getPublic(),
                    r, n.id(), a, b, "amount=42&currency=EUR", pr, ls.size(), 3, s, true));
            assertFalse(TornNote.verifyAuthorization(
                    m.pair().getPublic(), n.a().pair().getPublic(), n.b().pair().getPublic(),
                    r, n.id(), a, b, "amount=42&currency=EUR", pr, ls.size(), 4, s, false));
        }
    }

    @Test void oddLeafEmptyPaddingAndStrictBounds() throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update((byte) 0x02);
        sha.update("TORN-NOTE/empty-leaf/v1".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(sha.digest(), TornNote.emptyLeaf());
        assertEquals(0, TornNote.expectedDepth(1));
        assertEquals(1, TornNote.expectedDepth(2));
        assertEquals(2, TornNote.expectedDepth(3));
        assertEquals(2, TornNote.expectedDepth(4));
        assertEquals(3, TornNote.expectedDepth(5));

        byte[] l0 = TornNote.leaf("n0".getBytes(StandardCharsets.UTF_8), "a0".getBytes(StandardCharsets.UTF_8), "b0".getBytes(StandardCharsets.UTF_8));
        byte[] l1 = TornNote.leaf("n1".getBytes(StandardCharsets.UTF_8), "a1".getBytes(StandardCharsets.UTF_8), "b1".getBytes(StandardCharsets.UTF_8));
        byte[] l2 = TornNote.leaf("n2".getBytes(StandardCharsets.UTF_8), "a2".getBytes(StandardCharsets.UTF_8), "b2".getBytes(StandardCharsets.UTF_8));

        byte[] root3 = TornNote.root(List.of(l0, l1, l2));
        byte[] manualRoot3 = TornNote.hashNode(TornNote.hashNode(l0, l1), TornNote.hashNode(l2, TornNote.emptyLeaf()));
        assertArrayEquals(manualRoot3, root3);
        assertFalse(Arrays.equals(root3, TornNote.root(List.of(l0, l1, l2, l2))));

        List<byte[]> proof2 = TornNote.proof(List.of(l0, l1, l2), 2);
        assertEquals(2, proof2.size());
        assertTrue(TornNote.verifyMerkle(l2, proof2, root3, 3, 2));

        // Reject padding slot, out-of-range noteCount, depth mismatch, and high-bit alias.
        List<byte[]> paddingProof = List.of(l2, TornNote.hashNode(l0, l1));
        assertFalse(TornNote.verifyMerkle(TornNote.emptyLeaf(), paddingProof, root3, 3, 3));
        assertFalse(TornNote.verifyMerkle(l2, proof2, root3, 2, 2));
        assertFalse(TornNote.verifyMerkle(l2, proof2, root3, 0, 2));
        assertFalse(TornNote.verifyMerkle(l2, proof2.subList(0, 1), root3, 3, 2));
        assertFalse(TornNote.verifyMerkle(root3, List.of(), root3, 3, 0));
        assertFalse(TornNote.verifyMerkle(l2, proof2, root3, 3, 2 | (1 << 2)));
        assertTrue(TornNote.verifyMerkle(l0, List.of(), l0, 1, 0));
    }

    @Test void lengthPrefixedHashingInjectiveAndLegacyGated() throws Exception {
        byte[] ab = "ab".getBytes(StandardCharsets.UTF_8);
        byte[] c = "c".getBytes(StandardCharsets.UTF_8);
        byte[] d = "d".getBytes(StandardCharsets.UTF_8);
        byte[] a = "a".getBytes(StandardCharsets.UTF_8);
        byte[] bc = "bc".getBytes(StandardCharsets.UTF_8);
        assertFalse(Arrays.equals(TornNote.leaf(ab, c, d), TornNote.leaf(a, bc, d)));

        byte[] r = new byte[32];
        Arrays.fill(r, (byte) 0x11);
        assertFalse(Arrays.equals(TornNote.digest(r, ab, c, d, "tx"), TornNote.digest(r, a, bc, d, "tx")));

        assertThrows(IllegalStateException.class, () -> TornNote.leaf(a, c, d, false));
        assertThrows(IllegalStateException.class, () -> TornNote.digest(r, a, c, d, "tx", false));
    }

    @Test void matchesCrossLanguageV1GoldenVector() throws Exception {
        Path goldenPath = Stream.of(
                        Path.of("../vectors/v1_golden.json"),
                        Path.of("vectors/v1_golden.json"),
                        Path.of("../../vectors/v1_golden.json"),
                        Path.of("../../../vectors/v1_golden.json"))
                .filter(Files::exists)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("vectors/v1_golden.json not found"));
        String json = Files.readString(goldenPath, StandardCharsets.UTF_8);

        assertArrayEquals(HexFormat.of().parseHex(extractString(json, "emptyLeafHex")), TornNote.emptyLeaf());

        // Restrict parsing to the "core": { ... } object so keys don't collide with walletV1/zkReference.
        int coreStart = json.indexOf("\"core\": {");
        int walletStart = json.indexOf("\"walletV1\": {");
        String core = json.substring(coreStart, walletStart);

        int noteCount = extractInt(core, "noteCount");
        int expectedDepth = extractInt(core, "expectedDepth");
        int selectedIndex = extractInt(core, "selectedIndex");
        assertEquals(expectedDepth, TornNote.expectedDepth(noteCount));

        KeyFactory kf = KeyFactory.getInstance("Ed25519");
        PublicKey masterPub = kf.generatePublic(new X509EncodedKeySpec(
                HexFormat.of().parseHex(extractString(core, "spkiHex"))));
        PrivateKey masterPriv = kf.generatePrivate(new PKCS8EncodedKeySpec(
                HexFormat.of().parseHex(extractString(core, "pkcs8Hex"))));

        List<String> noteIds = extractAllStrings(core, "noteIdHex");
        List<String> aSpkis = extractAllStrings(core, "aSpkiHex");
        List<String> aPkcs8s = extractAllStrings(core, "aPkcs8Hex");
        List<String> bSpkis = extractAllStrings(core, "bSpkiHex");
        List<String> bPkcs8s = extractAllStrings(core, "bPkcs8Hex");
        List<String> leafHexes = extractAllStrings(core, "leafHex");
        assertEquals(noteCount, noteIds.size());

        List<byte[]> leaves = new ArrayList<>();
        for (int i = 0; i < noteCount; i++) {
            byte[] computedLeaf = TornNote.leaf(
                    HexFormat.of().parseHex(noteIds.get(i)),
                    HexFormat.of().parseHex(aSpkis.get(i)),
                    HexFormat.of().parseHex(bSpkis.get(i)));
            assertArrayEquals(HexFormat.of().parseHex(leafHexes.get(i)), computedLeaf);
            leaves.add(computedLeaf);
        }

        byte[] root = TornNote.root(leaves);
        assertArrayEquals(HexFormat.of().parseHex(extractString(core, "rootHex")), root);

        List<byte[]> proof = TornNote.proof(leaves, selectedIndex);
        List<String> expectedProofHashes = extractAllStrings(core, "hashHex");
        assertEquals(expectedProofHashes.size(), proof.size());
        for (int i = 0; i < proof.size(); i++) {
            assertArrayEquals(HexFormat.of().parseHex(expectedProofHashes.get(i)), proof.get(i));
        }

        byte[] selNoteId = HexFormat.of().parseHex(noteIds.get(selectedIndex));
        byte[] selPubABytes = HexFormat.of().parseHex(aSpkis.get(selectedIndex));
        byte[] selPubBBytes = HexFormat.of().parseHex(bSpkis.get(selectedIndex));
        PublicKey selPubA = kf.generatePublic(new X509EncodedKeySpec(selPubABytes));
        PrivateKey selPrivA = kf.generatePrivate(new PKCS8EncodedKeySpec(HexFormat.of().parseHex(aPkcs8s.get(selectedIndex))));
        PublicKey selPubB = kf.generatePublic(new X509EncodedKeySpec(selPubBBytes));
        PrivateKey selPrivB = kf.generatePrivate(new PKCS8EncodedKeySpec(HexFormat.of().parseHex(bPkcs8s.get(selectedIndex))));

        String txUtf8 = extractString(core, "transactionUtf8");
        byte[] digest = TornNote.digest(root, selNoteId, selPubABytes, selPubBBytes, txUtf8);
        assertArrayEquals(HexFormat.of().parseHex(extractString(core, "txDigestHex")), digest);

        var sigs = TornNote.authorize(
                new TornNote.Keys(new KeyPair(masterPub, masterPriv), "ed25519"),
                new TornNote.Keys(new KeyPair(selPubA, selPrivA), "ed25519"),
                new TornNote.Keys(new KeyPair(selPubB, selPrivB), "ed25519"),
                root, selNoteId, selPubABytes, selPubBBytes, txUtf8, proof, noteCount, selectedIndex);
        assertArrayEquals(HexFormat.of().parseHex(extractString(core, "masterHex")), sigs.master());
        assertArrayEquals(HexFormat.of().parseHex(extractString(core, "aHex")), sigs.a());
        assertArrayEquals(HexFormat.of().parseHex(extractString(core, "bHex")), sigs.b());

        assertTrue(TornNote.verifyAuthorization(
                masterPub, selPubA, selPubB, root, selNoteId, selPubABytes, selPubBBytes,
                txUtf8, proof, noteCount, selectedIndex, sigs, false));
    }

    private static String extractString(String json, String key) {
        List<String> all = extractAllStrings(json, key);
        assertFalse(all.isEmpty(), "Missing JSON string key: " + key);
        return all.get(0);
    }

    private static List<String> extractAllStrings(String json, String key) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\":\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
        Matcher m = p.matcher(json);
        List<String> out = new ArrayList<>();
        while (m.find()) {
            out.add(m.group(1).replace("\\\"", "\"").replace("\\\\", "\\"));
        }
        return out;
    }

    private static int extractInt(String json, String key) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\":\\s*(\\d+)");
        Matcher m = p.matcher(json);
        assertTrue(m.find(), "Missing JSON int key: " + key);
        return Integer.parseInt(m.group(1));
    }
}
