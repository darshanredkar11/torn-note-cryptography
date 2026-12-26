package io.tornnote.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.tornnote.TornNote;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class TransactionBindingV1Test {
    private static final Instant ISSUED_AT = Instant.parse("2026-11-19T00:00:00Z");
    private static final Instant EXPIRES_AT = Instant.parse("2026-11-19T00:02:00Z");
    private static final java.time.Clock TEST_CLOCK =
            java.time.Clock.fixed(Instant.parse("2026-11-19T00:01:00Z"), java.time.ZoneOffset.UTC);

    private static byte[] nonce() {
        byte[] value = new byte[32];
        new SecureRandom().nextBytes(value);
        return value;
    }

    private static TransactionEnvelopeV1 transaction(Map<String, String> payload) {
        return new TransactionEnvelopeV1("txn-001", "tenant-001", "subject-001", "finance-approval",
                "CHANGE_SUPPLIER_BANK_ACCOUNT", "supplier-001", "resource-v7", "policy-v3",
                payload, nonce(), ISSUED_AT, EXPIRES_AT);
    }

    @Test
    void payloadInsertionOrderDoesNotChangeCanonicalDigest() {
        Map<String, String> first = new LinkedHashMap<>();
        first.put("amount_minor", "850000");
        first.put("currency", "INR");
        first.put("beneficiary_account", "XX-4821");
        Map<String, String> second = new LinkedHashMap<>();
        second.put("beneficiary_account", "XX-4821");
        second.put("currency", "INR");
        second.put("amount_minor", "850000");
        byte[] fixedNonce = nonce();

        var a = new TransactionEnvelopeV1("txn-001", "tenant-001", "subject-001", "finance-approval",
                "CHANGE_SUPPLIER_BANK_ACCOUNT", "supplier-001", "resource-v7", "policy-v3",
                first, fixedNonce, ISSUED_AT, EXPIRES_AT);
        var b = new TransactionEnvelopeV1("txn-001", "tenant-001", "subject-001", "finance-approval",
                "CHANGE_SUPPLIER_BANK_ACCOUNT", "supplier-001", "resource-v7", "policy-v3",
                second, fixedNonce, ISSUED_AT, EXPIRES_AT);

        assertArrayEquals(a.canonicalBytes(), b.canonicalBytes());
        assertArrayEquals(a.digest(), b.digest());
    }

    @Test
    void idempotencyKeyIsTenantScopedAndStableForTransactionRetries() {
        var first = new TransactionEnvelopeV1("same-id", "tenant-a", "subject", "audience",
                "UPDATE", "target", "resource-v1", "policy-v1",
                Map.of("value", "one"), nonce(), ISSUED_AT, EXPIRES_AT);
        var retry = new TransactionEnvelopeV1("same-id", "tenant-a", "subject", "audience",
                "UPDATE", "target", "resource-v1", "policy-v1",
                Map.of("value", "two"), nonce(), ISSUED_AT, EXPIRES_AT);
        var otherTenant = new TransactionEnvelopeV1("same-id", "tenant-b", "subject", "audience",
                "UPDATE", "target", "resource-v1", "policy-v1",
                Map.of("value", "one"), nonce(), ISSUED_AT, EXPIRES_AT);

        assertEquals(first.idempotencyKey(), retry.idempotencyKey());
        assertNotEquals(first.idempotencyKey(), otherTenant.idempotencyKey());
    }

    @Test
    void transactionDigestChangesWhenApprovedPayloadChanges() {
        var original = transaction(Map.of("amount_minor", "850000", "currency", "INR"));
        var changed = new TransactionEnvelopeV1(original.transactionId(), original.tenantId(),
                original.subjectId(), original.audience(), original.actionType(), original.targetId(),
                original.resourceVersion(), original.policyVersion(),
                Map.of("amount_minor", "850001", "currency", "INR"),
                original.nonce(), original.issuedAt(), original.expiresAt());

        assertFalse(java.security.MessageDigest.isEqual(original.digest(), changed.digest()));
        assertThrows(IllegalArgumentException.class, () -> new TransactionEnvelopeV1(
                "txn", "tenant", "subject", "audience", "action", "target", "v1", "p1",
                Map.of("Amount", "1"), nonce(), ISSUED_AT, EXPIRES_AT));
    }

    @Test
    void signaturesAreBoundToTheExactTransactionAndNote() throws Exception {
        NoteInventoryIssuer issuer = NoteInventoryIssuer.create();
        var inventory = issuer.issue("finance-inventory-2026-11", 4);
        var walletNote = inventory.walletCredentials().get(1);
        var identity = TornNote.keys("ed25519");
        var verifier = new AuthorizationVerifier(issuer.issuerPublicKey(),
                new AuthorizationVerifier.InMemorySpendStore(), TEST_CLOCK);
        var approved = transaction(Map.of("amount_minor", "850000", "currency", "INR",
                "beneficiary_account", "XX-4821"));
        var envelope = new NoteAuthorizationEnvelopeV1(approved, inventory.manifest(),
                walletNote.publicNote(), identity.pair().getPublic());
        var signatures = walletNote.authorizeBound(identity, inventory.manifest(), envelope);

        assertTrue(verifier.verifyBound(inventory.manifest(), walletNote.publicNote(),
                identity.pair().getPublic(), approved, envelope, signatures).accepted());

        var altered = new TransactionEnvelopeV1(approved.transactionId(), approved.tenantId(),
                approved.subjectId(), approved.audience(), approved.actionType(), approved.targetId(),
                approved.resourceVersion(), approved.policyVersion(),
                Map.of("amount_minor", "850001", "currency", "INR", "beneficiary_account", "XX-4821"),
                approved.nonce(), approved.issuedAt(), approved.expiresAt());
        var alteredEnvelope = new NoteAuthorizationEnvelopeV1(altered, inventory.manifest(),
                walletNote.publicNote(), identity.pair().getPublic());
        var spliced = verifier.verifyBound(inventory.manifest(), walletNote.publicNote(),
                identity.pair().getPublic(), altered, alteredEnvelope, signatures);
        assertFalse(spliced.accepted());
        assertEquals("note-authorization-signature-invalid", spliced.reason());

        var accepted = verifier.verifyBoundAndConsume(inventory.manifest(), walletNote.publicNote(),
                identity.pair().getPublic(), approved, envelope, signatures);
        assertTrue(accepted.accepted(), accepted.reason());
        var replay = verifier.verifyBoundAndConsume(inventory.manifest(), walletNote.publicNote(),
                identity.pair().getPublic(), approved, envelope, signatures);
        assertFalse(replay.accepted());
        assertEquals("note-already-spent", replay.reason());
    }

    @Test
    void oneNoteIsSpentOnceWhicheverTenantOrProfileUsesIt() throws Exception {
        var issuer = NoteInventoryIssuer.create();
        var issued = issuer.issue("inventory-shared", 1);
        var credential = issued.walletCredentials().get(0);
        var identity = TornNote.keys("ed25519");
        var verifier = new AuthorizationVerifier(issuer.issuerPublicKey(),
                new AuthorizationVerifier.InMemorySpendStore(), TEST_CLOCK);

        int accepted = 0;
        for (String tenant : List.of("tenant-a", "tenant-b")) {
            var tx = new TransactionEnvelopeV1("txn-" + tenant, tenant, "subject-001", "finance-approval",
                    "CHANGE_SUPPLIER_BANK_ACCOUNT", "supplier-001", "resource-v7", "policy-v3",
                    Map.of("amount_minor", "850000"), nonce(), ISSUED_AT, EXPIRES_AT);
            var envelope = new NoteAuthorizationEnvelopeV1(tx, issued.manifest(), credential.publicNote(),
                    identity.pair().getPublic());
            var signatures = credential.authorizeBound(identity, issued.manifest(), envelope);
            if (verifier.verifyBoundAndConsume(issued.manifest(), credential.publicNote(),
                    identity.pair().getPublic(), tx, envelope, signatures).accepted()) accepted++;
        }
        var legacy = credential.authorize(identity, issued.manifest(), "legacy-transaction");
        if (verifier.verifyAndConsume(issued.manifest(), credential.publicNote(),
                identity.pair().getPublic(), "legacy-transaction", legacy).accepted()) accepted++;

        assertEquals(1, accepted, "a note must be spendable once, on (inventory_id, note_id) alone");
    }

    @Test
    void sameTransactionCannotBeSplicedWithAnotherNote() throws Exception {
        NoteInventoryIssuer issuer = NoteInventoryIssuer.create();
        var inventory = issuer.issue("same-transaction-different-note", 2);
        var noteA = inventory.walletCredentials().get(0);
        var noteB = inventory.walletCredentials().get(1);
        var identity = TornNote.keys("ed25519");
        var tx = transaction(Map.of("amount_minor", "2500", "currency", "INR"));
        var envelopeA = new NoteAuthorizationEnvelopeV1(tx, inventory.manifest(),
                noteA.publicNote(), identity.pair().getPublic());
        var signaturesA = noteA.authorizeBound(identity, inventory.manifest(), envelopeA);
        var envelopeB = new NoteAuthorizationEnvelopeV1(tx, inventory.manifest(),
                noteB.publicNote(), identity.pair().getPublic());
        var verifier = new AuthorizationVerifier(issuer.issuerPublicKey(),
                new AuthorizationVerifier.InMemorySpendStore(), TEST_CLOCK);

        var spliced = verifier.verifyBound(inventory.manifest(), noteB.publicNote(),
                identity.pair().getPublic(), tx, envelopeB, signaturesA);
        assertFalse(spliced.accepted());
        assertEquals("note-authorization-signature-invalid", spliced.reason());
    }

    @Test
    void legacySignaturesCannotBeReplayedAsV1BoundSignatures() throws Exception {
        NoteInventoryIssuer issuer = NoteInventoryIssuer.create();
        var inventory = issuer.issue("protocol-separation", 1);
        var walletNote = inventory.walletCredentials().get(0);
        var identity = TornNote.keys("ed25519");
        var tx = transaction(Map.of("amount_minor", "42"));
        var envelope = new NoteAuthorizationEnvelopeV1(tx, inventory.manifest(),
                walletNote.publicNote(), identity.pair().getPublic());
        var legacy = walletNote.authorize(identity, inventory.manifest(), "legacy-transaction");
        var verifier = new AuthorizationVerifier(issuer.issuerPublicKey(),
                new AuthorizationVerifier.InMemorySpendStore(), TEST_CLOCK);

        var result = verifier.verifyBound(inventory.manifest(), walletNote.publicNote(),
                identity.pair().getPublic(), tx, envelope, legacy);
        assertFalse(result.accepted());
        assertEquals("note-authorization-signature-invalid", result.reason());
    }

    @Test
    void matchesCrossLanguageV1GoldenVectorWalletEnvelope() throws Exception {
        Path goldenPath = Stream.of(
                        Path.of("../../../vectors/v1_golden.json"),
                        Path.of("../../vectors/v1_golden.json"),
                        Path.of("../vectors/v1_golden.json"),
                        Path.of("vectors/v1_golden.json"))
                .filter(Files::exists)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("vectors/v1_golden.json not found"));
        JsonNode golden = new ObjectMapper().readTree(Files.readString(goldenPath, StandardCharsets.UTF_8));
        JsonNode core = golden.get("core");
        JsonNode wallet = golden.get("walletV1");

        HexFormat hex = HexFormat.of();
        int noteCount = core.get("noteCount").asInt();
        int selectedIndex = core.get("selectedIndex").asInt();
        JsonNode selNote = core.get("notes").get(selectedIndex);

        KeyFactory kf = KeyFactory.getInstance("Ed25519");
        PublicKey masterPub = kf.generatePublic(new X509EncodedKeySpec(hex.parseHex(core.get("master").get("spkiHex").asText())));
        PrivateKey masterPriv = kf.generatePrivate(new PKCS8EncodedKeySpec(hex.parseHex(core.get("master").get("pkcs8Hex").asText())));
        PublicKey pubA = kf.generatePublic(new X509EncodedKeySpec(hex.parseHex(selNote.get("aSpkiHex").asText())));
        PrivateKey privA = kf.generatePrivate(new PKCS8EncodedKeySpec(hex.parseHex(selNote.get("aPkcs8Hex").asText())));
        PublicKey pubB = kf.generatePublic(new X509EncodedKeySpec(hex.parseHex(selNote.get("bSpkiHex").asText())));
        PrivateKey privB = kf.generatePrivate(new PKCS8EncodedKeySpec(hex.parseHex(selNote.get("bPkcs8Hex").asText())));

        List<byte[]> leaves = new ArrayList<>();
        for (JsonNode n : core.get("notes")) {
            leaves.add(TornNote.leaf(
                    hex.parseHex(n.get("noteIdHex").asText()),
                    hex.parseHex(n.get("aSpkiHex").asText()),
                    hex.parseHex(n.get("bSpkiHex").asText())));
        }
        byte[] root = TornNote.root(leaves);
        List<byte[]> proof = TornNote.proof(leaves, selectedIndex);

        Map<String, String> payloadFields = new LinkedHashMap<>();
        wallet.get("payloadFields").fields().forEachRemaining(e -> payloadFields.put(e.getKey(), e.getValue().asText()));
        TransactionEnvelopeV1 txEnv = new TransactionEnvelopeV1(
                wallet.get("transactionId").asText(),
                wallet.get("tenantId").asText(),
                wallet.get("subjectId").asText(),
                wallet.get("audience").asText(),
                wallet.get("actionType").asText(),
                wallet.get("targetId").asText(),
                wallet.get("resourceVersion").asText(),
                wallet.get("policyVersion").asText(),
                payloadFields,
                hex.parseHex(wallet.get("nonceHex").asText()),
                Instant.parse(wallet.get("issuedAt").asText()),
                Instant.parse(wallet.get("expiresAt").asText()));

        assertArrayEquals(hex.parseHex(wallet.get("transactionCanonicalHex").asText()), txEnv.canonicalBytes());
        assertArrayEquals(hex.parseHex(wallet.get("transactionDigestHex").asText()), txEnv.digest());
        assertEquals(wallet.get("idempotencyKey").asText(), txEnv.idempotencyKey());

        var manifest = new InventoryManifest(
                wallet.get("inventoryId").asText(), noteCount, root, new byte[]{1});
        var publicNote = new NoteInventoryIssuer.PublicNote(
                wallet.get("inventoryId").asText(),
                hex.parseHex(selNote.get("noteIdHex").asText()),
                pubA, pubB, proof, selectedIndex);
        var noteEnv = new NoteAuthorizationEnvelopeV1(txEnv, manifest, publicNote, masterPub);

        assertArrayEquals(hex.parseHex(wallet.get("noteAuthorizationCanonicalHex").asText()), noteEnv.canonicalBytes());
        assertArrayEquals(hex.parseHex(wallet.get("noteAuthorizationDigestHex").asText()), noteEnv.digest());

        byte[] boundDigest = TornNote.boundAuthorizationDigest(
                root, publicNote.noteId(), publicNote.publicA(), publicNote.publicB(), noteEnv.digest());
        assertArrayEquals(hex.parseHex(wallet.get("boundAuthorizationDigestHex").asText()), boundDigest);

        var sigs = TornNote.authorizeBound(
                new TornNote.Keys(new KeyPair(masterPub, masterPriv), "ed25519"),
                new TornNote.Keys(new KeyPair(pubA, privA), "ed25519"),
                new TornNote.Keys(new KeyPair(pubB, privB), "ed25519"),
                root, publicNote.noteId(), publicNote.publicA(), publicNote.publicB(),
                noteEnv.digest(), proof, noteCount, selectedIndex);
        assertArrayEquals(hex.parseHex(wallet.get("boundSignatures").get("masterHex").asText()), sigs.master());
        assertArrayEquals(hex.parseHex(wallet.get("boundSignatures").get("aHex").asText()), sigs.a());
        assertArrayEquals(hex.parseHex(wallet.get("boundSignatures").get("bHex").asText()), sigs.b());
        assertTrue(TornNote.verifyBoundAuthorization(
                masterPub, pubA, pubB, root, publicNote.noteId(), publicNote.publicA(), publicNote.publicB(),
                noteEnv.digest(), proof, noteCount, selectedIndex, sigs, false));
    }
}
