package io.tornnote.sdk;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * Java 22+ Foreign Function & Memory (FFM) + HTTP client binding the canonical
 * Rust `torn_note_sdk_core` library and calling `torn-note-server` endpoints.
 */
public final class TornNoteClient {
    private static final long MAX_FFI_INPUT_BYTES = 1_048_576L;
    private static final Pattern BASE64URL_TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,2048}$");
    private static final Pattern TENANT_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");

    private static final StructLayout TORN_BUFFER_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("ptr"),
            ValueLayout.JAVA_LONG.withName("len"),
            ValueLayout.JAVA_LONG.withName("cap"),
            ValueLayout.JAVA_INT.withName("status"),
            MemoryLayout.paddingLayout(4)
    );

    private final MethodHandle enrollFn;
    private final MethodHandle advanceFn;
    private final MethodHandle mintFn;
    private final MethodHandle freeFn;
    private final HttpClient httpClient;
    private final String serverBaseUrl;
    private final String rpIntrospectSecret;

    public TornNoteClient(Path nativeLibPath, String serverBaseUrl, String rpIntrospectSecret) {
        SymbolLookup lookup = SymbolLookup.libraryLookup(nativeLibPath, Arena.global());
        Linker linker = Linker.nativeLinker();
        this.enrollFn = linker.downcallHandle(
                lookup.find("torn_note_sdk_enroll_device").orElseThrow(),
                FunctionDescriptor.of(
                        TORN_BUFFER_LAYOUT,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_BYTE
                )
        );
        this.advanceFn = linker.downcallHandle(
                lookup.find("torn_note_sdk_advance_epoch").orElseThrow(),
                FunctionDescriptor.of(TORN_BUFFER_LAYOUT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
        );
        this.mintFn = linker.downcallHandle(
                lookup.find("torn_note_sdk_mint_single_pass_vp").orElseThrow(),
                FunctionDescriptor.of(TORN_BUFFER_LAYOUT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
        );
        this.freeFn = linker.downcallHandle(
                lookup.find("torn_note_sdk_free_buffer").orElseThrow(),
                FunctionDescriptor.ofVoid(TORN_BUFFER_LAYOUT)
        );
        this.httpClient = HttpClient.newHttpClient();
        this.serverBaseUrl = serverBaseUrl.replaceAll("/+$", "");
        this.rpIntrospectSecret = rpIntrospectSecret;
    }

    public String enrollDevice(byte[] seed32, int tMax, int maxK, boolean shake256) throws Throwable {
        if (seed32 == null || seed32.length != 32) {
            throw new IllegalArgumentException("seed must be 32 bytes");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seedSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, seed32);
            MemorySegment buf = (MemorySegment) enrollFn.invokeExact(
                    (SegmentAllocator) arena, seedSeg, 32L, tMax, maxK, (byte) (shake256 ? 1 : 0));
            return consumeTornBuffer(buf);
        }
    }

    public String advanceEpoch(String stateJson) throws Throwable {
        byte[] raw = validateUtf8Payload(stateJson, "stateJson");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, raw);
            MemorySegment buf = (MemorySegment) advanceFn.invokeExact((SegmentAllocator) arena, inSeg, (long) raw.length);
            return consumeTornBuffer(buf);
        }
    }

    public String mintSinglePassVp(String requestJson) throws Throwable {
        byte[] raw = validateUtf8Payload(requestJson, "requestJson");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, raw);
            MemorySegment buf = (MemorySegment) mintFn.invokeExact((SegmentAllocator) arena, inSeg, (long) raw.length);
            return consumeTornBuffer(buf);
        }
    }

    /** RFC 7662 opaque token introspection using compact 271 B Bearer tokens. */
    public String introspectToken(String tenantId, String opaqueBearerToken) throws Exception {
        if (tenantId == null || !TENANT_ID_PATTERN.matcher(tenantId).matches()) {
            throw new IllegalArgumentException("invalid tenantId format");
        }
        if (opaqueBearerToken == null || !BASE64URL_TOKEN_PATTERN.matcher(opaqueBearerToken).matches()) {
            throw new IllegalArgumentException("opaqueBearerToken must be non-empty base64url without whitespace");
        }
        String jsonBody = "{\"token\":\"" + escapeJsonString(opaqueBearerToken) + "\"}";
        HttpRequest req = HttpRequest.newBuilder(URI.create(serverBaseUrl + "/v1/oauth/introspect"))
                .header("Content-Type", "application/json")
                .header("X-Tenant-Id", tenantId)
                .header("X-TornNote-RP-Auth", rpIntrospectSecret)
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        return resp.body();
    }

    private static byte[] validateUtf8Payload(String value, String field) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be empty");
        }
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        if (raw.length > MAX_FFI_INPUT_BYTES) {
            throw new IllegalArgumentException(field + " exceeds MAX_FFI_INPUT_BYTES");
        }
        return raw;
    }

    static String escapeJsonString(String input) {
        StringBuilder sb = new StringBuilder(input.length() + 8);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private String consumeTornBuffer(MemorySegment buf) throws Throwable {
        String result;
        int status;
        try {
            MemorySegment ptr = buf.get(ValueLayout.ADDRESS, 0);
            long len = buf.get(ValueLayout.JAVA_LONG, 8);
            status = buf.get(ValueLayout.JAVA_INT, 24);
            if (len < 0 || len > 16L * 1024L * 1024L) {
                throw new IllegalStateException("corrupted TornBuffer length: " + len);
            }
            if (ptr.address() == 0L || len == 0L) {
                result = "";
            } else {
                byte[] bytes = ptr.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
                result = new String(bytes, StandardCharsets.UTF_8);
            }
        } finally {
            freeFn.invokeExact(buf);
        }
        if (status != 0) {
            throw new IllegalStateException("torn-note-sdk-core error " + status + ": " + result);
        }
        return result;
    }
}
