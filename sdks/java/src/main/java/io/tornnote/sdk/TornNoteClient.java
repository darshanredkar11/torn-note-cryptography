package io.tornnote.sdk;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * Java 22+ Foreign Function & Memory (FFM) + HTTP client binding the canonical
 * Rust `torn_note_sdk_core` library and calling `torn-note-server` endpoints.
 */
public final class TornNoteClient {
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
        if (seed32.length != 32) throw new IllegalArgumentException("seed must be 32 bytes");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seedSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, seed32);
            MemorySegment buf = (MemorySegment) enrollFn.invokeExact(
                    (SegmentAllocator) arena, seedSeg, 32L, tMax, maxK, (byte) (shake256 ? 1 : 0));
            return consumeTornBuffer(buf);
        }
    }

    public String advanceEpoch(String stateJson) throws Throwable {
        byte[] raw = stateJson.getBytes(StandardCharsets.UTF_8);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, raw);
            MemorySegment buf = (MemorySegment) advanceFn.invokeExact((SegmentAllocator) arena, inSeg, (long) raw.length);
            return consumeTornBuffer(buf);
        }
    }

    public String mintSinglePassVp(String requestJson) throws Throwable {
        byte[] raw = requestJson.getBytes(StandardCharsets.UTF_8);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, raw);
            MemorySegment buf = (MemorySegment) mintFn.invokeExact((SegmentAllocator) arena, inSeg, (long) raw.length);
            return consumeTornBuffer(buf);
        }
    }

    /** RFC 7662 opaque token introspection using compact < 300 B Bearer tokens. */
    public String introspectToken(String tenantId, String opaqueBearerToken) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(serverBaseUrl + "/v1/oauth/introspect"))
                .header("Content-Type", "application/json")
                .header("X-Tenant-Id", tenantId)
                .header("X-TornNote-RP-Auth", rpIntrospectSecret)
                .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + opaqueBearerToken + "\"}"))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        return resp.body();
    }

    private String consumeTornBuffer(MemorySegment buf) throws Throwable {
        MemorySegment ptr = buf.get(ValueLayout.ADDRESS, 0);
        long len = buf.get(ValueLayout.JAVA_LONG, 8);
        int status = buf.get(ValueLayout.JAVA_INT, 24);
        String result = new String(ptr.reinterpret(len).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
        freeFn.invokeExact(buf);
        if (status != 0) throw new IllegalStateException("torn-note-sdk-core error " + status + ": " + result);
        return result;
    }
}
