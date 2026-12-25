# Torn Note Single-Core Multi-Language SDKs (`v1.0.0` GA)

All client SDKs share **one audited cryptographic core** ([`rust/sdk-core/`](../rust/sdk-core/) — forward-secret `Plonky3` STARKs without persistent `s0`, `BLAKE3` / `SHAKE256`, volatile `zeroize` epoch wiping, and strict `POST`-body RFC 8693 / COSE framing) exposed over WebAssembly and the hardened `extern "C"` C-ABI ([`ffi.rs`](../rust/sdk-core/src/ffi.rs)).

> **Binding Architecture Note:** The shipped **Swift**, **Kotlin**, **Python**, and **Java FFM** wrappers bind directly to the `extern "C"` C-ABI symbols exported by `libtorn_note_sdk_core` (`torn_note_sdk_*` + `torn_note_sdk_free_buffer`) rather than embedding `uniffi` as a Cargo crate dependency. [`uniffi/torn_note_sdk.udl`](uniffi/torn_note_sdk.udl) serves as the interface specification for optional `uniffi-bindgen` code generation.

---

## 1. TypeScript / Browser & Node.js ([`wasm/`](wasm/))

```ts
import { buildRfc8693TokenExchangeBody, exchangeTokenOverPostBody, loadTornNoteWasm } from "@torn-note/sdk";
const bridge = await loadTornNoteWasm(wasmBytes);
let state = bridge.enrollDevice(seed32, 365, 16, "BLAKE3");
const { presentation } = bridge.mintSinglePassVp({ state, ... });
const body = buildRfc8693TokenExchangeBody({
  vpCose: presentation.authorization_vp_cose,
  aud,
  nonce,
  channelBindingHex,
  pqcProfile: "plonky3-blake3",
  hwEpochTokenHex: presentation.hw_epoch_token_hex,
});
```

> **WASM target note:** Building `.wasm` modules via [`wasm/build_wasm.sh`](wasm/build_wasm.sh) uses `rustup target add wasm32-unknown-unknown` (`--locked --target wasm32-wasip1`); offline native workspace builds compile `torn-note-sdk-core` as `rlib` + `cdylib` + `staticlib`. `TornNoteWasmBridge` requires linear-memory allocator exports (`torn_note_wasm_alloc` / `torn_note_wasm_dealloc`) alongside `torn_note_sdk_*`.

---

## 2. Swift (iOS / macOS) ([`uniffi/swift/TornNoteSdk.swift`](uniffi/swift/TornNoteSdk.swift))

```swift
var stateJson = try TornNoteSdk.enrollDevice(seed: rootSeed32, tMax: 365, maxK: 16, profile: .blake3)
stateJson = try TornNoteSdk.advanceEpoch(stateJson: stateJson) // volatile-wipes prior epoch secret
let minted = try TornNoteSdk.mintSinglePassVp(requestJson: mintReqJson)
```

---

## 3. Kotlin (Android / JVM) ([`uniffi/kotlin/TornNoteSdk.kt`](uniffi/kotlin/TornNoteSdk.kt))

```kotlin
var stateJson = TornNoteSdk.enrollDevice(seed32, tMax = 365, maxK = 16)
stateJson = TornNoteSdk.advanceEpoch(stateJson)
val mintedJson = TornNoteSdk.mintSinglePassVp(mintReqJson)
```

---

## 4. Python (`ctypes` C-ABI) ([`uniffi/python/torn_note_sdk.py`](uniffi/python/torn_note_sdk.py))

```python
from torn_note_sdk import TornNoteSdk
sdk = TornNoteSdk("./rust/target/release/libtorn_note_sdk_core.dylib")
state = sdk.enroll_device(b"\x11" * 32, t_max=365, max_k=16)
state = sdk.advance_epoch(state)
```

---

## 5. Java 22+ FFM & Spring Boot Starter ([`java/`](java/))

```java
var client = new TornNoteClient(Path.of("libtorn_note_sdk_core.so"), "http://torn-note-server:8080", rpSecret);
var stateJson = client.enrollDevice(seed32, 365, 16, false);
String introspectJson = client.introspectToken("acme", bearerToken);
```
Register [`TornNoteAuthFilter`](java/src/main/java/io/tornnote/sdk/TornNoteAuthFilter.java) inside Spring Security to validate compact `271 B` Bearer tokens via `POST /v1/oauth/introspect`.
