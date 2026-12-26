# Add it to your service

There are three ways to use Torn Note, depending on how much you want to build.

## Use the app as your account system

Run [your own copy](run.html) and change it to fit. The code is small and has no build magic.

| To change | Look in |
|---|---|
| Screens and wording | `site/src/app/` |
| Account rules | `products/passwordless-app/src/api.rs` |
| What an approval contains | `approval_start` and `action_digest` in `api.rs`, and `approve` in `site/src/app/client.ts` |

The sample payment is where your own actions go. Keep the pattern: the server stores the action first, the screen shows those details, and both sides hash the same fields in the same order. If you add a field, add it to the hash on both sides. Then do the real work inside `approval_finish`, after the checks.

## Use torn notes in your own server

The `torn-note-split-note` crate has both halves and no opinion about accounts, storage or HTTP.

```rust
// The device opens a book. Your server answers with its halves.
let (device, offer) = DeviceBook::offer(secret, pk_seed, shape)?;
let (mut server, answer) = ServerBook::accept(server_secret, &offer)?;
let mut device = device.accept(&answer)?;

// The device tears off a note for one exact purpose.
let note = device.tear(epoch, &anchors)?;

// The server checks it, signs, and destroys its half.
server.move_to(epoch);
let receipt = server.spend(&note, &anchors)?;

// The device was stolen.
server.destroy();
```

Four rules keep it safe:

1. **Save before you act.** The device saves its book before a note leaves it. The server saves its book before acting on the receipt.
2. **One spend at a time per book.** Read, spend and save in one transaction.
3. **The server decides the epoch.** The device follows it forward and never back.
4. **Destroy means destroy.** Overwrite the stored halves, and mind your backups.

`verify_receipt` checks, with public values only, that both halves signed. Keep the note and receipt if you need evidence later. Don't send receipts to devices: a stolen one could tell that its notes had stopped working.

## Use the note server behind your own login

**This server doesn't split notes yet.** The device holds the whole secret, and the server keeps a list of used notes. Use it when several servers must agree, or when a device must prove a note without the server holding a half.

Its proof hides the device's secrets, but it shows the enrollment, the day and the note number, so uses can be linked. If you ran it before this was fixed, read [what changed](circom.html#a-problem-we-found-and-fixed).

`torn-note-server` issues and checks notes and knows nothing about users. It speaks standard OAuth formats: token exchange (RFC 8693) and introspection (RFC 7662).

**1. Enroll a device.** After your own login succeeds, your backend registers the device's public keys.

```http
POST /admin/v1/enroll
Authorization: Bearer <TORN_ADMIN_TOKEN>

{
  "c0_hex": "…", "holder_pk_hex": "…",
  "holder_pq_pk_hex": "…", "hw_gate_pk_hex": "…",
  "max_k": 256, "batch_id": "device-42"
}
```

Return the four credentials in the reply to the device. Remember which user owns `c0_hex`.

**2. Get a challenge.** `channel_binding` is 32 bytes you choose, in hex. Hash whatever the note must be tied to.

```http
POST /v1/auth/challenge

{ "aud": "payments", "channel_binding": "…" }
```

**3. Spend a note.** The device makes the form body with the SDK and posts it.

```http
POST /v1/oauth/token
Content-Type: application/x-www-form-urlencoded
```

**This always answers `200` with a token, even for a bad note.** Attackers learn nothing from it. Never treat this answer as success.

**4. Check the token.** Only your backend can tell a real one.

```http
POST /v1/oauth/introspect
Authorization: Bearer <TORN_RP_SECRET>

{ "token": "…" }
```

```json
{ "active": true, "sub": "urn:torn-note:c0:…", "aud": "payments" }
```

Before acting, check that `active` is true, `aud` is what you asked for, and `sub` belongs to the user you're serving.

## SDKs

| Platform | State |
|---|---|
| Browser, torn notes | Used by this app. Start from `site/src/engine.ts` and `site/src/engine-worker.ts` |
| Browser, note server | `products/passwordless-sidecar/src/sdks/wasm` |
| Any language with a C interface | `torn_note_sdk_enroll_device_with_hw_gate`, `torn_note_sdk_mint_single_pass_vp` and `torn_note_sdk_build_rfc8693_token_exchange_body`. `scripts/e2e_blackbox_suite.py` is a complete example |
| Swift, Kotlin, Java, Python wrappers | They can spend notes but don't yet expose the enrollment call above, so use the C interface for that |
