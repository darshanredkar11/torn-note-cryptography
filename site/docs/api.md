# API reference

This is the API the app uses, under `/api`. Requests and answers are JSON. The session is an `HttpOnly` cookie, so there is no token to handle.

Every request except `GET` must carry an `Origin` header matching `PUBLIC_URL`, which browsers do by themselves.

## Errors

```json
{ "error": "fresh_passkey_required", "message": "Confirm it's you with your passkey." }
```

`message` is written for people. Use `error` in code.

| `error` | Status | Meaning |
|---|---|---|
| `signed_out` | 401 | No session |
| `session_expired` | 401 | Past its 15 minutes. Renew with a note or sign in |
| `passkey_required` | 403 | Signed in with a code, which can't do this |
| `device_not_approved` | 403 | The passkey was right, but this device is new. See [New devices](#new-devices) |
| `fresh_passkey_required` | 403 | Call `/reauth`, then repeat the request |
| `note_refused` | 403 | From another book, out of time, or tied to something else |
| `note_used` | 403 | The server's half is gone |
| `too_many_attempts` | 429 | Wait 15 minutes |
| `wrong_origin` | 403 | The request came from another site |

## Passkey steps

Anything using a passkey takes two calls. The first returns `flow` and `options`. Pass `options` to `navigator.credentials`, then send the result with the same `flow` within five minutes. A `flow` works once.

| Start | Finish | Does |
|---|---|---|
| `POST /register/start` `{username}` | `POST /register/finish` `{flow, credential}` | Create an account and sign in |
| `POST /login/start` `{}` | `POST /login/finish` `{flow, credential}` | Sign in. `waiting: true` means the device must still be let in |
| `POST /reauth/start` `{}` | `POST /reauth/finish` `{flow, credential}` | Confirm it's you |
| `POST /passkeys/start` `{}` | `POST /passkeys/finish` `{flow, credential}` | Add a passkey |

## Account

| Call | Needs | Does |
|---|---|---|
| `GET /me` | Session | Account, passkeys, devices, backups |
| `GET /activity` | Session | Last 100 events |
| `DELETE /passkeys/{id}` | Fresh passkey | Remove a passkey |
| `DELETE /devices/{id}` | Fresh passkey | Destroy the server's halves for a device and end its sessions |
| `POST /devices/{id}/stolen` | Fresh passkey or recovery session | The same, but the device keeps getting ordinary answers |
| `POST /logout` `{everywhere, forget}` | | Sign out here, or everywhere. `everywhere` also stops trusting every other device, and `forget` this one |
| `POST /account/remove` `{}` | Fresh passkey | Delete the account |

## Backups

| Call | Needs | Does |
|---|---|---|
| `POST /totp/start` `{}` | Fresh passkey | Returns `secret`, `uri` and `qr_svg` |
| `POST /totp/confirm` `{code}` | Fresh passkey | Turn codes on |
| `POST /totp/remove` `{}` | Fresh passkey | Turn codes off |
| `POST /recovery-codes` `{}` | Fresh passkey | Replace all ten codes |
| `POST /backup/totp` `{username, code}` | | View-only session |
| `POST /backup/recovery` `{username, code}` | | Session that can only add a passkey or report a device |

## New devices

After a passkey sign-in with `waiting: true`, the session can only do what this table marks **waiting**.

| Call | Needs | Does |
|---|---|---|
| `POST /session/known` `{book, nonce, note_hex}` | Waiting | A trusted device proves itself with a `renew` note |
| `POST /joins/start` `{}` | Waiting | Returns `code`, the number to show |
| `POST /joins/recovery` `{code}` | Waiting | Let this device in with a recovery code |
| `GET /joins` | Session | Devices waiting, without their numbers |
| `POST /joins/approve/start` `{id}` | Passkey session | Returns `flow` and `options` |
| `POST /joins/approve/finish` `{flow, credential, note}` | Passkey session | Let it in |
| `POST /joins/refuse` `{id}` | Passkey session | Turn it away |

The note's `action` is the SHA-256 of these lines: `torn-note-app/v1/join`, the request's `id`, its `device`, and the number. A wrong number makes the note not fit. Three wrong numbers turn the device away, and so do ten minutes.

## Notes

| Call | Needs | Does |
|---|---|---|
| `POST /notes/enroll` `{pk_seed, shape, half_a, note}` | Fresh passkey, or a `book` note from the old book | Send the public keys of every Half A. Returns `{half_b, root}`. The note's `action` is the SHA-256 of `torn-note-app/v1/book`, a zero byte, `pk_seed` and `half_a` |
| `POST /notes/challenge` `{purpose, book}` | Session, even an expired one | Returns `nonce`, `epoch` and `session_binding_hex`. `purpose` is `renew`, `approve`, `join` or `book` |
| `POST /session/renew` `{book, nonce, note_hex}` | Passkey session, even an expired one | Another 15 minutes and a new cookie |

`shape` must be `{"epochs": 30, "notes_per_epoch": 32}`. `half_a` and `half_b` are 960 public keys of 32 bytes in one hex string. `book` is the `root`, in hex.

A device must check that `root` matches what it computes from both lists. The code in `site/src/engine.ts` does.

## Approvals

| Call | Needs | Does |
|---|---|---|
| `POST /approvals/start` `{payee, amount_minor, memo}` | Passkey session | Store the action, return `id`, `flow` and `options` |
| `POST /approvals/finish` `{flow, credential, note}` | Passkey session | Approve it |
| `GET /approvals` | Session | Last 50, with their outcome |

`amount_minor` is in the smallest unit, so `1250` means 12.50.

`note` has the same three fields as in a renewal. A note signs these four values:

| | Renewal | Approval |
|---|---|---|
| `audience` | `app:renew` | `app:approve` |
| `nonce` | From the challenge | From the challenge |
| `channel_binding` | `session_binding_hex` | SHA-256 of `torn-note-app/v2/passkey`, a zero byte, SHA-256 of the passkey's `authenticatorData`, and SHA-256 of its `clientDataJSON` |
| `action` | 32 zero bytes | SHA-256 of these lines joined with `\n`: `torn-note-app/v1/action`, `id`, `payee`, `amount_minor`, `memo` |

A device that was reported stolen gets the same status codes and the same fields as before. Your own integration can't tell from the answers either; look at `GET /approvals` from the owner's session, where its attempts are `blocked`.
