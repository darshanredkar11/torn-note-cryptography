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
| `fresh_passkey_required` | 403 | Call `/reauth`, then repeat the request |
| `note_refused` | 403 | Spent, expired, from another device, or tied to something else |
| `too_many_attempts` | 429 | Wait 15 minutes |
| `wrong_origin` | 403 | The request came from another site |

## Passkey steps

Anything using a passkey takes two calls. The first returns `flow` and `options`. Pass `options` to `navigator.credentials`, then send the result with the same `flow` within five minutes. A `flow` works once.

| Start | Finish | Does |
|---|---|---|
| `POST /register/start` `{username}` | `POST /register/finish` `{flow, credential}` | Create an account and sign in |
| `POST /login/start` `{}` | `POST /login/finish` `{flow, credential}` | Sign in |
| `POST /reauth/start` `{}` | `POST /reauth/finish` `{flow, credential}` | Confirm it's you |
| `POST /passkeys/start` `{}` | `POST /passkeys/finish` `{flow, credential}` | Add a passkey |

## Account

| Call | Needs | Does |
|---|---|---|
| `GET /me` | Session | Account, passkeys, devices, backups |
| `GET /activity` | Session | Last 100 events |
| `DELETE /passkeys/{id}` | Fresh passkey | Remove a passkey |
| `DELETE /devices/{id}` | Fresh passkey | Stop trusting a device and end its sessions |
| `POST /logout` `{everywhere}` | | Sign out here, or everywhere |
| `POST /account/remove` `{}` | Fresh passkey | Delete the account |

## Backups

| Call | Needs | Does |
|---|---|---|
| `POST /totp/start` `{}` | Fresh passkey | Returns `secret`, `uri` and `qr_svg` |
| `POST /totp/confirm` `{code}` | Fresh passkey | Turn codes on |
| `POST /totp/remove` `{}` | Fresh passkey | Turn codes off |
| `POST /recovery-codes` `{}` | Fresh passkey | Replace all ten codes |
| `POST /backup/totp` `{username, code}` | | View-only session |
| `POST /backup/recovery` `{username, code}` | | Session that can only add a passkey |

## Notes

| Call | Needs | Does |
|---|---|---|
| `POST /notes/enroll` | Fresh passkey | Certify a device's keys and return its credentials |
| `POST /notes/challenge` `{purpose, binding_hex}` | Session, even an expired one | Returns `nonce`. `purpose` is `renew` or `approve` |
| `POST /session/renew` `{note}` | Passkey session, even an expired one | Another 15 minutes and a new cookie |

## Approvals

| Call | Needs | Does |
|---|---|---|
| `POST /approvals/start` `{payee, amount_minor, memo}` | Passkey session | Store the action, return `id`, `flow` and `options` |
| `POST /approvals/finish` `{flow, credential, note}` | Passkey session | Approve it |
| `GET /approvals` | Session | Last 50, with their outcome |

`amount_minor` is in the smallest unit, so `1250` means 12.50.

The note's `binding_hex` is the SHA-256 of these parts, joined:

1. the text `torn-note-app/v1/approve` and a zero byte
2. SHA-256 of the passkey's `authenticatorData`
3. SHA-256 of the passkey's `clientDataJSON`
4. SHA-256 of these lines joined with `\n`: `torn-note-app/v1/action`, `id`, `payee`, `amount_minor`, `memo`
