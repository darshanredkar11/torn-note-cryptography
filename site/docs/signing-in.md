# Ways to sign in

There are three, and they don't have equal power. The easier something is to steal, the less it can do.

| | Passkey | Authenticator code | Recovery code |
|---|---|---|---|
| See your account | Yes | Yes | No |
| Approve | Yes, with a note | No | No |
| Change security settings | Yes | No | No |
| Add a new passkey | Yes | No | Yes |
| Report a device stolen | Yes | No | Yes |
| Can be phished | No | Yes | Yes |
| Uses | Unlimited | Each code once | Each code once |

## Passkeys

A passkey is a key pair made by your device for one web address. The private half stays with your device or its password manager. Your browser refuses to use it anywhere else, so a look-alike site gets nothing.

Changing anything important needs a passkey check in the last ten minutes. The app asks again when it's been longer.

You can have up to 20 passkeys. The app won't remove your last one.

## Authenticator codes

These are standard six-digit codes (TOTP, RFC 6238), so any authenticator app works.

A fake site can ask you for a code and use it within seconds. That's why a code only lets you look. Each code works once, even inside its 30 seconds.

## Recovery codes

Ten codes, each with 80 random bits. The server keeps only hashes, so it can't show them again. Making new codes cancels the old ones.

A recovery code opens a screen that does two things: report a stolen device, and add a passkey. Once you've added one, you're signed in normally.

If someone finds your recovery codes, they can get into your account. Treat them like a house key.

## Limits on guessing

Five wrong backup codes for one username pause backup sign-in for that username for 15 minutes. Passkeys keep working. An unknown username gets the same answer as a wrong code.
