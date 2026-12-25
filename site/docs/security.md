# Security and limits

**No independent audit has been done.** That includes this project and the `ml-dsa` library it uses. Don't protect real money or sensitive systems with it until that changes.

## What an attacker gets

| They get | What happens |
|---|---|
| A look-alike site you visit | Your passkey won't work there |
| Your session cookie | Up to 15 minutes in your account. They can't extend it, approve anything or change security settings without your passkey |
| A note you already used | Nothing. It's spent |
| A note in transit | Nothing useful. It's tied to your session or your exact action |
| A six-digit code you typed into a fake site | They can look at your account for 15 minutes |
| A recovery code | They can add a passkey and take over the account |
| Your unlocked phone | What you could do, except where your passkey asks for your fingerprint or face |
| The server's database | Public keys, usernames and history. Not passkeys, notes or usable codes |
| The database and `APP_SECRET` | They can read authenticator secrets and forge notes and trust. Passkeys stay safe |
| Control of the running server | Everything the server does. No sign-in system survives this |

## Where it's weaker than you might assume

**Notes in a browser are protected by software, not a security chip.** They're encrypted with a key the browser won't reveal, so copying files off the device isn't enough. Malicious code running inside the page could still use them. The site loads no third-party scripts and its security policy blocks others from being added. Your passkey is normally held by the device's secure hardware, and approvals always need both.

**The screen shows what the server sent.** The hash proves that the details you saw are the ones recorded. It can't tell whether the server itself was honest.

**Usernames can be discovered.** Signing up tells you when a name is taken.

**A stolen, unspent book.** If someone copied a book and could open it, they could use its remaining notes until you remove that device. They would still need your session or your passkey.

## Quantum computers

A large enough quantum computer would break the signatures most of the internet uses today. None is known to exist yet.

| Part | Ready for it? |
|---|---|
| The proof inside each note | Built from hashes only. Its 130-bit strength is an estimate that rests on an unproven assumption |
| A device's signature on each note | Yes, ML-DSA-65 alongside Ed25519 |
| Passkeys | **No.** Today's devices use elliptic curves. This is up to device makers |
| The HTTPS connection | Depends on your web server and browser |

So notes are designed for that future, and signing in with a passkey isn't there yet.

## What was tested

- Reusing a note under a new challenge, for another purpose, session or account
- Racing one note against itself, on one server and across three
- Changing an approval's amount or payee after the passkey check
- Replaying passkey answers, authenticator codes and recovery codes
- Requests from another site
- Servers failing and restarting in the middle

The tests are in the repository. [Work on the code](develop.html) shows how to run them.

## Report a problem

Please don't publish the details of a security problem. Open an issue on GitHub that says you found one and asks for a private contact.
