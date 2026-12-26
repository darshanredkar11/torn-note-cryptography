# Security and limits

**No independent audit has been done.** The way halves are combined is new, and nobody outside the project has reviewed it. Don't protect real money or sensitive systems with it until that changes.

## What an attacker gets

| They get | What happens |
|---|---|
| A look-alike site you visit | Your passkey won't work there |
| Your session cookie | Up to 15 minutes in your account. They can't extend it, approve anything or change security settings without your passkey |
| A note you already used | Nothing. It's spent |
| A note in transit | Nothing useful. It's tied to your session or your exact action |
| A six-digit code you typed into a fake site | They can look at your account for 15 minutes |
| A recovery code | They can add a passkey and take over the account, or report your devices stolen |
| Your phone, locked | Nothing |
| Your phone, unlocked, before you report it | What you could do, except where your passkey asks for your fingerprint or face |
| Your phone and its PIN, before you report it | Everything you could do |
| Your phone, after you report it | Half of every note, which is worth nothing. They aren't told |
| The server's database | Usernames, history and public keys. The halves are encrypted, and would be useless alone |
| The database and `APP_SECRET` | The server's halves and authenticator secrets. They still can't approve anything without your device's half |
| Control of the running server | Everything the server does. No sign-in system survives this |

## Where it's weaker than you might assume

**Notes in a browser are protected by software, not a security chip.** They're encrypted with a key the browser won't reveal, so copying files off the device isn't enough. Malicious code running inside the page could still use them. The site loads no third-party scripts and its security policy blocks others from being added. Your passkey is normally held by the device's secure hardware, and approvals always need both.

**The screen shows what the server sent.** The hash proves that the details you saw are the ones recorded. It can't tell whether the server itself was honest.

**Usernames can be discovered.** Signing up tells you when a name is taken.

**A passkey alone doesn't open an account from a new device.** Phone makers copy passkeys between a person's devices, so one can be stolen without the phone. A new device must also be let in: by a trusted device, which signs that exact request and the number on the new screen with a note, or by a recovery code. The exception is an account with no trusted device and no recovery codes. It has nothing else to ask for, so save your codes.

**You could be talked into it.** If a caller gets you to type the number from *their* screen, you have let them in. The app warns about this where you type it.

**Reporting a theft doesn't remove a passkey.** The stolen phone can't let itself or another device in. Still, if someone could know its PIN, remove its passkey after reporting it. The app reminds you.

**A thief could still find out.** Answers have the same shape and take the same time, but history from before the report disappears from the stolen phone, and changing security settings fails. Someone comparing it with another signed-in device would see the difference.

**Someone holding your phone sees "Approved" for things that weren't.** That includes you, if you find a phone you had reported. Choose **Forget this device** on it, then sign in and approve it like a new one.

**Destroyed halves can survive in backups**, and in blocks a disk has set aside. The server overwrites them in its own files. See [Back up](run.html#back-up).

**The app runs on one server.** Several servers would have to agree before destroying a half, and that isn't built yet.

## Quantum computers

A large enough quantum computer would break the signatures most of the internet uses today. None is known to exist yet.

| Part | Ready for it? |
|---|---|
| Both halves of each note | Yes. Hashes only, about 128 bits against ordinary computers |
| Passkeys | **No.** Today's devices use elliptic curves. This is up to device makers |
| The HTTPS connection | Depends on your web server and browser |

So notes are designed for that future, and signing in with a passkey isn't there yet.

## What the server learns

The server knows who you are and which note you spend. Notes stop theft and reuse. They don't make you anonymous. [Why we moved from Circom](circom.html) covers what that rules out.

## What was tested

- Reusing a note, including sixteen copies sent at once
- Using a note for another purpose, session, account or day
- Changing an approval's amount or payee after the passkey check
- Replaying passkey answers, authenticator codes and recovery codes
- A thief with a stolen phone *and* a working passkey on it, after the report
- The same thief after someone edits the database to undo the report
- Searching the raw database files for destroyed halves
- Timing and size of answers to a thief against real ones
- Requests from another site
- Servers failing and restarting in the middle

A model of the server's bookkeeping is also proved in Lean: no sequence of events spends a note twice, and none spends any note of a reported device. That is about the model, not the Rust code.

The tests are in the repository. [Work on the code](develop.html) shows how to run them.

## Report a problem

Please don't publish the details of a security problem. Open an issue on GitHub that says you found one and asks for a private contact.
