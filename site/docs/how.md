# How it works

Most sign-in systems hand your device something that works again and again: a password, a cookie, a token. Whoever copies it can act as you until someone notices.

Torn Note starts from the other end. Assume the attacker has already got in, and make what they stole worthless.

## A note torn in two

Tear a banknote in half and give the halves to two people. Neither can spend it alone, and it's easy to check that two halves belong together.

When you trust a device, it and the server open a book of notes together. For every note, the device makes **Half A** and the server makes **Half B**. Each half is a signing key that is used once. Neither side ever sees the other's.

Both then compute one fingerprint covering every pair of halves in the book. From then on, no other halves will do.

## Spending one

1. Your device signs with its half of the next note.
2. The server checks that half, signs with its own, and **destroys its half**.

That is what makes a note single-use. The server keeps no list of used notes: a note works only while its other half exists.

What gets signed names four things, so changing any of them makes the note useless:

- the **purpose**: extending a session, or approving something
- a **challenge** from the server, good for five minutes
- **who is asking**: the exact passkey answer, or the exact session
- the **exact action**, down to the amount

## Approving something takes three keys

1. The server stores the action and sends its details to your screen.
2. You confirm with your **passkey**.
3. Your device signs the details *it displayed* with **Half A**.
4. The server signs the details *it stored* with **Half B**. If anything differs, the approval is refused.

Any one or two of the three are worth nothing.

## If your device is stolen

Report it from any browser, using a passkey on another device or a recovery code. The server destroys its half of every note on the stolen device, along with the secret that would make its later ones. This isn't a setting that could be switched back. There is nothing left to switch.

The thief isn't told. Their screen keeps getting ordinary answers, shows nothing new about you, and says their approvals went through. None did. You see each attempt marked as blocked.

Until you report it, someone who has your device and can unlock it can do what you can. So report quickly.

## Staying signed in

A session lasts 15 minutes. Shortly before it ends, your device spends a note and the server replaces your session cookie. You don't see this happen.

A stolen cookie works for the rest of its 15 minutes at most, because it has no half to spend. The longest a session can run without your passkey is 30 days.

## New notes every day

A book has 32 notes for each of 30 days. At the start of a day both sides turn their secret into the next one, in a way that can't be reversed, and erase the old one. Yesterday's unused notes are forgotten a day later.

So nobody can go back to an earlier day, not even with everything the server or the device holds now, and the server stores about 5 KB per device however long you use it.

When a book is nearly used up or nearly over, one of its last notes signs for the next one. So a trusted device stays trusted for as long as you use it at least once every 30 days.

## The signatures

Both halves sign with a scheme built only from hash functions (FORS, over SHA-256). Each key signs once and is gone. A note is about 5.5 KB. Your browser makes it with the same Rust code the server uses to check it, compiled to WebAssembly.

Earlier versions used a Circom circuit. [Why we moved from Circom](circom.html) explains the change.
