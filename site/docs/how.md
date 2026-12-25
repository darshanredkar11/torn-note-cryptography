# How it works

Most sign-in systems hand your device something that works again and again: a password, a cookie, a token. Whoever copies it can act as you until it expires.

Torn Note hands out things that work once.

## A book of notes

When you trust a device, it picks a random secret and derives a book of 256 numbered notes from it. The server receives a commitment to the book: a fingerprint that fixes its contents without revealing the secret.

To use a note, the device sends a proof. The proof shows that this is a genuine, numbered note from that book. It doesn't reveal the secret, so nobody who sees the proof can make another.

The server records the note's number as spent. A second attempt with the same number is refused, even if everything else about it is new.

## What a note is tied to

Before making a proof, the device asks the server for a challenge. The proof covers:

- the **challenge**, which lasts five minutes and works once
- the **purpose**, either extending a session or approving something
- the **session** or the **exact action** it's for

A note made for one purpose is refused for another.

## Staying signed in

A session lasts 15 minutes. Shortly before it ends, your device spends a note and the server replaces your session cookie with a new one. You don't see this happen.

A stolen cookie works for the rest of its 15 minutes at most. Extending it needs a note from your device's book. The longest a session can run without your passkey is 30 days.

## Approving something

1. The server stores the action and sends its details to your screen.
2. You confirm with your passkey.
3. Your device hashes together the passkey's answer and the details *it displayed*, and ties one note to the result.
4. The server does the same with the details *it stored*. If anything differs, the approval is refused.

So the person, the device and the action all have to match.

## The proof

The proof is a STARK, a kind of zero-knowledge proof built only from hash functions. It is about 430 KB. Your browser makes it with the same Rust code the server uses to check it, compiled to WebAssembly.

Each note also carries two signatures from the device: Ed25519, and ML-DSA-65, a standard designed to resist quantum computers. Both must be valid. See [what that does and doesn't protect](security.html#quantum-computers).

## When a book runs out

Books last 30 days or 256 notes. The app makes a new one the next time you sign in with your passkey once fewer than 32 notes or three days are left.
