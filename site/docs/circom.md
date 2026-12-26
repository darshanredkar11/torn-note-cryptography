# Why we moved from Circom

The first version of Torn Note used a Circom circuit. The app now uses split notes signed with hashes. This page says why, what got better, and what we gave up.

**In short:** the security got stronger, and the app no longer hides which note you used. Signing in doesn't need that. Some other uses do.

## What changed

| | Circom, v0.1 | Split notes, in the app | STARK, in the note server |
|---|---|---|---|
| Built on | BN254 and BabyJubjub curves, Poseidon | SHA-256 only | Poseidon2 inside the proof, BLAKE3 or SHAKE256 outside |
| Safe from a large quantum computer | No | Yes, by design | Yes, by design |
| Secret setup needed | Yes. If its secrets leak, proofs can be forged | No | No |
| Do the two halves ever meet? | Yes. One device needs the master key and both halves to make the proof | No. Each half signs where it lives | No halves yet: the device holds the whole secret |
| Hides your secrets | Yes | Yes. Only signatures leave the device | Yes, since the fix below |
| Hides which note was used | Yes | No | No |
| Sent per use | Under 1 KB | About 5.5 KB | About 620 KB |

The circuit is still in the repository, in `zk/circuit`, as a baseline to compare with.

## Why the halves matter most

Torn Note depends on neither side being able to act alone. The Circom proof needed every secret in one place at the moment of use, so malicious code on that device could take the whole note. With split notes the server's half never leaves the server, and it can be destroyed when a device is stolen.

## What we gave up

The server knows which note you spend. It has to: it holds the other half, and refuses a second use. The STARK shows the note number, the day and the device's enrollment for the same reason.

That suits signing in, where the server knows who you are anyway. It doesn't suit proving something to a stranger without being recognised, such as an age check across many shops. That needs a new design, where the server can refuse a second use without learning which note it was.

## A problem we found and fixed

While writing this page we found three mistakes in the STARK and how the note server used it:

- **It didn't fully hide the secrets behind it.** The proof was sound, but it wasn't blinded, so parts of it depended directly on private values. Every proof is now masked with fresh randomness, and unmasked ones are refused.
- **It was weaker than we said.** We described it as 130 bits. Counting every source of error, it was about 107. It's now 128. One kind of proof, which grows by the day, drops slightly after about eleven years.
- **The fast proof didn't depend on the enrolled secret.** Someone with a device's signing keys, but not its note secret, could still sign in. The device's signed daily token now covers that secret.

The 128 bits rest on an assumption about this kind of proof that many systems share. What is proven without it is about 69 bits.

The app wasn't affected, because it doesn't use the STARK. If you run the note server, update it and its clients together, and enroll devices again: proofs already sent can't be taken back.

## Is Poseidon2 as trusted as SHA-256?

No. It's much younger and has been studied far less. It was designed to be cheap inside proofs. We use it only there, and split notes don't use it at all.

None of this has been reviewed by an independent cryptographer yet.
