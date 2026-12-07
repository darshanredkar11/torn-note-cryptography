# Torn Note Showcase

A public-facing Next.js showcase for the Torn Note research prototype and the proposed FIDO2 / WebAuthn integration direction.

## Local development

Requirements: Node.js 22 or newer and npm.

1. Change into this directory.
2. Run npm install.
3. Run npm run dev.
4. Open http://localhost:3000.

Validation commands: npm run typecheck and npm run build.

## Cult UI

This app uses the open-source Cult UI Halo Button and Halo Card components. Their source is included under components/ui/ and is owned by this project after copying from the Cult UI registry. Tailwind CSS v4 and shadcn theme tokens are configured in app/globals.css and components.json.

The component registry is configured as @cult-ui in components.json for future additions. Source updates should be reviewed before being copied into this app.

## Deployment

The app can be deployed as a Node web service on Render:

- Root directory: showcase
- Build command: npm install && npm run build
- Start command: npm start
- Runtime: Node 22 or newer

No environment variables are required for the static showcase.

## Product and security accuracy (v0.1.0)

In Torn Note `v0.1.0`, the full repository includes:
- 6 zero-`sorry` Lean 4 formal verification modules (`lean/TornNoteFormal/`),
- Cross-runtime `vectors/v1_golden.json` lockstep across Lean 4, Rust, Java, Node.js, and Circom 2.2.x,
- The 3-crate Rust Phase 2 Witnessed Chain of Trust workspace (`rust/trust-log`, `rust/nullifier-registry`, `rust/vc-envelope`), and
- The Java Spring Boot + MongoDB reference application with `YubicoWebAuthnAssertionEngine`.

The static browser showcase (`showcase/`) itself remains an educational frontend walkthrough: the landing page scenes and attack lab are illustrative UI simulations, and `/identity-wallet` executes local Web Crypto AES-256-GCM and GF(256) Shamir operations on synthetic data without connecting to a live backend or authenticating a hardware passkey. Multi-organization WAN witness clusters, HSM key custody, and an external cryptographic audit remain future production hardening items.
