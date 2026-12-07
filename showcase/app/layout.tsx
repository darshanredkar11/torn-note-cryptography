import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Torn Note v0.1.0 — Formally Verified Single-Use Authorization",
  description: "Explore Torn Note v0.1.0: zero-utility-compromise cryptographic authorization verified across 6 Lean 4 modules, RFC 9942/9943 witnessed transparency logs, W3C VCDM 2.0 COSE envelopes, and Groth16 ZK proofs.",
  applicationName: "Torn Note",
  openGraph: {
    title: "Torn Note v0.1.0 — Not just who you are. What you're allowed to do.",
    description: "Formally verified single-use split-custody authorization, witnessed transparency logs, and sharded nullifier protection.",
    type: "website",
  },
};

export const viewport: Viewport = { themeColor: "#070c12", colorScheme: "dark" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" className="dark"><body>{children}</body></html>;
}
