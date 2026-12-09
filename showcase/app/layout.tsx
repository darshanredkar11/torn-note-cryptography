import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Torn Note v0.2.0 — Curve-Free PQC & Impact-Nullifying Authorization",
  description: "Explore Torn Note v0.2.0: zero-utility-compromise cryptographic authorization verified across 9 Lean 4 modules, Goldilocks Poseidon2 FRI-STARKs, HybridPq signatures, tripwire decoys, velocity breakers, and W3C VCDM 2.0 COSE envelopes.",
  applicationName: "Torn Note",
  openGraph: {
    title: "Torn Note v0.2.0 — Let the attacker attack. Stolen keys still yield garbage.",
    description: "Curve-free post-quantum split-custody authorization, witnessed transparency logs, and active-breach nullification.",
    type: "website",
  },
};

export const viewport: Viewport = { themeColor: "#070c12", colorScheme: "dark" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" className="dark"><body>{children}</body></html>;
}
