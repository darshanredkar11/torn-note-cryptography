import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Torn Note — Stop AI Agents & Prompt Injection From Replaying Your APIs",
  description:
    "Your AI agent reads a poisoned document and replays your OAuth token or mutates tool arguments. Torn Note binds every action to single-use 4-anchor cryptographic capabilities (~535 B, µs verification) and traps autonomous scanners inside a non-orientable Klein Edge.",
  applicationName: "Torn Note",
  openGraph: {
    title: "Torn Note — What Happens When Prompt Injection Steals a Single-Use Capability?",
    description:
      "Single-use 4-anchor capabilities, Klein Edge 4-track polymorphic trapping, and 1-RTT sliding-window convergence verified across Rust, Lean 4, Node.js, and multi-process E2E suites.",
    type: "website",
  },
};

export const viewport: Viewport = { themeColor: "#070b10", colorScheme: "dark" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" className="dark"><body>{children}</body></html>;
}
