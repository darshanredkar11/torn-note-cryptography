import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Torn Note — Finite, Action-Bound Authorization",
  description: "Explore Torn Note: a cryptographic research prototype for finite, verifiable authorization bound to intent and consumed on acceptance. Follow the story, inspect the protocol, and reproduce the evidence.",
  applicationName: "Torn Note",
  openGraph: {
    title: "Torn Note — What if stolen authority had nowhere useful to go?",
    description: "Finite authorization. Verifiable intent. Replay-resistant spend state. Explore the research and inspect its evidence.",
    type: "website",
  },
};

export const viewport: Viewport = { themeColor: "#070b10", colorScheme: "dark" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" className="dark"><body>{children}</body></html>;
}
