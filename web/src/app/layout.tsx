import type { Metadata } from "next";
import "./globals.css";
import { AppShell } from "@/components/shell/AppShell";

export const metadata: Metadata = {
  title: "llmsecurityedge_verse — Zero-Trust LLM Security Firewall",
  description: "Deterministic sub-millisecond runtime security firewall & MCP gateway",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme="obsidian" data-density="comfortable" data-radius="balanced" data-motion="full">
      <body className="antialiased">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
