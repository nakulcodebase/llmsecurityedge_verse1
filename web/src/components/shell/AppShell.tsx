"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import {
  AlertOctagon,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Command,
  Palette,
  Shield,
  ShieldCheck,
  Sliders,
  X,
} from "lucide-react";
import { fetchStatus, StatusPayload } from "@/lib/api";
import { ThemeSettings } from "@/lib/theme-utils";
import { AppearanceDrawer } from "@/components/appearance/AppearanceDrawer";
import { VerdictBadge } from "@/components/shell/VerdictBadge";

const DEFAULT_SETTINGS: ThemeSettings = {
  theme: "obsidian",
  customAccentHex: null,
  contrastFloor: 4.5,
  density: "comfortable",
  radius: "balanced",
  motion: "full",
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [collapsed, setCollapsed] = useState(false);
  const [settings, setSettings] = useState<ThemeSettings>(DEFAULT_SETTINGS);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [trustOpen, setTrustOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [status, setStatus] = useState<StatusPayload | null>(null);
  const cmdInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const saved = localStorage.getItem("fw_theme_settings");
    if (saved) {
      try {
        setSettings(JSON.parse(saved));
      } catch {
        // ignore invalid localStorage
      }
    }
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute("data-theme", settings.theme);
    root.setAttribute("data-density", settings.density);
    root.setAttribute("data-radius", settings.radius);
    root.setAttribute("data-motion", settings.motion);
    if (settings.customAccentHex) {
      root.style.setProperty("--fw-accent", settings.customAccentHex);
    } else {
      root.style.removeProperty("--fw-accent");
    }
    localStorage.setItem("fw_theme_settings", JSON.stringify(settings));
  }, [settings]);

  useEffect(() => {
    fetchStatus().then(setStatus);
    const id = setInterval(() => {
      fetchStatus().then(setStatus);
    }, 8000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setTrustOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (cmdOpen) {
      setTimeout(() => cmdInputRef.current?.focus(), 10);
    }
  }, [cmdOpen]);

  const navItems = [
    { href: "/", label: "Playground", icon: Shield },
    { href: "/policy", label: "Policy & Controls", icon: Sliders },
    { href: "/benchmark", label: "Benchmark Scorecard", icon: BarChart3 },
  ];

  const commands = [
    { label: "Go to Interactive Playground", run: () => router.push("/") },
    { label: "Go to Policy & Controls", run: () => router.push("/policy") },
    { label: "Go to Benchmark Scorecard", run: () => router.push("/benchmark") },
    { label: "Open Appearance Studio", run: () => setAppearanceOpen(true) },
    { label: "Switch Theme: Obsidian Zero-Trust", run: () => setSettings({ ...settings, theme: "obsidian", customAccentHex: null }) },
    { label: "Switch Theme: Tactical Amber", run: () => setSettings({ ...settings, theme: "tactical", customAccentHex: null }) },
    { label: "Switch Theme: Clinical Daylight", run: () => setSettings({ ...settings, theme: "clinical", customAccentHex: null }) },
    { label: "Switch Theme: WCAG AAA High-Contrast", run: () => setSettings({ ...settings, theme: "wcag-aaa", customAccentHex: null }) },
  ].filter((c) => c.label.toLowerCase().includes(cmdQuery.toLowerCase()));

  const mode = status?.mode ?? "ENFORCE";
  const degradedAlerts = status?.degraded_alerts ?? [];

  return (
    <div className="min-h-screen flex" style={{ backgroundColor: "var(--fw-canvas)", color: "var(--fw-text)" }}>
      {/* Collapsible Left Nav Rail (240px / 60px) */}
      <aside
        aria-label="Primary Navigation"
        className="shrink-0 border-r flex flex-col justify-between transition-all"
        style={{
          width: collapsed ? "60px" : "240px",
          backgroundColor: "var(--fw-surface)",
          borderColor: "var(--fw-border)",
          transitionDuration: "var(--fw-anim-duration)",
        }}
      >
        <div>
          <div className="h-12 flex items-center justify-between px-3 border-b" style={{ borderColor: "var(--fw-border)" }}>
            {!collapsed && <span className="font-heading font-bold text-sm tracking-tight">llmsecurityedge</span>}
            <button
              onClick={() => setCollapsed(!collapsed)}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="p-1.5 rounded border fw-focus-ring"
              style={{ borderColor: "var(--fw-border)" }}
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
            </button>
          </div>
          <nav className="p-2 space-y-1">
            {navItems.map((it) => {
              const Icon = it.icon;
              const active = pathname === it.href;
              return (
                <Link
                  key={it.href}
                  href={it.href}
                  className="flex items-center gap-3 px-2.5 py-2 text-sm rounded fw-focus-ring"
                  style={{
                    backgroundColor: active ? "var(--fw-surface-elevated)" : "transparent",
                    borderLeft: active ? "3px solid var(--fw-accent)" : "3px solid transparent",
                  }}
                >
                  <Icon className="w-4 h-4 shrink-0" style={{ color: active ? "var(--fw-accent)" : "var(--fw-text-muted)" }} aria-hidden="true" />
                  {!collapsed && <span>{it.label}</span>}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="p-2 border-t" style={{ borderColor: "var(--fw-border)" }}>
          <button
            onClick={() => setAppearanceOpen(true)}
            className="w-full flex items-center gap-3 px-2.5 py-2 text-sm rounded fw-focus-ring"
            aria-label="Open Appearance Studio"
          >
            <Palette className="w-4 h-4 shrink-0" style={{ color: "var(--fw-accent)" }} aria-hidden="true" />
            {!collapsed && <span>Appearance</span>}
          </button>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Sticky 48px Top Bar */}
        <header
          className="sticky top-0 z-30 h-12 px-4 border-b flex items-center justify-between gap-3"
          style={{ backgroundColor: "var(--fw-surface)", borderColor: "var(--fw-border)" }}
        >
          <div className="flex items-center gap-2">
            <button
              onClick={() => setCmdOpen(true)}
              className="inline-flex items-center gap-2 px-3 py-1 text-xs border rounded fw-focus-ring"
              style={{ borderColor: "var(--fw-border)", color: "var(--fw-text-muted)" }}
            >
              <Command className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Command Palette</span>
              <kbd className="font-mono-num px-1 rounded border" style={{ borderColor: "var(--fw-border)" }}>
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-2.5">
            <VerdictBadge verdict={mode === "SHADOW" ? "SHADOW" : "ALLOW"} />
            <span className="text-xs font-mono-num hidden sm:inline" style={{ color: "var(--fw-text-muted)" }}>
              Mode: {mode}
            </span>
            <button
              onClick={() => setTrustOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono-num rounded border fw-focus-ring"
              style={{ borderColor: "var(--fw-border)" }}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>
                ZDR: {status?.zdr_active ? "Active" : "Checking"} • Chain {status?.audit_chain_verified ? "Verified" : "Pending"}
              </span>
            </button>
          </div>
        </header>

        {/* Permanent STUB Step-Up Warning Banner (Amendment 3) */}
        {status?.stub_stepup_active && (
          <div
            role="alert"
            className="px-4 py-2 text-xs font-medium flex items-center gap-2 border-b bg-amber-950/70 text-amber-200 border-amber-600"
          >
            <AlertOctagon className="w-4 h-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              <strong>DEV STUB STEP-UP ENABLED:</strong> WebAuthn STUB fallback is active (<code>FIREWALL_ALLOW_STUB_STEPUP=true</code>).
              Disable before production deployment.
            </span>
          </div>
        )}

        {/* Persistent H6 Degraded-Mode Warning Banner */}
        {degradedAlerts.length > 0 && (
          <div
            role="alert"
            className="px-4 py-2 text-xs font-medium flex items-center gap-2 border-b bg-red-950/70 text-red-200 border-red-600"
          >
            <AlertOctagon className="w-4 h-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>
              <strong>DEGRADED MODE ALERT (H6):</strong> Non-security availability guard tripped ({degradedAlerts[0].control_id}:{" "}
              {degradedAlerts[0].reason}). Security controls remain strictly FAIL-CLOSED.
            </span>
          </div>
        )}

        <main className="flex-1 p-5 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>

      {/* Appearance Studio Drawer */}
      <AppearanceDrawer open={appearanceOpen} onClose={() => setAppearanceOpen(false)} settings={settings} onChange={setSettings} />

      {/* Live Trust / ZDR Audit Drawer (500px) */}
      {trustOpen && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60" role="dialog" aria-modal="true" aria-labelledby="trust-drawer-title">
          <div
            className="w-full max-w-[500px] h-full overflow-y-auto p-6 border-l"
            style={{ backgroundColor: "var(--fw-surface)", borderColor: "var(--fw-border)" }}
          >
            <div className="flex items-center justify-between pb-3 border-b" style={{ borderColor: "var(--fw-border)" }}>
              <h2 id="trust-drawer-title" className="text-lg font-semibold font-heading">
                ZDR & Hash-Chained Audit Trail (X5)
              </h2>
              <button
                onClick={() => setTrustOpen(false)}
                aria-label="Close audit drawer"
                className="p-2 rounded border fw-focus-ring"
                style={{ borderColor: "var(--fw-border)" }}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs mt-3" style={{ color: "var(--fw-text-muted)" }}>
              Zero Data Retention active: volatile RAM metadata only (SHA-256 session hashes, verdicts, latencies). Raw prompts and tool payloads are never logged.
            </p>
            <div className="mt-4 space-y-2">
              {(status?.audit_recent ?? []).slice(-12).reverse().map((rec) => (
                <div
                  key={rec.seq}
                  className="p-2.5 text-xs border font-mono-num"
                  style={{ borderColor: "var(--fw-border)", borderRadius: "var(--fw-radius)" }}
                >
                  <div className="flex items-center justify-between">
                    <span>#{rec.seq} • {rec.meta.rule_id}</span>
                    <VerdictBadge verdict={rec.meta.verdict} />
                  </div>
                  <div className="mt-1 truncate" style={{ color: "var(--fw-text-muted)" }}>
                    {rec.meta.session_hash} • {rec.meta.latency_us}µs • hash:{rec.entry_hash.slice(0, 12)}
                  </div>
                </div>
              ))}
              {(!status || status.audit_recent.length === 0) && (
                <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>
                  No audit events recorded yet. Run a Playground preset to generate hash-chained entries.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Cmd+K Command Palette */}
      {cmdOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-24 bg-black/60" role="dialog" aria-modal="true" aria-label="Command Palette">
          <div
            className="w-full max-w-lg border shadow-2xl p-3"
            style={{ backgroundColor: "var(--fw-surface)", borderColor: "var(--fw-border)", borderRadius: "var(--fw-radius)" }}
          >
            <div className="flex items-center gap-2 pb-2 border-b" style={{ borderColor: "var(--fw-border)" }}>
              <Command className="w-4 h-4" aria-hidden="true" />
              <input
                ref={cmdInputRef}
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Type a command or theme..."
                aria-label="Command filter"
                className="flex-1 bg-transparent text-sm outline-none"
              />
              <button
                onClick={() => setCmdOpen(false)}
                aria-label="Close Command Palette"
                className="text-xs px-2 py-0.5 border rounded fw-focus-ring"
                style={{ borderColor: "var(--fw-border)" }}
              >
                Esc
              </button>
            </div>
            <ul className="mt-2 max-h-64 overflow-y-auto space-y-1">
              {commands.map((c) => (
                <li key={c.label}>
                  <button
                    onClick={() => {
                      c.run();
                      setCmdOpen(false);
                      setCmdQuery("");
                    }}
                    className="w-full text-left px-3 py-2 text-sm rounded fw-focus-ring hover:opacity-90"
                    style={{ backgroundColor: "var(--fw-surface-elevated)" }}
                  >
                    {c.label}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
