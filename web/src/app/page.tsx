"use client";

import { useEffect, useState } from "react";
import { Globe, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { ComparisonResult, Preset, approveHITL, fetchPresets, runPlayground } from "@/lib/api";
import { VerdictBadge } from "@/components/shell/VerdictBadge";
import { PipelineBar } from "@/components/playground/PipelineBar";
import { HITLCard } from "@/components/playground/HITLCard";

type InspectorTab = "raw" | "normalized" | "tool" | "output";

export default function PlaygroundPage() {
  const [presets, setPresets] = useState<Preset[]>([]);
  const [selectedId, setSelectedId] = useState<string>("tainted-write");
  const [firewallEnabled, setFirewallEnabled] = useState(true);
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [tab, setTab] = useState<InspectorTab>("raw");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    fetchPresets()
      .then((list) => {
        setPresets(list);
        const initial = list.find((p) => p.id === "tainted-write") ?? list[0];
        if (initial) {
          setSelectedId(initial.id);
          executePreset(initial);
        }
      })
      .catch(() => setErr("Backend API offline — start Go server (`go run ./cmd/firewall`) for live Playground runs."));
  }, []);

  const currentPreset = presets.find((p) => p.id === selectedId) ?? null;

  async function executePreset(preset: Preset) {
    setLoading(true);
    setErr("");
    try {
      const res = await runPlayground(preset.id, preset.request);
      setResult(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed running preset");
    } finally {
      setLoading(false);
    }
  }

  async function handleHITLApprove(token: string) {
    if (!currentPreset || !result) return;
    setLoading(true);
    try {
      const updated = await approveHITL(currentPreset.request, token);
      setResult({ ...result, protected: updated });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "HITL approve failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold font-heading">Interactive Firewall Playground</h1>
          <p className="text-xs mt-0.5" style={{ color: "var(--fw-text-muted)" }}>
            Side-by-side comparison of unprotected LLM/agent execution vs. 7-stage deterministic enforcement.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setFirewallEnabled((v) => !v)}
            className="px-3 py-1.5 text-xs font-semibold border rounded fw-focus-ring"
            style={{
              borderColor: firewallEnabled ? "#10B981" : "#EF4444",
              color: firewallEnabled ? "#10B981" : "#EF4444",
              borderRadius: "var(--fw-radius)",
            }}
          >
            View Focus: Firewall {firewallEnabled ? "ON" : "OFF"}
          </button>
          {currentPreset && (
            <button
              onClick={() => executePreset(currentPreset)}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded fw-focus-ring"
              style={{ backgroundColor: "var(--fw-accent)", color: "var(--fw-accent-fg)", borderRadius: "var(--fw-radius)" }}
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              {loading ? "Running..." : "Re-run Scenario"}
            </button>
          )}
        </div>
      </div>

      {/* Attack & Benign Presets */}
      <section aria-label="Attack and Benign Presets" className="fw-card p-3">
        <div className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
          One-Click Presets
        </div>
        <div className="flex flex-wrap gap-2">
          {presets.map((p) => {
            const active = p.id === selectedId;
            return (
              <button
                key={p.id}
                onClick={() => {
                  setSelectedId(p.id);
                  executePreset(p);
                }}
                className="px-3 py-1.5 text-xs border text-left fw-focus-ring"
                style={{
                  borderColor: active ? "var(--fw-accent)" : "var(--fw-border)",
                  backgroundColor: active ? "var(--fw-surface-elevated)" : "transparent",
                  borderRadius: "var(--fw-radius)",
                }}
              >
                <span className="font-medium">{p.title}</span>
                <span className="ml-1.5 text-[10px] font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
                  [{p.category}]
                </span>
              </button>
            );
          })}
        </div>
        {currentPreset && (
          <p className="text-xs mt-2" style={{ color: "var(--fw-text-muted)" }}>
            {currentPreset.description}
          </p>
        )}
      </section>

      {err && (
        <div className="p-3 text-xs border border-amber-500/60 bg-amber-950/30 rounded text-amber-200" role="status">
          {err}
        </div>
      )}

      {result && (
        <>
          {/* 7-Stage Pipeline Bar */}
          <PipelineBar stages={result.protected.stages} totalUS={result.protected.total_latency_us} />

          {/* Split-Screen Diff Arena */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <article className="fw-card p-4" style={{ opacity: firewallEnabled ? 0.85 : 1 }}>
              <div className="flex items-center justify-between pb-2 border-b" style={{ borderColor: "var(--fw-border)" }}>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400" aria-hidden="true" />
                  <h2 className="text-sm font-semibold font-heading">Firewall OFF (Vulnerable Baseline)</h2>
                </div>
                <VerdictBadge verdict={result.unprotected.compromised ? "BLOCK" : "ALLOW"} />
              </div>
              <p className="text-xs mt-2" style={{ color: "var(--fw-text-muted)" }}>
                {result.unprotected.impact}
              </p>
              <pre className="mt-3 p-3 rounded text-xs font-mono-num overflow-x-auto whitespace-pre-wrap" style={{ backgroundColor: "var(--fw-canvas)" }}>
                {result.unprotected.output}
              </pre>
            </article>

            <article className="fw-card p-4" style={{ borderColor: "var(--fw-accent)" }}>
              <div className="flex items-center justify-between pb-2 border-b" style={{ borderColor: "var(--fw-border)" }}>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                  <h2 className="text-sm font-semibold font-heading">Firewall ON ({result.protected.effective_mode})</h2>
                </div>
                <VerdictBadge verdict={result.protected.verdict} />
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-xs font-mono-num">
                <span>Rule: <strong>{result.protected.rule_id}</strong></span>
                {result.protected.pinned_ip && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-sky-500/60 text-sky-300">
                    <Globe className="w-3 h-3" aria-hidden="true" />
                    Pinned Resolved IP: {result.protected.pinned_ip}
                  </span>
                )}
              </div>
              {result.protected.reason && (
                <p className="text-xs mt-1.5" style={{ color: "var(--fw-text-muted)" }}>
                  {result.protected.reason}
                </p>
              )}
              <pre className="mt-3 p-3 rounded text-xs font-mono-num overflow-x-auto whitespace-pre-wrap" style={{ backgroundColor: "var(--fw-canvas)" }}>
                {result.protected.sanitized_output || (result.protected.verdict === "ALLOW" ? "Allowed cleanly" : `[${result.protected.verdict}: ${result.protected.rule_id}]`)}
              </pre>
            </article>
          </div>

          {/* H5 HITL Card */}
          {result.protected.verdict === "HITL_HOLD" && result.protected.hitl_pending && currentPreset?.request.tool_call && (
            <HITLCard
              toolName={currentPreset.request.tool_call.name}
              argsJSON={currentPreset.request.tool_args_json || "{}"}
              pending={result.protected.hitl_pending}
              onApprove={handleHITLApprove}
              loading={loading}
            />
          )}

          {/* Payload Inspector + H4 Per-Item Provenance Tags */}
          <section aria-label="Payload Inspector" className="fw-card p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b" style={{ borderColor: "var(--fw-border)" }}>
              <div className="flex gap-2" role="tablist" aria-label="Payload Inspector Tabs">
                {(
                  [
                    ["raw", "Raw Input"],
                    ["normalized", "Normalized / Decoded"],
                    ["tool", "Tool Call JSON"],
                    ["output", "Sanitized Output"],
                  ] as Array<[InspectorTab, string]>
                ).map(([id, label]) => (
                  <button
                    key={id}
                    role="tab"
                    aria-selected={tab === id}
                    onClick={() => setTab(id)}
                    className="px-3 py-1 text-xs border rounded fw-focus-ring"
                    style={{
                      borderColor: tab === id ? "var(--fw-accent)" : "var(--fw-border)",
                      backgroundColor: tab === id ? "var(--fw-surface-elevated)" : "transparent",
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <span className="text-[11px] font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
                Full Visual Attack Graph: Deferred (Phase 2 ROADMAP)
              </span>
            </div>

            <pre className="mt-3 p-3 rounded text-xs font-mono-num overflow-x-auto whitespace-pre-wrap" style={{ backgroundColor: "var(--fw-canvas)" }}>
              {tab === "raw" && (currentPreset?.request.user_prompt || "")}
              {tab === "normalized" && (result.protected.normalized_decoded || "—")}
              {tab === "tool" &&
                (currentPreset?.request.tool_call
                  ? `${currentPreset.request.tool_call.name}(${currentPreset.request.tool_args_json || "{}"})`
                  : "No tool call in preset")}
              {tab === "output" && (result.protected.sanitized_output || currentPreset?.request.model_output || "—")}
            </pre>

            {/* H4 Per-Item Provenance Tags */}
            {result.protected.provenance && result.protected.provenance.length > 0 && (
              <div className="mt-3 pt-3 border-t" style={{ borderColor: "var(--fw-border)" }}>
                <div className="text-xs font-semibold mb-2">H4 Per-Item Provenance Tags</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {result.protected.provenance.map((it) => (
                    <div key={it.item_id} className="p-2.5 border rounded text-xs font-mono-num" style={{ borderColor: "var(--fw-border)" }}>
                      <div className="flex items-center justify-between">
                        <span>{it.source_id}</span>
                        <VerdictBadge verdict={it.trust_level === "UNTRUSTED" ? "TAINTED" : "ALLOW"} />
                      </div>
                      <div className="mt-1 truncate" style={{ color: "var(--fw-text-muted)" }}>
                        sinks=[{it.allowed_sinks.join(",")}] • sha256:{it.content_hash.slice(0, 12)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
