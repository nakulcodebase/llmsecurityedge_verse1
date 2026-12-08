"use client";

import { StageTiming } from "@/lib/api";
import { VerdictBadge } from "@/components/shell/VerdictBadge";

export function PipelineBar({ stages, totalUS }: { stages: StageTiming[]; totalUS: number }) {
  return (
    <section aria-label="7-Stage Deterministic Firewall Pipeline" className="fw-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h2 className="text-sm font-semibold font-heading">7-Stage Deterministic Pipeline</h2>
        <span className="text-xs font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
          Total Hot-Path Overhead: <strong style={{ color: "var(--fw-text)" }}>{totalUS} µs</strong>
        </span>
      </div>

      {/* Visual 7-Stage Progress Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2" role="list" aria-live="polite">
        {stages.map((st) => (
          <div
            key={st.stage}
            role="listitem"
            className="p-2.5 border rounded flex flex-col justify-between gap-1.5 transition-all"
            style={{
              borderColor: st.verdict === "BLOCK" ? "#EF4444" : st.verdict === "HITL_HOLD" ? "#8B5CF6" : "var(--fw-border)",
              backgroundColor: "var(--fw-surface-elevated)",
              borderRadius: "var(--fw-radius)",
              transitionDuration: "var(--fw-anim-duration)",
            }}
          >
            <div className="flex items-center justify-between gap-1 text-[11px] font-mono-num">
              <span style={{ color: "var(--fw-text-muted)" }}>S{st.stage}</span>
              <span>{st.latency_us}µs</span>
            </div>
            <div className="text-xs font-medium leading-tight">{st.name}</div>
            <div className="text-[10px] font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
              {st.controls}
            </div>
            <div className="pt-1">
              <VerdictBadge verdict={st.verdict} />
            </div>
          </div>
        ))}
      </div>

      {/* Screen-reader / Text Alternative Summary */}
      <p className="sr-only" aria-live="polite">
        {stages.map((s) => `Stage ${s.stage} ${s.name}: ${s.verdict} in ${s.latency_us} microseconds`).join(". ")}
      </p>
    </section>
  );
}
