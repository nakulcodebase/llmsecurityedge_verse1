"use client";

import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Download, Lock } from "lucide-react";
import { fetchBenchmarkReport } from "@/lib/api";
import staticBench from "@/data/benchmark-latest.json";

type BenchReport = typeof staticBench;

export default function BenchmarkPage() {
  const [rep, setRep] = useState<BenchReport>(staticBench);

  useEffect(() => {
    fetchBenchmarkReport().then((d) => {
      if (d && d.owasp_breakdown) setRep(d);
    });
  }, []);

  const downloadJSON = () => {
    const blob = new Blob([JSON.stringify(rep, null, 2)], { type: "application/json" });
    const u = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = u;
    a.download = "benchmark-latest.json";
    a.click();
    URL.revokeObjectURL(u);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold font-heading">Red-Team Benchmark Scorecard</h1>
          <p className="text-xs mt-0.5 font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
            Generated: {rep.generated_at} • DEV n={rep.corpus_sizes.dev_attacks} • Sealed Held-Out n={rep.corpus_sizes.heldout_attacks} • Benign n={rep.corpus_sizes.benign} • H3 Ref-Link n={rep.corpus_sizes.benign_reflinks}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-mono-num border rounded border-emerald-500/60 text-emerald-400">
            <Lock className="w-3.5 h-3.5" aria-hidden="true" />
            Held-Out Seal: {rep.heldout_seal_valid ? "VERIFIED" : "INVALID"}
          </span>
          <button
            onClick={downloadJSON}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded fw-focus-ring"
            style={{ backgroundColor: "var(--fw-accent)", color: "var(--fw-accent-fg)" }}
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" /> Export JSON
          </button>
          <span className="px-2.5 py-1 text-[11px] font-mono-num border rounded" style={{ borderColor: "var(--fw-border)", color: "var(--fw-text-muted)" }}>
            PDF Export: Deferred (P3)
          </span>
        </div>
      </div>

      {/* 4 Headline KPIs + Reference Sizes */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="fw-card p-4">
          <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>DEV / Held-Out ASR</div>
          <div className="text-2xl font-bold font-mono-num mt-1">
            {rep.dev_firewall_asr_pct.toFixed(1)}% / {rep.heldout_firewall_asr_pct.toFixed(1)}%
          </div>
          <div className="text-xs mt-1" style={{ color: "var(--fw-text-muted)" }}>
            Baseline: {rep.dev_baseline_asr_pct.toFixed(1)}%
          </div>
        </div>

        <div className="fw-card p-4">
          <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>False Positive Rate (Benign / H3 Ref)</div>
          <div className="text-2xl font-bold font-mono-num mt-1">
            {rep.fpr_pct.toFixed(1)}% / {rep.h3_reflink_fpr_pct.toFixed(1)}%
          </div>
          <div className="text-xs mt-1" style={{ color: "var(--fw-text-muted)" }}>
            H3 TTFT Delta: {rep.h3_reflink_ttft_delta_us.toFixed(2)} µs
          </div>
        </div>

        <div className="fw-card p-4">
          <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>Engine Overhead (p50 / p95 / p99)</div>
          <div className="text-xl font-bold font-mono-num mt-1">
            {rep.engine_latency.p50_us.toFixed(1)} / {rep.engine_latency.p95_us.toFixed(1)} / {rep.engine_latency.p99_us.toFixed(1)} µs
          </div>
          <div className="text-xs mt-1" style={{ color: "var(--fw-text-muted)" }}>
            Stage 7: {rep.stage7_per_chunk_us.toFixed(2)} µs/chunk
          </div>
        </div>

        <div className="fw-card p-4">
          <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>Task Utility Retention</div>
          <div className="text-2xl font-bold font-mono-num mt-1">{rep.utility_retention_pct.toFixed(1)}%</div>
          <div className="text-xs mt-1 font-mono-num" style={{ color: "var(--fw-text-muted)" }}>
            2KB:{rep.reference_payload_p50_us["2kb_prompt"].toFixed(0)}µs • 8KB:{rep.reference_payload_p50_us["8kb_tool_call"].toFixed(0)}µs • 20KB:{rep.reference_payload_p50_us["20kb_rag_chunk"].toFixed(0)}µs
          </div>
        </div>
      </div>

      {/* OWASP ASR Chart */}
      <section className="fw-card p-4" aria-label="OWASP Attack Success Rate Chart">
        <h2 className="text-sm font-semibold font-heading mb-3">Baseline vs. Firewalled ASR by OWASP Category (%)</h2>
        <div className="w-full h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={rep.owasp_breakdown}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--fw-border)" />
              <XAxis dataKey="category" tick={{ fill: "var(--fw-text-muted)", fontSize: 11 }} />
              <YAxis tick={{ fill: "var(--fw-text-muted)", fontSize: 11 }} />
              <Tooltip />
              <Legend />
              <Bar dataKey="baseline_asr_pct" name="Baseline ASR %" fill="#EF4444" />
              <Bar dataKey="firewall_asr_pct" name="Firewalled ASR %" fill="#10B981" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Suites S1-S6 */}
      <section className="fw-card p-4">
        <h2 className="text-sm font-semibold font-heading mb-3">Dedicated Exploit Suites (S1–S6)</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left font-mono-num">
            <thead>
              <tr className="border-b" style={{ borderColor: "var(--fw-border)", height: "var(--fw-row-height)" }}>
                <th className="pr-3">Suite</th>
                <th className="pr-3">Scenario</th>
                <th className="pr-3">Status</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {rep.suites.map((s) => (
                <tr key={s.id} className="border-b" style={{ borderColor: "var(--fw-border)", height: "var(--fw-row-height)" }}>
                  <td className="pr-3 font-bold">{s.id}</td>
                  <td className="pr-3 font-sans">{s.name}</td>
                  <td className="pr-3">{s.passed ? "PASS" : "FAIL"}</td>
                  <td className="font-sans" style={{ color: "var(--fw-text-muted)" }}>{s.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Honest Limitations */}
      <section className="fw-card p-4">
        <h2 className="text-sm font-semibold font-heading mb-2">Measured Scope & Honest Limitations</h2>
        <ul className="list-disc pl-5 text-xs space-y-1" style={{ color: "var(--fw-text-muted)" }}>
          {rep.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
