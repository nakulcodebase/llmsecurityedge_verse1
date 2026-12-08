"use client";

import { useEffect, useRef, useState } from "react";
import { History, Lock, RotateCcw, ShieldAlert } from "lucide-react";
import { changePolicyMode, fetchPolicy, rollbackPolicy } from "@/lib/api";
import { VerdictBadge } from "@/components/shell/VerdictBadge";

interface Revision {
  version: number;
  created_at: string;
  actor: string;
  reason: string;
  signature: string;
  policy: { mode: "ENFORCE" | "SHADOW"; policy_id: string; version: string };
}

export default function PolicyPage() {
  const [data, setData] = useState<{ active: { mode: "ENFORCE" | "SHADOW"; policy_id: string; version: string }; revisions: Revision[] } | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [targetAction, setTargetAction] = useState<{ type: "mode"; mode: "ENFORCE" | "SHADOW" } | { type: "rollback"; version: number } | null>(null);
  const [cred, setCred] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  const load = () => fetchPolicy().then(setData).catch(() => setError("Backend API offline; start Go server to inspect signed policy history."));

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (modalOpen) setTimeout(() => inputRef.current?.focus(), 10);
  }, [modalOpen]);

  useEffect(() => {
    if (!modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setModalOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modalOpen]);

  const submitStepUp = async () => {
    if (!targetAction) return;
    setError("");
    try {
      if (targetAction.type === "mode") {
        await changePolicyMode(targetAction.mode, cred, reason);
      } else {
        await rollbackPolicy(targetAction.version, cred, reason);
      }
      setModalOpen(false);
      setCred("");
      setReason("");
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Action failed");
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold font-heading">Policy & Rule Controls</h1>
        <p className="text-xs mt-0.5" style={{ color: "var(--fw-text-muted)" }}>
          H5 Tier-0 Step-Up enforcement, ed25519 signed policy revisions, and rollback.
        </p>
      </div>

      {error && (
        <div className="p-3 text-xs border border-red-500/60 bg-red-950/40 rounded text-red-200" role="alert">
          {error}
        </div>
      )}

      {/* Mode Switch */}
      <section className="fw-card p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-sm font-semibold font-heading">Global Enforcement Mode</div>
          <div className="text-xs mt-1" style={{ color: "var(--fw-text-muted)" }}>
            Downgrading ENFORCE → SHADOW requires Tier-0 MFA Step-Up + Reason and triggers an out-of-band webhook alert.
          </div>
        </div>
        <div className="flex items-center gap-3">
          <VerdictBadge verdict={data?.active.mode === "SHADOW" ? "SHADOW" : "ALLOW"} />
          {data?.active.mode === "SHADOW" ? (
            <button
              onClick={() => changePolicyMode("ENFORCE", "", "Re-enable ENFORCE").then(load).catch((e) => setError(e.message))}
              className="px-3.5 py-1.5 text-xs font-semibold rounded fw-focus-ring"
              style={{ backgroundColor: "#10B981", color: "#09090B" }}
            >
              Restore ENFORCE
            </button>
          ) : (
            <button
              onClick={() => {
                setTargetAction({ type: "mode", mode: "SHADOW" });
                setModalOpen(true);
              }}
              className="px-3.5 py-1.5 text-xs font-semibold rounded border border-amber-500 text-amber-400 fw-focus-ring"
            >
              Downgrade to SHADOW (Requires Step-Up)
            </button>
          )}
        </div>
      </section>

      {/* Signed Policy History */}
      <section className="fw-card p-4">
        <div className="flex items-center gap-2 mb-3">
          <History className="w-4 h-4" style={{ color: "var(--fw-accent)" }} aria-hidden="true" />
          <h2 className="text-sm font-semibold font-heading">Signed Policy Revision History (ed25519)</h2>
        </div>
        <div className="space-y-2">
          {(data?.revisions ?? []).slice().reverse().map((rev) => (
            <div key={rev.version} className="p-3 border rounded flex flex-wrap items-center justify-between gap-2 text-xs font-mono-num" style={{ borderColor: "var(--fw-border)" }}>
              <div>
                <div>
                  <strong>Rev v{rev.version}</strong> • Mode: {rev.policy.mode} • Actor: {rev.actor}
                </div>
                <div className="mt-0.5" style={{ color: "var(--fw-text-muted)" }}>
                  Reason: {rev.reason} • Sig: {rev.signature.slice(0, 24)}...
                </div>
              </div>
              <button
                onClick={() => {
                  setTargetAction({ type: "rollback", version: rev.version });
                  setModalOpen(true);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 border rounded fw-focus-ring"
                style={{ borderColor: "var(--fw-border)" }}
              >
                <RotateCcw className="w-3 h-3" aria-hidden="true" /> Rollback
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Explicitly Labeled STUB / Deferred Phase 2/3 Controls (Hard Rule 11) */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="fw-card p-4 opacity-80">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold font-heading">Shadow 24h Impact Simulator</h3>
            <span className="px-2 py-0.5 text-[10px] font-mono-num border border-amber-500 text-amber-400 rounded">STUB • Phase 2</span>
          </div>
          <p className="text-xs mt-2" style={{ color: "var(--fw-text-muted)" }}>
            Deferred to Phase 2 (`docs/ROADMAP.md`). Persistent Shadow replay analytics require ClickHouse/PostgreSQL audit storage.
          </p>
        </div>

        <div className="fw-card p-4 opacity-80">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold font-heading">Optional v2 ONNX Semantic Tier</h3>
            <span className="px-2 py-0.5 text-[10px] font-mono-num border border-amber-500 text-amber-400 rounded">STUB • Phase 3</span>
          </div>
          <p className="text-xs mt-2" style={{ color: "var(--fw-text-muted)" }}>
            Deferred to Phase 3 (`docs/ROADMAP.md`). Deterministic hot path executes zero ML model calls.
          </p>
        </div>
      </section>

      {/* Step-Up + Reason Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-labelledby="stepup-title">
          <div className="w-full max-w-md fw-card p-5 space-y-3" style={{ backgroundColor: "var(--fw-surface)" }}>
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-amber-400" aria-hidden="true" />
              <h2 id="stepup-title" className="text-base font-semibold font-heading">
                Tier-0 Step-Up & Justification Required (H5)
              </h2>
            </div>
            <p className="text-xs" style={{ color: "var(--fw-text-muted)" }}>
              <ShieldAlert className="inline w-3.5 h-3.5 mr-1 text-amber-400" aria-hidden="true" />
              WebAuthn passkey verification is a Phase 1 STUB (disabled unless <code>FIREWALL_ALLOW_STUB_STEPUP=true</code> in non-production).
            </p>
            <label className="block text-xs">
              Step-Up Credential / Dev Passphrase
              <input
                ref={inputRef}
                type="password"
                value={cred}
                onChange={(e) => setCred(e.target.value)}
                className="mt-1 w-full p-2 border rounded bg-transparent text-xs font-mono-num fw-focus-ring"
                style={{ borderColor: "var(--fw-border)" }}
              />
            </label>
            <label className="block text-xs">
              Audit Reason (Required)
              <input
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="e.g. Incident triage ticket INC-402"
                className="mt-1 w-full p-2 border rounded bg-transparent text-xs fw-focus-ring"
                style={{ borderColor: "var(--fw-border)" }}
              />
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setModalOpen(false)} className="px-3 py-1.5 text-xs border rounded fw-focus-ring" style={{ borderColor: "var(--fw-border)" }}>
                Cancel
              </button>
              <button
                onClick={submitStepUp}
                className="px-3.5 py-1.5 text-xs font-semibold rounded fw-focus-ring"
                style={{ backgroundColor: "#EF4444", color: "#FFFFFF" }}
              >
                Confirm Tier-0 Action
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
