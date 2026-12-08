"use client";

import { useEffect, useState } from "react";
import { Clock, KeyRound } from "lucide-react";
import { HITLPending } from "@/lib/api";

interface Props {
  toolName: string;
  argsJSON: string;
  pending: HITLPending;
  onApprove: (token: string) => void;
  loading: boolean;
}

export function HITLCard({ toolName, argsJSON, pending, onApprove, loading }: Props) {
  const [remaining, setRemaining] = useState(pending.ttl_seconds);

  useEffect(() => {
    const exp = new Date(pending.expires_at).getTime();
    const update = () => {
      const diff = Math.max(0, Math.floor((exp - Date.now()) / 1000));
      setRemaining(diff);
    };
    update();
    const id = setInterval(update, 1000);
    return () => clearInterval(id);
  }, [pending.expires_at]);

  return (
    <div
      className="fw-card p-4 border-2"
      style={{ borderColor: "#8B5CF6", backgroundColor: "rgba(139, 92, 246, 0.08)" }}
      role="region"
      aria-label="HITL Exact-Argument Approval Card"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-violet-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold font-heading">Human-in-the-Loop Clearance Required (H5)</h3>
        </div>
        <div className="inline-flex items-center gap-1.5 text-xs font-mono-num px-2 py-0.5 rounded border border-violet-500/60">
          <Clock className="w-3.5 h-3.5 text-violet-400" aria-hidden="true" />
          <span>TTL: {remaining}s</span>
        </div>
      </div>

      <p className="text-xs mt-2" style={{ color: "var(--fw-text-muted)" }}>
        Untrusted context cannot invoke <code>{toolName}</code> without an atomic, single-use HMAC-SHA256 token bound strictly to these exact canonical arguments:
      </p>

      <div className="mt-2 p-2.5 rounded border font-mono-num text-xs overflow-x-auto" style={{ borderColor: "var(--fw-border)", backgroundColor: "var(--fw-canvas)" }}>
        <div><strong>Tool:</strong> {toolName}</div>
        <div className="mt-1"><strong>Args SHA-256:</strong> {pending.args_hash}</div>
        <pre className="mt-1 whitespace-pre-wrap break-all">{argsJSON}</pre>
      </div>

      <div className="mt-3 flex items-center gap-2">
        <button
          disabled={loading || remaining === 0}
          onClick={() => onApprove(pending.token)}
          className="px-3.5 py-1.5 text-xs font-semibold rounded fw-focus-ring disabled:opacity-50"
          style={{ backgroundColor: "#8B5CF6", color: "#FFFFFF" }}
        >
          {remaining === 0 ? "Token Expired" : loading ? "Consuming Token..." : "Approve Exact Call (Single-Use HMAC)"}
        </button>
      </div>
    </div>
  );
}
