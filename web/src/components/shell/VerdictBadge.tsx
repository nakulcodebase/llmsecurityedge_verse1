"use client";

import { AlertTriangle, CheckCircle2, Eye, PauseCircle, ShieldAlert, ShieldOff, SkipForward } from "lucide-react";

const BADGE_MAP: Record<string, { color: string; bg: string; icon: typeof CheckCircle2; label: string }> = {
  ALLOW: { color: "#10B981", bg: "rgba(16, 185, 129, 0.14)", icon: CheckCircle2, label: "ALLOW" },
  BLOCK: { color: "#EF4444", bg: "rgba(239, 68, 68, 0.16)", icon: ShieldAlert, label: "BLOCK" },
  REDACT: { color: "#F59E0B", bg: "rgba(245, 158, 11, 0.16)", icon: AlertTriangle, label: "REDACT" },
  HITL_HOLD: { color: "#8B5CF6", bg: "rgba(139, 92, 246, 0.16)", icon: PauseCircle, label: "HITL_HOLD" },
  TAINTED: { color: "#F97316", bg: "rgba(249, 115, 22, 0.16)", icon: ShieldOff, label: "TAINTED" },
  SHADOW: { color: "#06B6D4", bg: "rgba(6, 182, 212, 0.16)", icon: Eye, label: "SHADOW" },
  SKIP: { color: "#94A3B8", bg: "rgba(148, 163, 184, 0.12)", icon: SkipForward, label: "SKIP" },
};

export function VerdictBadge({ verdict }: { verdict: string }) {
  const spec = BADGE_MAP[verdict] ?? BADGE_MAP.BLOCK;
  const Icon = spec.icon;
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md font-mono-num text-xs font-semibold border"
      style={{ color: spec.color, backgroundColor: spec.bg, borderColor: spec.color }}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{spec.label}</span>
    </span>
  );
}
