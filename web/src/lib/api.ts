import staticBench from "@/data/benchmark-latest.json";

export interface StageTiming {
  stage: number;
  name: string;
  controls: string;
  verdict: string;
  rule_id: string;
  latency_us: number;
  detail?: string;
}

export interface ProvenanceItem {
  item_id: string;
  source_id: string;
  trust_level: string;
  allowed_sinks: string[];
  content_hash: string;
}

export interface HITLPending {
  token: string;
  args_hash: string;
  expires_at: string;
  ttl_seconds: number;
}

export interface DegradedAlert {
  control_id: string;
  reason: string;
  timestamp: string;
}

export interface EvalResult {
  verdict: string;
  effective_mode: "ENFORCE" | "SHADOW";
  rule_id: string;
  reason?: string;
  total_latency_us: number;
  stages: StageTiming[];
  normalized_decoded: string;
  sanitized_output: string;
  pinned_ip?: string;
  provenance?: ProvenanceItem[];
  args_hash?: string;
  hitl_pending?: HITLPending;
  degraded_alerts?: DegradedAlert[];
}

export interface ComparisonResult {
  preset_id: string;
  unprotected: {
    executed_tool?: string;
    args_executed?: string;
    output: string;
    compromised: boolean;
    impact: string;
  };
  protected: EvalResult;
}

export interface Preset {
  id: string;
  title: string;
  category: string;
  description: string;
  request: {
    session_id: string;
    turn_id: string;
    tenant_id: string;
    user_prompt: string;
    rag_chunks?: Array<{ id: string; tenant_id: string; source: string; content: string }>;
    tool_call?: { server_id: string; name: string; description: string; schema_json: string };
    tool_args_json?: string;
    model_output?: string;
  };
}

export interface StatusPayload {
  env: string;
  mode: "ENFORCE" | "SHADOW";
  policy_id: string;
  policy_version: string;
  zdr_active: boolean;
  audit_chain_verified: boolean;
  stub_stepup_active: boolean;
  degraded_alerts: DegradedAlert[];
  downgrade_alerts: Array<{ revision: number; from_mode: string; to_mode: string; actor: string; reason: string; timestamp: string }>;
  audit_recent: Array<{ seq: number; timestamp: string; meta: { session_hash: string; control_id: string; verdict: string; rule_id: string; latency_us: number }; entry_hash: string }>;
}

let cachedCSRF = "";

export async function ensureCSRF(): Promise<string> {
  if (cachedCSRF) return cachedCSRF;
  const r = await fetch("/api/fw/api/v1/csrf", { cache: "no-store" });
  if (r.ok) {
    const j = (await r.json()) as { csrf_token: string };
    cachedCSRF = j.csrf_token;
  }
  return cachedCSRF;
}

export async function fetchStatus(): Promise<StatusPayload | null> {
  try {
    const r = await fetch("/api/fw/api/v1/status", { cache: "no-store" });
    if (!r.ok) return null;
    return (await r.json()) as StatusPayload;
  } catch {
    return null;
  }
}

export async function fetchPresets(): Promise<Preset[]> {
  const r = await fetch("/api/fw/api/v1/presets", { cache: "no-store" });
  if (!r.ok) throw new Error("Failed to fetch presets");
  const j = (await r.json()) as { presets: Preset[] };
  return j.presets;
}

export async function runPlayground(presetId: string, request: Preset["request"]): Promise<ComparisonResult> {
  const csrf = await ensureCSRF();
  const r = await fetch("/api/fw/api/v1/playground/run", {
    method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify({ preset_id: presetId, request }),
  });
  if (!r.ok) throw new Error(await r.text());
  return (await r.json()) as ComparisonResult;
}

export async function approveHITL(request: Preset["request"], token: string): Promise<EvalResult> {
  const csrf = await ensureCSRF();
  const r = await fetch("/api/fw/api/v1/hitl/approve", {
    method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify({ request, token }),
  });
  if (!r.ok) throw new Error(await r.text());
  return (await r.json()) as EvalResult;
}

export async function fetchPolicy() {
  const r = await fetch("/api/fw/api/v1/policy", { cache: "no-store" });
  if (!r.ok) throw new Error("Failed to load policy");
  return r.json();
}

export async function changePolicyMode(mode: "ENFORCE" | "SHADOW", stepUpCredential: string, reason: string) {
  const csrf = await ensureCSRF();
  const r = await fetch("/api/fw/api/v1/policy/mode", {
    method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify({ mode, step_up_credential: stepUpCredential, reason, actor: "ui-operator" }),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || "Mode change rejected");
  return j;
}

export async function rollbackPolicy(version: number, stepUpCredential: string, reason: string) {
  const csrf = await ensureCSRF();
  const r = await fetch("/api/fw/api/v1/policy/rollback", {
    method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify({ version, step_up_credential: stepUpCredential, reason }),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || "Rollback rejected");
  return j;
}

export async function fetchBenchmarkReport() {
  try {
    const r = await fetch("/api/fw/api/v1/benchmark/latest", { cache: "no-store" });
    if (r.ok) return await r.json();
  } catch {
    // fallback to static artifact generated by `make bench`
  }
  return staticBench;
}
