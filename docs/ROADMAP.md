# Product Roadmap (`docs/ROADMAP.md`)

Per project scope rules, Blueprint Phases 2 and 3 appear strictly in this roadmap (never as half-built code).

## Phase 2 — Control Plane & Multi-Tenant Scale (Deferred)

| Traceability ID | Feature | Notes |
| :--- | :--- | :--- |
| **BE-GW-FULL** | Multi-provider drop-in proxy (Gemini, Ollama/vLLM, full MCP STDIO & WebSocket transports) | Phase 1 covers OpenAI & Anthropic HTTP/SSE endpoints + mock MCP demo. |
| **X3** | STDIO MCP OS sandbox (seccomp/gVisor isolation, no network, read-only rootfs, cgroup CPU/RAM caps) | Required before executing arbitrary local STDIO MCP binaries. |
| **BE-VKEY / X2-VAULT** | Persistent scoped Virtual Key Vault + OAuth 2.1 scope narrowing UI (`UI-6`) | Phase 1 implements X2 audience/passthrough validation and SHA-256 key hashing helpers. |
| **H5-WEBAUTHN** | Full WebAuthn / FIDO2 passkey & enterprise SSO (OIDC/SAML) integration | Phase 1 uses a disabled-by-default STUB interface (`FIREWALL_ALLOW_STUB_STEPUP=false`, refused in production). |
| **E1-REDIS / BE-REDIS** | Multi-replica distributed session digest ledger & exact/semantic Redis cache | Phase 1 uses RAM-only single-instance ledger (`--max-instances=1` on Cloud Run). |
| **BE-AUDIT-RBAC / X5** | Persistent PostgreSQL / ClickHouse audit sink + Auditor vs. Admin RBAC | Phase 1 uses a RAM-only hash-chained ring buffer with ed25519 Merkle checkpoints. |
| **BE-RETENTION** | Per-attribute retention timers (SOC 2, HIPAA, GDPR, EU AI Act Art. 12) | Phase 1 enforces uniform 15-minute volatile RAM TTL under ZDR. |
| **BE-CEL** | CEL policy expression engine alongside YAML | Phase 1 uses validated YAML + JSON Schema (`policy/default.yaml`). |
| **UI-3 / UI-4 / UI-4-FP** | Overview Telemetry Dashboard, full Visual Agent Attack Graph, multi-reviewer HITL Queue, One-Click Scoped FP Exception generator | Phase 1 delivers H4 per-item provenance tags and minimal HITL approval card in Playground (`UI-1`). |

## Phase 3 — Scale & Enterprise ML Tier (Deferred)

| Traceability ID | Feature | Notes |
| :--- | :--- | :--- |
| **V2-ML** | Optional local quantized ONNX ML classifiers (Presidio, ShieldGemma, Llama Guard / Qwen3Guard) + reversible PII tokenization | Opt-in non-hot-path tier; must include SHA-256 ONNX model hash verification (**X8**). |
| **UI-5-PDF** | Compliance PDF export for Red-Team Scorecard | Phase 1 exports JSON and Markdown reports. |
| **BE-OTEL** | Full OpenTelemetry distributed tracing & external SIEM streaming | Phase 1 implements the `BoundedFailOpen` registry slot & degraded-mode alert mechanism. |
