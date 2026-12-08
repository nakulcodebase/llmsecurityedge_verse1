# Architecture (`docs/ARCHITECTURE.md`)

`llmsecurityedge_verse` separates the deterministic security control plane from the probabilistic LLM/agent data plane across four explicit boundaries: **Input**, **RAG/Retrieval**, **Agent/MCP Tools**, and **Output**.

## 7-Stage Deterministic Pipeline

| Stage | Controls & Hardening | Role |
| :--- | :--- | :--- |
| **1. Ingress & Ledger** | H6 pre-parse cap, E1 RAM digest ledger, C9 session risk | Rejects >256 KB raw requests pre-parse, verifies client `messages[]` integrity against signed turn MACs (marking missing/expired history `UNTRUSTED`), blocks sessions over multi-turn risk threshold. |
| **2. Sanitizer & Provenance** | C7, X6, H4, C9 canary | Strips U+E0000 Unicode Tags, BiDi overrides, variation selectors, and PUA runes; enforces `tenant_id` ACL; scores indirect injection heuristics; attaches H4 per-item provenance & random spotlighting markers; issues per-session canary token. |
| **3. Allowlist & Lookalike** | C1, X1, C2 | `O(1)` tool allowlist + SHA-256 description/schema pin verification (rug-pull detection) + NFKC/confusable/leetspeak Levenshtein spoof classifier. |
| **4. Argument & SSRF Guard** | C3, C4, H2 | JSON depth cap (`<=16`), strict schema validation, RE2 shell/SQLi/traversal/null-byte scan, URL scheme/userinfo/port/subdomain caps, resolve-once public IP check + `net.Dialer.Control` socket verification. |
| **5. Secret-Flow & Peeler** | C5, X4, H6 | Pre-compiled RE2 + Shannon entropy (`>=4.5`) + bounded recursive URL/Hex/Base64 decoder (`depth<=3`, `ratio<=10`) + keyed-HMAC session fingerprint cache (`RLIMIT_CORE=0`). |
| **6. Write Gate & Breaker** | C6, H4, H5, C8 | Per-turn max calls & canonical duplicate loop detection (`C8`), JSON field-stripping/truncation (`BE-SHAPE`), capability write gating (`READ`/`WRITE`/`EXECUTE`/`EXFILTRATE`) + H4 provenance sink check + H5 JCS HMAC single-use HITL token verification. |
| **7. Egress & Exfil Filter** | H1, C5, C9, H3 | Buffered SSE tool-call inspection (OpenAI & Anthropic), 96-char token-boundary sliding-window redaction & canary check, CommonMark (`goldmark`) + HTML/CSS output exfiltration filter. |

## Trust Boundaries & Network Isolation (E2 + Cloud Run)

- Every outbound zone (`LLM_UPSTREAM`, `MCP_OUTBOUND`, `WEBHOOK_SINK`) uses its own unshared `*http.Transport` with `Proxy: nil` (`HTTP_PROXY` ignored) and `net.Dialer.Control` socket validation.
- Docker Compose places `firewall-core` inside an `internal: true` bridge network (`docker-compose.yml`), and `deploy/k8s/networkpolicy.yaml` provides a Kubernetes egress backstop.
- Cloud Run deployments (`deploy/cloudrun/`) inject secrets via Secret Manager, enforce `FIREWALL_ENV=production` + `FIREWALL_ALLOW_STUB_STEPUP=false`, bind `0.0.0.0:$PORT`, and set `--max-instances=1` for Phase 1 RAM-only E1 ledger consistency.
