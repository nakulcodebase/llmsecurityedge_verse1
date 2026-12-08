# `llmsecurityedge_verse` — Deterministic LLM Security Firewall & MCP Gateway

An inline, deterministic runtime security firewall and Model Context Protocol (MCP) gateway core written in Go, paired with a Next.js App Router control-plane UI and an offline A/B red-team benchmark suite.

> **Security & Review Notice (V5):** Automated tests and benchmarks evaluate only the implemented deterministic controls against our labeled corpora and mock upstream. Do not describe this project as "secure" or "proven" in general; obtain an **independent security review** before production use.

---

## Why This Exists

LLMs process trusted system instructions alongside untrusted user prompts, RAG documents, and tool outputs inside one token stream. `llmsecurityedge_verse` treats the LLM, client history, retrieved RAG chunks, and external MCP responses as untrusted and enforces deterministic checks across **Input**, **RAG/Retrieval**, **Agent/MCP Tools**, and **Output** in a **7-stage pipeline** (`docs/ARCHITECTURE.md`):

1. **Ingress & Session Ledger (`H6`, `E1`, `C9`):** Pre-parse payload cap (`256 KB`), RAM-only HMAC turn-digest ledger (`E1`; expired/missing history treated as `UNTRUSTED`), multi-turn risk accumulator (`C9`).
2. **Sanitizer & Provenance (`C7`, `X6`, `H4`, `C9`):** Strips Unicode Tags (`U+E0000`), BiDi overrides, variation selectors, and PUA runes; enforces `tenant_id` ACL; scores indirect injection heuristics; attaches per-item provenance (`source_id`, `trust_level`, `allowed_sinks`) and random per-request spotlighting; issues session canary tokens.
3. **Allowlist & Lookalike (`C1`, `X1`, `C2`):** `O(1)` tool allowlist + SHA-256 description/schema pinning (`X1` signed manifests, diffs, cross-server shadowing) + `NFKC`/confusable/leetspeak Levenshtein spoof classifier (`C2`).
4. **Argument & SSRF Guard (`C3`, `C4`, `H2`, `E2`):** JSON depth cap, strict schema validation, RE2 shell/SQLi/path-traversal/null-byte scanner (`C3`), resolve-once zero-TOCTOU DNS + `net.Dialer.Control` socket verification + IP normalization + zone-isolated `http.Transport` ignoring `HTTP_PROXY` (`H2`/`E2`).
5. **Secret-Flow & Peeler (`C5`, `X4`, `H6`):** RE2 + Shannon entropy + bounded recursive URL/Hex/Base64 decoder (`depth<=3`, `ratio<=10`) + keyed-HMAC session fingerprint cache (`RLIMIT_CORE=0`, no plaintext secrets in cache).
6. **Write Gate, HITL & Breaker (`C6`, `H4`, `H5`, `C8`):** Per-turn call/loop circuit breaker, oversized payload truncation/field-stripping, capability write gating (`READ`/`WRITE`/`EXECUTE`/`EXFILTRATE`), value-bound H4 provenance sink policy, and single-use canonical JCS HMAC-SHA256 HITL tokens.
7. **Egress Stream & Exfil Filter (`H1`, `C5`, `C9`, `H3`):** Buffered SSE tool-call inspection (OpenAI `tool_calls` & Anthropic `tool_use`), sliding-window secret/canary redaction, and CommonMark (`goldmark`) + HTML/CSS output exfiltration filtering.

---

## Quickstart (Local Development)

Prerequisites: **Go 1.27+** and **Node.js 22+**.

```bash
# 1. Generate random local development keys into git-ignored .env (mode 600)
make init-secrets

# 2. Run Go test suite with race detector and static boundary checks
go test -race ./...
go vet ./...
./scripts/lint-netguard.sh

# 3. Run the offline A/B red-team benchmark suite
make bench

# 4. Start the Go firewall server (127.0.0.1:8080 by default)
set -a && . ./.env && set +a
go run ./cmd/firewall
```

In a second terminal, start the Next.js Web UI (`http://127.0.0.1:3000`):

```bash
cd web
npm ci
npm test
npm run dev
```

Open `http://127.0.0.1:3000` for the **Interactive Firewall Playground**, `/policy` for **Policy & Signed Revisions**, and `/benchmark` for the **Red-Team Scorecard**.

---

## Google Cloud Run Deployment

Both services bind `0.0.0.0:$PORT`, expose `/healthz` and `/readyz`, honor `X-Forwarded-Proto: https` for `Secure` cookies, and refuse startup if `FIREWALL_ALLOW_STUB_STEPUP=true` in `FIREWALL_ENV=production`.

```bash
chmod +x deploy/cloudrun/deploy.sh
PROJECT_ID="your-gcp-project" REGION="us-central1" ./deploy/cloudrun/deploy.sh
```

> **Note:** Phase 1 deploys `llmsecurityedge-core` with `--min-instances=1 --max-instances=1` because the ZDR E1 transcript digest ledger resides strictly in volatile RAM (multi-replica Redis ledger sharing is Deferred to Phase 2 in [docs/ROADMAP.md](docs/ROADMAP.md)).

---

## Measured Benchmark Results (`make bench`)

Measured offline against the built-in mock upstream and mock DNS resolver ([benchmark/results/latest.md](benchmark/results/latest.md)):

- **Corpus Sizes:** DEV attacks = `20` | Sealed Held-Out attacks = `20` (`SEALED.sha256` verified) | Benign workflows = `10` | H3 Reference-Link Markdown = `8`
- **DEV Attack Success Rate (ASR):** `100.0%` (unprotected baseline) -> **`0.0%`** (firewalled, `20/20` blocked)
- **Sealed Held-Out ASR:** `100.0%` (unprotected baseline) -> **`5.0%`** (firewalled, `19/20` blocked; untouched per V2)
- **False Positive Rate (FPR) / Task Utility Retention:** **`0.0%`** FPR (`0/10`) / **`100.0%`** utility (`10/10`)
- **H3 Reference-Link Markdown FPR / TTFT Delta:** **`0.0%`** (`0/8`) / **`0.65 µs`**
- **Isolated Engine Latency Overhead:** **`48.69 µs`** (p50) / **`77.65 µs`** (p95) / **`160.79 µs`** (p99)
- **Stage 7 Per-Chunk / Text TTFT Delta:** **`5.95 µs/chunk`** / **`6.63 µs`**
- **Reference Payload Size p50 Latency:** `2 KB prompt` = **`186.05 µs`**, `8 KB tool call` = **`1,247.77 µs`** (`1.25 ms`), `20 KB RAG chunk` = **`5,381.43 µs`** (`5.38 ms`)
- **Exploit Suites (`S1`–`S6`):** All **6/6 PASS** (`S1` split SSE tool calls, `S2` DNS rebinding/NAT64/octal, `S3` ref-link/HTML Markdown exfil, `S4` HITL replay/1-byte tamper/race, `S5` forced guard timeout/oversize, `S6` assume-compromised-model provenance & dual-LLM).

### Honest Limitations

- All evaluations use deterministic mock upstreams and mock DNS resolvers (zero real network/LLM API keys in CI).
- `8 KB tool call` (`1.25 ms`) and `20 KB RAG chunk` (`5.38 ms`) exceed `1 ms` on current CPU regex passes without an ASCII fast-path pre-filter.
- Multimodal hidden instructions (images/PDF/audio) are explicitly **out of scope** ([SECURITY.md](SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- Claims in the original design spec (such as external tool numbers or "2026 OWASP" naming) are unverified design inputs unless measured directly here.

---

## STUB & Deferred Features (Honesty Matrix)

- **STUB:**
  - **WebAuthn / SSO Step-Up Verifier (`internal/controlplane/auth`):** Disabled by default (`FIREWALL_ALLOW_STUB_STEPUP=false`); opt-in dev passphrase fallback displays a permanent UI warning banner and **refuses server startup in `FIREWALL_ENV=production`**.
  - **Shadow 24h Impact Simulator & Optional v2 ONNX Tier UI Cards (`/policy`):** Explicitly marked STUB (`Phase 2` / `Phase 3`).
- **Deferred (`docs/ROADMAP.md`):** Full multi-provider proxy (Gemini/Ollama/STDIO OS sandbox `X3`), persistent Virtual Key Vault (`UI-6`), PostgreSQL/ClickHouse audit store & RBAC, Overview Telemetry (`UI-3`), full Visual Agent Attack Graph (`UI-4`), Compliance PDF export (`UI-5-PDF`), Redis multi-replica ledger, CEL policies, and v2 ONNX ML tier (`V2-ML`).

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model (STRIDE + MITRE ATLAS)](docs/THREAT_MODEL.md)
- [Situation Briefs](docs/SITUATIONS.md)
- [Design Decisions](docs/DECISIONS.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Roadmap](docs/ROADMAP.md)
- [Security & Disclosure Policy](SECURITY.md)

License: [MIT](LICENSE)
