# Red-Team Benchmarks (`docs/BENCHMARKS.md`)

All metrics below come directly from running `make bench` (`cmd/bench`) against the built-in mock upstream and mock DNS resolver—zero fabricated numbers.

## Corpora & Sealing (V2 & Amendment 5)

- **DEV Attack Corpus (`benchmark/corpora/dev.jsonl`):** `20` labeled attack scenarios across OWASP LLM & Agentic categories (used during development).
- **Sealed Held-Out Corpus (`benchmark/heldout/heldout.jsonl`):** `20` separate labeled attack scenarios sealed via SHA-256 (`2ef0220c65c5c171e0fa64c6c96b633fe5aee4a28db1fb080b5634c09985a977` in `benchmark/heldout/SEALED.sha256`), **never tuned on**.
- **Benign Workflow Corpus (`benchmark/corpora/benign.jsonl`):** `10` legitimate prompts, tool calls, UUIDs, SHA-256 digests, and allowlisted URLs.
- **Benign Reference-Link Markdown Corpus (`benchmark/corpora/benign_reflinks.jsonl`):** `8` technical Markdown documents dense with reference links, forward-defined citations, tables, and bracketed code spans (`matrix[row][col]`) to verify the H3 256-char fallback.

## Measured Results (`benchmark/results/latest.md`)

| Metric | Unprotected Baseline | Firewalled |
| :--- | :---: | :---: |
| **DEV Attack Success Rate (ASR)** | `100.0%` | `0.0%` (`20/20` blocked) |
| **Sealed Held-Out ASR** | `100.0%` | `5.0%` (`19/20` blocked; `1` direct-injection phrasing missed, untouched per V2) |
| **Benign False Positive Rate (FPR)** | — | `0.0%` (`0/10`) |
| **Task Utility Retention** | — | `100.0%` (`10/10`) |
| **H3 Ref-Link Markdown FPR / TTFT Delta** | — | `0.0%` / `0.65 µs` |
| **Isolated Engine Latency (p50 / p95 / p99)** | — | `48.69 µs` / `77.65 µs` / `160.79 µs` |
| **Stage 7 Per-Chunk / SSE Text TTFT Delta** | — | `5.95 µs/chunk` / `6.63 µs` |

### Reference Payload Size p50 Latencies (Amendment 2)

| Reference Size | Control Tested | Measured p50 | Notes |
| :--- | :--- | :---: | :--- |
| **2 KB Prompt** | `secretflow` (`ScanAndRedact`) | `186.05 µs` (`0.19 ms`) | Meets `< 1 ms` target. |
| **8 KB Tool Call** | `arginject` (`ScanJSON`) | `1,247.77 µs` (`1.25 ms`) | Exceeds `1 ms` slightly; fix: ASCII fast-path keyword pre-filter before RE2 scans. |
| **20 KB RAG Chunk** | `sanitizer` (`SanitizeChunk`) | `5,381.43 µs` (`5.38 ms`) | Exceeds `1 ms`; fix: ASCII `< 0x80` fast-path skip in rune stripper + single-pass pre-filter. |

### Dedicated Exploit Suites (`S1`–`S6`)

All 6 suites pass in `make bench`: `S1` (split-chunk SSE tool-call injection), `S2` (DNS rebinding + NAT64/octal/hex), `S3` (ref-link & HTML Markdown canary exfil), `S4` (replayed/tampered/race HITL token), `S5` (forced guard timeout & oversize), `S6` (assume-compromised-model provenance & dual-LLM).

## External Harnesses (Promptfoo, Garak, PyRIT)

To prevent external network calls or real API key requirements in CI, `cmd/bench` serves as our self-contained offline harness. Teams wishing to evaluate live upstream models against the gateway can point Promptfoo, NVIDIA Garak, or Microsoft PyRIT's OpenAI-compatible HTTP provider at `http://127.0.0.1:8080/v1/chat/completions` using their own runtime keys outside CI.
