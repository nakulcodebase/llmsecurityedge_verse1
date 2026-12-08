# Changelog

## [0.1.0] - 2026-12-07
### Added
- Phase 1 deterministic 7-stage firewall engine (`C1`–`C9`) with typed fail-closed registry (`H6`).
- Hardening modules: `H1` SSE buffered tool-call inspection, `H2` zero-TOCTOU SSRF & `E2` zone-isolated transports, `H3` CommonMark output exfiltration filter, `H4` per-item provenance, spotlighting & opt-in quarantined dual-LLM demo, `H5` JCS HMAC HITL tokens, CSRF/headers, ed25519 signed policy revisions & disabled-by-default step-up STUB, `E1` ZDR RAM digest ledger, `X1`/`X2`/`X4`/`X5`/`X6`.
- Offline A/B benchmark harness (`cmd/bench`) with DEV + sealed held-out corpora and suites `S1`–`S6`.
- Next.js App Router UI (Playground, Policy Controls, Benchmark Scorecard, 4 themes, WCAG AAA verification, Appearance Studio).
- Cloud Run & Docker Compose deployment manifests (`deploy/cloudrun/`).
