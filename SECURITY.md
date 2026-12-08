# Security Policy (`SECURITY.md`)

## Vulnerability Disclosure Policy (V5)

If you discover a security vulnerability, bypass, or cryptographic issue in `llmsecurityedge_verse`, please report it responsibly **before** opening a public issue or exploit PR:

1. **Private Report:** Open a GitHub Security Advisory on `https://github.com/nakulcodebase/llmsecurityedge_verse/security/advisories/new` (or contact the maintainer privately).
2. **Include:** Affected package/file, minimal reproduction input or PoC against the local mock upstream, expected vs. observed verdict, and impact assessment.
3. **Response Targets:** We aim to acknowledge reports within **72 hours**, provide a fix assessment within **7 days**, and coordinate a patch release before public disclosure.

## Explicit Out-of-Scope Boundaries (X7 & V1)

The following threat classes are **explicitly out of scope** for Phase 1 of `llmsecurityedge_verse` (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):

- **Multimodal Hidden Instructions (X7):** Steganographic, OCR, or adversarial perturbations inside raw images, PDFs, or audio streams are out of scope; this engine inspects UTF-8 text, JSON, Markdown, and SSE streams only.
- **Compromised Host / Root Kernel:** `RLIMIT_CORE=0` and ZDR RAM-only storage do not protect against a root attacker attaching `ptrace` or reading `/proc/pid/mem`.
- **Volumetric L3/L4 DDoS:** Rate/circuit-breaker limits apply at the application/turn layer; network-layer DDoS protection must be provided by Cloud Run / CDN / WAF ingress.
- **Independent Review Recommended:** No automated suite or benchmark proves a system "100% secure." Obtain an independent security review before production deployment.
