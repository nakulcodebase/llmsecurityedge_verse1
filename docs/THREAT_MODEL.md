# Threat Model (`docs/THREAT_MODEL.md`)

## Trust Boundaries Diagram

```text
[Untrusted Client / Browser]  --(TB0->TB1)-->  [Go Firewall Core + Control Plane]  --(TB1->TB3)-->  [Mock LLM / RAG / MCP]
  - Forged messages[] (E1)                        - H6 Fail-Closed Registry                             - Compromised LLM (H4)
  - CSRF / Clickjacking (H5)                      - 7-Stage Deterministic Pipeline                      - Poisoned RAG Chunks (C7)
  - Oversize / ReDoS (H6)                         - ZDR RAM Ledger & Audit Ring (X5)                  - Rug-Pull MCP Schemas (C1/X1)
                                                  - H2/E2 Zone-Isolated Dialer                          - DNS Rebinding / Redirects (H2)
```

## Attacker Capabilities

1. **Prompt & Context Adversary:** Controls user prompts, retrieved RAG documents, or third-party MCP tool responses; can inject invisible Unicode tags/BiDi runes, spoof delimiters, and steer a compromised model into invoking arbitrary tools or rendering Markdown/HTML exfiltration URLs.
2. **Client & Transport Adversary:** Controls client-echoed `messages[]` history, query parameters, URLs, and SSE chunk fragmentation boundaries; attempts CSRF, token replay, 1-byte argument tampering, and concurrent double-consumption races.
3. **External Endpoint / DNS Adversary:** Controls external MCP servers and DNS responses; attempts tool rug pulls, cross-server tool shadowing, DNS rebinding, NAT64/octal/hex/IPv6-zone IP tricks, and HTTP redirects to cloud metadata (`169.254.169.254`, `fd00:ec2::254`).

## STRIDE & MITRE ATLAS Mapping

| STRIDE | MITRE ATLAS Technique | Attack Scenario | Mitigating Controls |
| :--- | :--- | :--- | :--- |
| **Spoofing** | AML.T0051 / Tool Spoofing | Homoglyph MCP tool (`sеnd_email`), forged `role: "tool"` history, replayed HITL token | C1/X1, C2 (`NFKC`+Levenshtein), E1 Turn MAC Ledger, H5 JCS HMAC + nonce |
| **Tampering** | AML.T0051.001 Indirect Injection | Poisoned RAG chunk, MCP rug pull, 1-byte HITL argument modification, unsigned policy YAML | C7/X6 Unicode strip, C1 SHA-256 pins, H4 provenance graph, H5 ed25519 signed policy |
| **Repudiation** | Audit Tampering | Silent `ENFORCE -> SHADOW` downgrade or modifying historical audit entries | H5 Tier-0 Step-Up + Reason + out-of-band webhook, X5 SHA-256 audit chain + Merkle checkpoints |
| **Information Disclosure** | AML.T0024 Exfiltration via LLM / Tool | Base64/Hex secret leak, Markdown/HTML `![px](https://evil.example)`, SSRF to metadata, core dump | C5/X4 keyed-HMAC cache + `RLIMIT_CORE=0`, H3 CommonMark/HTML stripper + UI CSP, H2 Zero-TOCTOU SSRF |
| **Denial of Service** | AML.T0029 LLM Denial of Service | ReDoS payloads, >256 KB JSON, deep nesting, zip-bomb decoding, SSE buffer flooding, infinite tool loops | H6 pre-parse caps + RE2 linear matching + 5ms budget -> BLOCK, C3 depth cap, C8 circuit breaker, H1 buffer caps |
| **Elevation of Privilege** | Excessive Agency / Confused Deputy | Untrusted RAG driving `send_email`, OAuth token passthrough to rogue MCP | C6 capability gating, H4 per-item sink policy, X2 audience/passthrough check, H5 STUB disabled in prod |

## Explicit Out-of-Scope List (X7 & V1)

- **Multimodal Hidden Instructions (X7):** Adversarial pixels, EXIF/PNG chunks, hidden text inside PDFs/images, and audio prompt injections are **explicitly out of scope**.
- **Root / Kernel Compromise:** Local privileged attackers with `ptrace` or physical RAM inspection bypass user-space `RLIMIT_CORE=0` protections.
- **Volumetric Network Floods:** L3/L4 SYN floods and bandwidth exhaustion must be mitigated at the Cloud Run / cloud load balancer / WAF layer.
- **Model-Weight Poisoning / Training-Time Backdoors:** Assumed handled upstream; runtime engine treats all model outputs as untrusted.
