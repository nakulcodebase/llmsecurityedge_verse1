## Summary
- What does this PR change and which control (`C1`–`C9`) or hardening item (`H1`–`H6`, `E1`–`E2`, `X1`–`X8`) does it affect?

## Security & Verification Checklist
- [ ] Failing adversarial + benign tests added first
- [ ] `go test -race ./...` and `go vet ./...` pass
- [ ] `./scripts/lint-netguard.sh` and `./scripts/secret-scan.sh staged` pass
- [ ] `./scripts/seal-heldout.sh --verify` passes (`heldout.jsonl` untouched)
- [ ] Updated `docs/SITUATIONS.md` / `docs/DECISIONS.md` if behavior or trade-offs changed
