# Contributing

1. Fork the repository and create a branch from `main`.
2. Never commit `.env`, private keys, or real API credentials (`./scripts/secret-scan.sh staged` must pass).
3. Follow TDD for any new control or hardening rule: write failing adversarial + benign tests first, verify with `go test -race ./...` and `go vet ./...`.
4. Update `docs/SITUATIONS.md` and `docs/DECISIONS.md` for any new security control or architectural trade-off.
5. Never tune rules against `benchmark/heldout/heldout.jsonl` (`./scripts/seal-heldout.sh --verify` must pass).
