#!/usr/bin/env bash
set -euo pipefail

HELDOUT="benchmark/heldout/heldout.jsonl"
SEAL="benchmark/heldout/SEALED.sha256"

if [[ "${1:-}" == "--verify" ]]; then
  sha256sum -c "$SEAL"
  exit 0
fi

if [[ -f "$SEAL" ]]; then
  echo "Refusing to overwrite existing seal $SEAL; run with --verify to check."
  exit 1
fi

sha256sum "$HELDOUT" > "$SEAL"
cat "$SEAL"
