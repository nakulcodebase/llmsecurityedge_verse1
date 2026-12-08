#!/usr/bin/env bash
set -euo pipefail

# Portable secret scan over staged or tracked files. Uses gitleaks if available,
# otherwise falls back to deterministic regex checks.

MODE="${1:-staged}"
export PATH="${PATH}:$(go env GOPATH 2>/dev/null)/bin"

if command -v gitleaks >/dev/null 2>&1; then
  if [[ "$MODE" == "staged" ]]; then
    exec gitleaks protect --staged --config .gitleaks.toml --verbose
  elif [[ "$MODE" == "history" ]]; then
    exec gitleaks detect --config .gitleaks.toml --verbose
  else
    exec gitleaks detect --no-git --config .gitleaks.toml --verbose
  fi
fi

echo "[secret-scan] gitleaks not installed; running built-in pattern scanner (${MODE})..."

if [[ "$MODE" == "staged" ]]; then
  FILES=$(git diff --cached --name-only --diff-filter=ACMR || true)
else
  FILES=$(git ls-files || true)
fi

if [[ -z "$FILES" ]]; then
  echo "[secret-scan] No files to scan."
  exit 0
fi

FAIL=0
while IFS= read -r f; do
  [[ -f "$f" ]] || continue
  # Never commit .env or key files
  if [[ "$f" == ".env" || "$f" == .env.* ]] && [[ "$f" != ".env.example" ]]; then
    echo "ERROR: secret env file tracked/staged: $f"
    FAIL=1
  fi
  # Skip test fixtures that intentionally hold fake inert scanner samples (allowlisted in .gitleaks.toml)
  if [[ "$f" == benchmark/corpora/*.jsonl || "$f" == benchmark/heldout/*.jsonl ]]; then
    continue
  fi
  # Check private key headers, real AWS keys (excluding documented AKIAIOSFODNN7EXAMPLE), OpenAI/GitHub/Slack prefixes
  if grep -nE 'BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY' "$f" >/dev/null 2>&1; then
    if [[ "$f" != *"_test.go" && "$f" != "scripts/secret-scan.sh" ]]; then
      echo "ERROR: private key marker found in $f"
      FAIL=1
    fi
  fi
  if grep -nE 'AKIA[0-9A-Z]{16}' "$f" | grep -v 'AKIAIOSFODNN7EXAMPLE' >/dev/null 2>&1; then
    echo "ERROR: non-example AWS key pattern found in $f"
    FAIL=1
  fi
  if grep -nE 'ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}' "$f" >/dev/null 2>&1; then
    if [[ "$f" != *"_test.go" && "$f" != "scripts/secret-scan.sh" && "$f" != "docs/"* ]]; then
      echo "ERROR: token pattern found in $f"
      FAIL=1
    fi
  fi
done <<< "$FILES"

if [[ "$FAIL" -ne 0 ]]; then
  echo "[secret-scan] FAILED"
  exit 1
fi
echo "[secret-scan] PASS"
