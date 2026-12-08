#!/usr/bin/env bash
set -euo pipefail

# E2 Static Boundary Check:
# Forbids unguarded outbound HTTP clients (http.DefaultClient, http.DefaultTransport,
# http.Get/Post/Head, or &http.Client{}) in production internal/ packages outside internal/netguard.

FAIL=0
while IFS= read -r file; do
  [[ "$file" == internal/netguard/* ]] && continue
  [[ "$file" == *_test.go ]] && continue
  if grep -nE 'http\.(DefaultClient|DefaultTransport|Get\(|Post\(|PostForm\(|Head\()|&http\.Client\{' "$file" >/dev/null 2>&1; then
    echo "E2 VIOLATION: unguarded outbound HTTP usage in $file (must use internal/netguard):"
    grep -nE 'http\.(DefaultClient|DefaultTransport|Get\(|Post\(|PostForm\(|Head\()|&http\.Client\{' "$file"
    FAIL=1
  fi
done < <(find internal -type f -name '*.go' 2>/dev/null || true)

if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
echo "[lint-netguard] PASS"
