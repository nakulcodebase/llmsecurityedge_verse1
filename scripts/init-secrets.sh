#!/usr/bin/env bash
set -euo pipefail

# Generates random local development keys into git-ignored .env without printing them.
ENV_FILE=".env"

if [[ -f "$ENV_FILE" && "${FORCE:-0}" != "1" ]]; then
  echo ".env already exists. Refusing to overwrite (set FORCE=1 to regenerate)."
  exit 0
fi

gen_hex32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

HITL_KEY="$(gen_hex32)"
POLICY_SEED="$(gen_hex32)"
SESSION_KEY="$(gen_hex32)"
AUDIT_SEED="$(gen_hex32)"
STEPUP_PASS="$(gen_hex32)"

umask 077
cat > "$ENV_FILE" <<EOF
# Auto-generated local dev secrets (git-ignored). Do NOT commit.
FIREWALL_ENV=development
FIREWALL_ADDR=127.0.0.1:8080
FIREWALL_POLICY_PATH=policy/default.yaml
FIREWALL_ZDR_MODE=true
UPSTREAM_API_KEY=mock-local-upstream-only
FIREWALL_HITL_HMAC_KEY=${HITL_KEY}
FIREWALL_POLICY_SIGNING_SEED=${POLICY_SEED}
FIREWALL_SESSION_MAC_KEY=${SESSION_KEY}
FIREWALL_AUDIT_SIGNING_SEED=${AUDIT_SEED}
FIREWALL_ALLOW_STUB_STEPUP=false
FIREWALL_STEPUP_DEV_PASSPHRASE=${STEPUP_PASS}
FIREWALL_DOWNGRADE_WEBHOOK_URL=http://127.0.0.1:8080/api/v1/internal/downgrade-sink
NEXT_PUBLIC_FIREWALL_URL=http://127.0.0.1:8080
EOF
chmod 600 "$ENV_FILE"
echo "Generated random local dev secrets in ${ENV_FILE} (mode 600)."
