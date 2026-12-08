#!/usr/bin/env bash
set -euo pipefail

# One-command Google Cloud Run deployment script for llmsecurityedge_verse (core + web).
# Usage: PROJECT_ID=my-gcp-project REGION=us-central1 ./deploy/cloudrun/deploy.sh

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID}"
REGION="${REGION:-us-central1}"
REPO="llmsecurityedge"

echo "==> Configuring project ${PROJECT_ID} (${REGION})"
gcloud config set project "${PROJECT_ID}"
gcloud services enable run.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com

if ! gcloud artifacts repositories describe "${REPO}" --location="${REGION}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${REPO}" --repository-format=docker --location="${REGION}"
fi

PROJECT_NUM="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
RUNTIME_SA="${PROJECT_NUM}-compute@developer.gserviceaccount.com"

# Provision random secrets in Secret Manager and grant Cloud Run runtime SA read access (never printed)
for sec in fw-hitl-hmac-key fw-session-mac-key fw-policy-sign-seed fw-audit-sign-seed; do
  if ! gcloud secrets describe "${sec}" >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\n' | gcloud secrets create "${sec}" --data-file=-
  fi
  gcloud secrets add-iam-policy-binding "${sec}" \
    --member="serviceAccount:${RUNTIME_SA}" \
    --role="roles/secretmanager.secretAccessor" >/dev/null
done

CORE_IMG="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/core:latest"
WEB_IMG="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/web:latest"

echo "==> Building images via Cloud Build"
gcloud builds submit --config deploy/cloudrun/cloudbuild.core.yaml --substitutions="_IMAGE=${CORE_IMG}" .
gcloud builds submit --config deploy/cloudrun/cloudbuild.web.yaml --substitutions="_IMAGE=${WEB_IMG}" .

echo "==> Deploying Core Firewall API to Cloud Run (max-instances=1 for Phase 1 ZDR RAM ledger)"
gcloud run deploy llmsecurityedge-core \
  --image "${CORE_IMG}" \
  --region "${REGION}" \
  --platform managed \
  --allow-unauthenticated \
  --min-instances=1 \
  --max-instances=1 \
  --set-env-vars="FIREWALL_ENV=production,FIREWALL_ALLOW_STUB_STEPUP=false,FIREWALL_ZDR_MODE=true,FIREWALL_POLICY_PATH=/app/policy/default.yaml" \
  --set-secrets="FIREWALL_HITL_HMAC_KEY=fw-hitl-hmac-key:latest,FIREWALL_SESSION_MAC_KEY=fw-session-mac-key:latest,FIREWALL_POLICY_SIGNING_SEED=fw-policy-sign-seed:latest,FIREWALL_AUDIT_SIGNING_SEED=fw-audit-sign-seed:latest"

CORE_URL="$(gcloud run services describe llmsecurityedge-core --region "${REGION}" --format='value(status.url)')"
echo "Core deployed at: ${CORE_URL}"

echo "==> Deploying Web UI to Cloud Run (proxying /api/fw/* internally to Core)"
gcloud run deploy llmsecurityedge-web \
  --image "${WEB_IMG}" \
  --region "${REGION}" \
  --platform managed \
  --allow-unauthenticated \
  --set-env-vars="FIREWALL_INTERNAL_URL=${CORE_URL},NEXT_PUBLIC_FIREWALL_URL=${CORE_URL}"

WEB_URL="$(gcloud run services describe llmsecurityedge-web --region "${REGION}" --format='value(status.url)')"
echo ""
echo "============================================"
echo "Cloud Run Deployment Complete:"
echo "  Web UI:       ${WEB_URL}"
echo "  Firewall API: ${CORE_URL}"
echo "============================================"
