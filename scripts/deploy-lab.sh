#!/usr/bin/env bash
# Deploy the AI Model Security lab end-to-end.
#
# Flow:
#   1. Ensure providers registered
#   2. Create RG
#   3. Optionally enable Defender CSPM + Defender for AI Services while
#      preserving existing subscription plan extensions
#   4. Toggle AI model security on; prompt evidence requires separate consent
#   5. Deploy Bicep (AML workspace + dependencies)
#   6. Build payloads
#   7. Register payloads as models in AML workspace
#   8. Print follow-up verification steps
#
# Requires: az cli with ml extension, Python 3.11+, owner on the subscription.

set -euo pipefail

LOCATION="${LOCATION:-eastus2}"
RG="${RG:-ai-model-sec-lab-rg}"
SENTINEL_WS_ID="${SENTINEL_WS_ID:-}"
ENABLE_DEFENDER_PLANS="${ENABLE_DEFENDER_PLANS:-false}"
ENABLE_PROMPT_EVIDENCE="${ENABLE_PROMPT_EVIDENCE:-false}"
BUILD_TORCH_PAYLOAD="${BUILD_TORCH_PAYLOAD:-false}"
SECURITY_PRICING_API_VERSION="${SECURITY_PRICING_API_VERSION:-2025-10-01-preview}"
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for command_name in az jq python3; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "Required command not found: $command_name" >&2
    exit 1
  fi
done

for bool_name in ENABLE_DEFENDER_PLANS ENABLE_PROMPT_EVIDENCE BUILD_TORCH_PAYLOAD; do
  bool_value="${!bool_name}"
  if [[ "$bool_value" != "true" && "$bool_value" != "false" ]]; then
    echo "$bool_name must be exactly 'true' or 'false' (received: $bool_value)." >&2
    exit 1
  fi
done

if [[ "$ENABLE_PROMPT_EVIDENCE" == "true" && "$ENABLE_DEFENDER_PLANS" != "true" ]]; then
  echo "ENABLE_PROMPT_EVIDENCE=true requires ENABLE_DEFENDER_PLANS=true." >&2
  exit 1
fi

if [[ -z "$SENTINEL_WS_ID" ]]; then
  echo "SENTINEL_WS_ID is required; refusing to use a tenant-specific default." >&2
  echo "Export the full resource ID of a disposable Sentinel Log Analytics workspace." >&2
  exit 1
fi

if ! az extension show --name ml >/dev/null 2>&1; then
  echo "Azure CLI ML extension is required. Install it with: az extension add --name ml" >&2
  exit 1
fi

SUBSCRIPTION_ID="$(az account show --query id -o tsv)"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }

update_defender_plan() {
  local plan_name="$1"
  local enable_model_scanner="$2"
  local enable_prompt_evidence="$3"
  local plan_url current body

  plan_url="https://management.azure.com/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/pricings/${plan_name}?api-version=${SECURITY_PRICING_API_VERSION}"
  current=$(az rest --method GET --url "$plan_url" --only-show-errors -o json)

  # PUT replaces the pricing resource. Rebuild only its writable fields while
  # preserving every existing extension and its additional properties. The two
  # lab-owned components are upserted only when explicitly requested.
  body=$(jq \
    --arg enable_model_scanner "$enable_model_scanner" \
    --arg enable_prompt_evidence "$enable_prompt_evidence" \
    --from-file "$LAB_DIR/scripts/defender-pricing-update.jq" \
    <<<"$current")

  az rest \
    --method PUT \
    --url "$plan_url" \
    --body "$body" \
    --only-show-errors -o none
}

say "Verifying providers"
for ns in Microsoft.MachineLearningServices Microsoft.Security Microsoft.OperationalInsights Microsoft.Insights; do
  state=$(az provider show -n "$ns" --query registrationState -o tsv)
  if [[ "$state" != "Registered" ]]; then
    echo "Registering $ns (state=$state)"
    az provider register --namespace "$ns" --wait >/dev/null
  fi
done

say "Creating resource group $RG in $LOCATION"
az group create --name "$RG" --location "$LOCATION" --only-show-errors -o none

if [[ "$ENABLE_DEFENDER_PLANS" == "true" ]]; then
  say "Enabling billable Defender plans without replacing existing extensions"
  update_defender_plan "CloudPosture" "false" "false"

  if [[ "$ENABLE_PROMPT_EVIDENCE" == "true" ]]; then
    echo "Explicit consent recorded: suspicious prompt/response snippets may appear as alert evidence."
  else
    echo "Prompt-evidence configuration will be preserved exactly as currently configured."
  fi
  update_defender_plan "AI" "true" "$ENABLE_PROMPT_EVIDENCE"
else
  say "Leaving subscription-level Defender plans unchanged"
  echo "Set ENABLE_DEFENDER_PLANS=true only after reviewing Defender pricing."
  echo "Model scanning will not work unless Defender CSPM, Defender for AI Services,"
  echo "and the AI model security component are already enabled."
fi

say "Deploying Bicep infrastructure"
OUTPUTS=$(az deployment group create \
  --resource-group "$RG" \
  --template-file "$LAB_DIR/infra/main.bicep" \
  --parameters sentinelWorkspaceId="$SENTINEL_WS_ID" location="$LOCATION" \
  --query properties.outputs -o json)

WORKSPACE_NAME=$(echo "$OUTPUTS" | jq -r '.workspaceName.value')

say "Workspace: $WORKSPACE_NAME"

say "Building payloads"
PAYLOAD_DIR="$LAB_DIR/payloads"
if [[ ! -d "$PAYLOAD_DIR/.venv" ]]; then
  python3 -m venv "$PAYLOAD_DIR/.venv"
fi
"$PAYLOAD_DIR/.venv/bin/pip" install --quiet --requirement "$PAYLOAD_DIR/requirements.txt"
"$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_clean_model.py"
"$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_malicious_reduce.py"
"$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_secret_exposed.py"

if [[ "$BUILD_TORCH_PAYLOAD" == "true" ]]; then
  "$PAYLOAD_DIR/.venv/bin/pip" install --quiet torch --index-url https://download.pytorch.org/whl/cpu
  "$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_unsafe_torchscript.py"
fi

say "Registering models in AML workspace"
cd "$PAYLOAD_DIR/artifacts"
model_files=(clean_iris_rf.pkl malicious_reduce.pkl secret_exposed_model.pkl)
if [[ -f unsafe_torchscript.pt ]]; then
  model_files+=(unsafe_torchscript.pt)
fi

for f in "${model_files[@]}"; do
  model_name="${f%.pkl}"
  model_name="${model_name%.pt}"
  model_name="${model_name//_/-}"
  echo "  -> $model_name"
  az ml model create \
    --name "$model_name" \
    --path "$f" \
    --type "custom_model" \
    --resource-group "$RG" \
    --workspace-name "$WORKSPACE_NAME" \
    --only-show-errors 1>/dev/null
done

say "Done. Next steps:"
cat <<'NEXT'
  1. Defender for Cloud scans models weekly. For an immediate scan, use the
     Defender CLI:
        defender scan model <path-to-model.pkl> --modelscanner-Output scan.sarif

  2. Watch for findings in Defender for Cloud. The currently documented cloud
     alert is Ai.AIModelScan_MalwareDetected. CLI-only unsafe-operator and
     exposed-secret findings appear in SARIF and may not have distinct alert IDs.

  3. Alerts flow to Sentinel via the Defender XDR data connector. The
     analytics rules in infra/sentinel-rules.bicep light up the workbook.

  4. Tear down:   ./scripts/cleanup.sh
NEXT
