#!/usr/bin/env bash
# Deploy the Defender AI model-security lab with explicit subscription scope,
# deterministic shared-resource ownership, and reversible Defender pricing.

set -euo pipefail
umask 077

LOCATION="${LOCATION:-eastus2}"
RG="${RG:-ai-model-sec-lab-rg}"
SUBSCRIPTION_ID="${SUBSCRIPTION_ID:?Set SUBSCRIPTION_ID explicitly; the active Azure CLI subscription is not accepted implicitly}"
SENTINEL_WS_ID="${SENTINEL_WS_ID:?Set SENTINEL_WS_ID to the exact Sentinel Log Analytics workspace resource ID}"
BUILD_UNSAFE_PAYLOADS="${BUILD_UNSAFE_PAYLOADS:-false}"
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_FILE="${STATE_FILE:-$LAB_DIR/.defender-ai-model-security-state.json}"
STATE_TOOL="$LAB_DIR/scripts/lab_state.py"
OWNER_MARKER="nine-lives-zero-trust:defender-ai-model-security:v2"
PRICING_API_VERSION="2024-01-01"

say() { printf '\n==> %s\n' "$1"; }
fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }

for command in az python3; do
  command -v "$command" >/dev/null 2>&1 || fail "required command is unavailable: $command"
done
az extension show --name ml --only-show-errors >/dev/null 2>&1 || \
  fail "Azure CLI extension 'ml' is required. Review it, then install it explicitly with: az extension add --name ml"

case "$BUILD_UNSAFE_PAYLOADS" in
  true)
    [[ "${CONFIRM_UNSAFE_MODEL_ARTIFACTS:-}" == "BUILD-PICKLE-RCE-DEMO" ]] || \
      fail "BUILD_UNSAFE_PAYLOADS=true requires CONFIRM_UNSAFE_MODEL_ARTIFACTS=BUILD-PICKLE-RCE-DEMO"
    ;;
  false) ;;
  *) fail "BUILD_UNSAFE_PAYLOADS must be exactly true or false" ;;
esac
[[ "${CONFIRM_PORTAL_AI_MODEL_SECURITY:-}" == "ENABLED-IN-DEFENDER-PORTAL" ]] || \
  fail "Microsoft documents the AI model-security component as a portal setting. Enable it first, then set CONFIRM_PORTAL_AI_MODEL_SECURITY=ENABLED-IN-DEFENDER-PORTAL"

ACTIVE_SUBSCRIPTION="$(az account show --query id -o tsv --only-show-errors)"
[[ "${ACTIVE_SUBSCRIPTION,,}" == "${SUBSCRIPTION_ID,,}" ]] || \
  fail "Azure CLI is using subscription $ACTIVE_SUBSCRIPTION, not explicit SUBSCRIPTION_ID $SUBSCRIPTION_ID"
SUBSCRIPTION_ID="${SUBSCRIPTION_ID,,}"

say "Resolving the exact Sentinel workspace"
WORKSPACE_DOCUMENT="$(az resource show \
  --ids "$SENTINEL_WS_ID" \
  --api-version 2022-10-01 \
  --subscription "$SUBSCRIPTION_ID" \
  --only-show-errors -o json)"
mapfile -t WORKSPACE_FIELDS < <(printf '%s' "$WORKSPACE_DOCUMENT" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
for key in ("id", "resourceGroup", "name", "location", "type"):
    value = doc.get(key)
    if not isinstance(value, str) or not value:
        raise SystemExit(f"workspace response lacks {key}")
    print(value)
')
[[ "${#WORKSPACE_FIELDS[@]}" -eq 5 ]] || fail "could not parse the Sentinel workspace response"
WORKSPACE_ID="${WORKSPACE_FIELDS[0]}"
WORKSPACE_RG="${WORKSPACE_FIELDS[1]}"
WORKSPACE_NAME="${WORKSPACE_FIELDS[2]}"
WORKSPACE_LOCATION="${WORKSPACE_FIELDS[3]}"
WORKSPACE_TYPE="${WORKSPACE_FIELDS[4]}"
[[ "${WORKSPACE_TYPE,,}" == "microsoft.operationalinsights/workspaces" ]] || \
  fail "SENTINEL_WS_ID is not a Log Analytics workspace"
[[ "${WORKSPACE_ID,,}" == "/subscriptions/${SUBSCRIPTION_ID}/"* ]] || \
  fail "the Sentinel workspace is outside SUBSCRIPTION_ID"

say "Checking required provider registrations without changing subscription state"
MISSING_PROVIDERS=()
for namespace in \
  Microsoft.Insights \
  Microsoft.KeyVault \
  Microsoft.MachineLearningServices \
  Microsoft.OperationalInsights \
  Microsoft.Security \
  Microsoft.SecurityInsights \
  Microsoft.Storage; do
  provider_state="$(az provider show \
    --namespace "$namespace" \
    --subscription "$SUBSCRIPTION_ID" \
    --query registrationState -o tsv --only-show-errors)"
  [[ "$provider_state" == "Registered" ]] || MISSING_PROVIDERS+=("$namespace ($provider_state)")
done
if [[ "${#MISSING_PROVIDERS[@]}" -ne 0 ]]; then
  printf 'The deploy will not register shared subscription providers automatically. Missing:\n' >&2
  printf '  - %s\n' "${MISSING_PROVIDERS[@]}" >&2
  fail "have a subscription owner review and register the required providers, then rerun"
fi

az rest --method GET \
  --url "https://management.azure.com${WORKSPACE_ID}/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" \
  --only-show-errors -o none || \
  fail "the exact Log Analytics workspace is not onboarded to Microsoft Sentinel (onboardingStates/default was unavailable)"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_DIR"' EXIT

pricing_url() {
  printf 'https://management.azure.com/subscriptions/%s/providers/Microsoft.Security/pricings/%s?api-version=%s' \
    "$SUBSCRIPTION_ID" "$1" "$PRICING_API_VERSION"
}

fetch_pricing() {
  az rest --method GET --url "$(pricing_url "$1")" --only-show-errors -o json >"$2"
}

fetch_pricing CloudPosture "$TEMP_DIR/CloudPosture.json"
fetch_pricing AI "$TEMP_DIR/AI.json"

RG_EXISTS="$(az group exists --name "$RG" --subscription "$SUBSCRIPTION_ID" -o tsv --only-show-errors)"
[[ "$RG_EXISTS" == "true" || "$RG_EXISTS" == "false" ]] || fail "could not determine resource-group existence"

say "Creating or validating the lifecycle manifest"
INIT_STATUS="$(python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as cloud, open(sys.argv[2], encoding="utf-8") as ai:
    json.dump({"CloudPosture": json.load(cloud), "AI": json.load(ai)}, sys.stdout)
' "$TEMP_DIR/CloudPosture.json" "$TEMP_DIR/AI.json" | python3 "$STATE_TOOL" init \
  --path "$STATE_FILE" \
  --subscription "$SUBSCRIPTION_ID" \
  --workspace-id "$WORKSPACE_ID" \
  --workspace-rg "$WORKSPACE_RG" \
  --workspace-name "$WORKSPACE_NAME" \
  --workspace-location "$WORKSPACE_LOCATION" \
  --resource-group "$RG" \
  --resource-group-existed "$RG_EXISTS")"
[[ "$(python3 "$STATE_TOOL" resource-group-status --path "$STATE_FILE")" == "owned" ]] || \
  fail "resource group $RG existed before the lifecycle manifest; choose another RG rather than adopting it"
printf 'Lifecycle manifest: %s (%s)\n' "$STATE_FILE" "$INIT_STATUS"

resource_get() {
  local resource_id="$1" api_version="$2" output="$3" errors="$4"
  az rest --method GET \
    --url "https://management.azure.com${resource_id}?api-version=${api_version}" \
    --only-show-errors -o json >"$output" 2>"$errors"
}

claim_shared_resource() {
  local kind="$1" key="$2" resource_id="$3" display_name="$4" api_version="$5"
  local slug="${key//[:\/]/_}" document="$TEMP_DIR/${slug}.json" errors="$TEMP_DIR/${slug}.err"
  local exists=false valid=false
  if resource_get "$resource_id" "$api_version" "$document" "$errors"; then
    exists=true
    if python3 "$STATE_TOOL" validate-resource --kind "$kind" --display-name "$display_name" <"$document"; then
      valid=true
    fi
  elif grep -Eiq '(^|[^0-9])404([^0-9]|$)|ResourceNotFound|NotFound' "$errors"; then
    exists=false
    valid=false
  else
    cat "$errors" >&2
    fail "could not safely determine whether $key exists"
  fi
  python3 "$STATE_TOOL" claim --path "$STATE_FILE" --key "$key" --id "$resource_id" \
    --exists "$exists" --valid "$valid" >/dev/null
}

MODEL_WRITE_KEY="rule:rule-aml-model-write-audit"
REPEATED_WRITES_KEY="rule:rule-repeat-aml-writes"
DEPLOYMENT_REVIEW_KEY="rule:rule-aml-deployment-review"
MODEL_WRITE_DISPLAY="AI Model Security - AML model registration or update observed"
REPEATED_WRITES_DISPLAY="AI Model Security - Repeated AML model or deployment writes by same caller"
DEPLOYMENT_REVIEW_DISPLAY="AI Model Security - AML endpoint deployment write requires scan verification"
WORKBOOK_DISPLAY="AI Model Security - AML Activity Audit Dashboard"

MODEL_WRITE_ID="$(python3 "$STATE_TOOL" resource-id --path "$STATE_FILE" --key "$MODEL_WRITE_KEY")"
REPEATED_WRITES_ID="$(python3 "$STATE_TOOL" resource-id --path "$STATE_FILE" --key "$REPEATED_WRITES_KEY")"
DEPLOYMENT_REVIEW_ID="$(python3 "$STATE_TOOL" resource-id --path "$STATE_FILE" --key "$DEPLOYMENT_REVIEW_KEY")"
WORKBOOK_ID="$(python3 "$STATE_TOOL" resource-id --path "$STATE_FILE" --key workbook)"

say "Preflighting exact Sentinel resource IDs"
claim_shared_resource rule "$MODEL_WRITE_KEY" "$MODEL_WRITE_ID" "$MODEL_WRITE_DISPLAY" 2024-03-01
claim_shared_resource rule "$REPEATED_WRITES_KEY" "$REPEATED_WRITES_ID" "$REPEATED_WRITES_DISPLAY" 2024-03-01
claim_shared_resource rule "$DEPLOYMENT_REVIEW_KEY" "$DEPLOYMENT_REVIEW_ID" "$DEPLOYMENT_REVIEW_DISPLAY" 2024-03-01
claim_shared_resource workbook workbook "$WORKBOOK_ID" "$WORKBOOK_DISPLAY" 2022-04-01

CHANGES_REQUIRED=false
for plan in CloudPosture AI; do
  fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
  action="$(python3 "$STATE_TOOL" plan-action --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json")"
  [[ "$action" == "change" ]] && CHANGES_REQUIRED=true
done
if [[ "$CHANGES_REQUIRED" == "true" && "${CONFIRM_SUBSCRIPTION_SCOPE:-}" != "ENABLE-DEFENDER-CSPM-AND-AI-PLANS" ]]; then
  fail "documented base Defender pricing must change; rerun with CONFIRM_SUBSCRIPTION_SCOPE=ENABLE-DEFENDER-CSPM-AND-AI-PLANS after reviewing the captured manifest"
fi

say "Applying only the required Defender pricing changes"
for plan in CloudPosture AI; do
  fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
  action="$(python3 "$STATE_TOOL" plan-action --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json")"
  case "$action" in
    reuse)
      printf '%s already matches the required state; no write performed.\n' "$plan"
      ;;
    applied)
      python3 "$STATE_TOOL" mark-plan-applied --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"
      printf '%s was already applied by this lifecycle run.\n' "$plan"
      ;;
    change)
      python3 "$STATE_TOOL" mark-plan-change --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"
      python3 "$STATE_TOOL" plan-body --path "$STATE_FILE" --plan "$plan" >"$TEMP_DIR/${plan}-desired.json"
      az rest --method PUT --url "$(pricing_url "$plan")" \
        --body "@$TEMP_DIR/${plan}-desired.json" --only-show-errors -o none
      fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
      if ! python3 "$STATE_TOOL" mark-plan-applied --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"; then
        printf 'The service did not return the exact reviewed %s state; attempting immediate rollback.\n' "$plan" >&2
        python3 "$STATE_TOOL" restore-body --path "$STATE_FILE" --plan "$plan" >"$TEMP_DIR/${plan}-rollback.json"
        az rest --method PUT --url "$(pricing_url "$plan")" \
          --body "@$TEMP_DIR/${plan}-rollback.json" --only-show-errors -o none
        fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
        python3 "$STATE_TOOL" mark-plan-restored --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"
        fail "$plan rejected or normalized the reviewed state and was rolled back; inspect the lifecycle manifest before retrying"
      fi
      printf '%s changed; the exact prior state is retained for cleanup.\n' "$plan"
      ;;
    *) fail "unexpected pricing action for $plan: $action" ;;
  esac
done

EXPECTED_RG_ID="/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RG}"
if [[ "$RG_EXISTS" == "false" ]]; then
  say "Creating the lab-owned resource group"
  az group create --name "$RG" --location "$LOCATION" --subscription "$SUBSCRIPTION_ID" \
    --tags "lab=defender-ai-model-security" "provenance=$OWNER_MARKER" --only-show-errors -o none
fi
GROUP_DOCUMENT="$(az group show --name "$RG" --subscription "$SUBSCRIPTION_ID" --only-show-errors -o json)"
printf '%s' "$GROUP_DOCUMENT" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
expected_id, marker = sys.argv[1].lower(), sys.argv[2]
if str(doc.get("id", "")).rstrip("/").lower() != expected_id.rstrip("/"):
    raise SystemExit("resource-group ID does not match the lifecycle target")
if (doc.get("tags") or {}).get("provenance") != marker:
    raise SystemExit("resource group lacks the exact lab provenance tag")
' "$EXPECTED_RG_ID" "$OWNER_MARKER"

say "Deploying the Azure Machine Learning lab infrastructure"
OUTPUTS="$(az deployment group create \
  --name defender-ai-model-security-infrastructure \
  --resource-group "$RG" \
  --subscription "$SUBSCRIPTION_ID" \
  --template-file "$LAB_DIR/infra/main.bicep" \
  --parameters sentinelWorkspaceId="$WORKSPACE_ID" location="$LOCATION" \
  --query properties.outputs --only-show-errors -o json)"
mapfile -t INFRA_FIELDS < <(printf '%s' "$OUTPUTS" | python3 -c '
import json, sys
outputs = json.load(sys.stdin)
for key in ("workspaceName", "kvName", "kvId"):
    value = (outputs.get(key) or {}).get("value")
    if not isinstance(value, str) or not value:
        raise SystemExit(f"deployment output is missing {key}")
    print(value)
')
[[ "${#INFRA_FIELDS[@]}" -eq 3 ]] || fail "could not parse infrastructure outputs"
AML_WORKSPACE_NAME="${INFRA_FIELDS[0]}"
KEY_VAULT_NAME="${INFRA_FIELDS[1]}"
KEY_VAULT_ID="${INFRA_FIELDS[2]}"
python3 "$STATE_TOOL" set-infrastructure --path "$STATE_FILE" \
  --workspace-name "$AML_WORKSPACE_NAME" \
  --key-vault-name "$KEY_VAULT_NAME" \
  --key-vault-id "$KEY_VAULT_ID" \
  --location "$LOCATION"

owned_bool() {
  [[ "$(python3 "$STATE_TOOL" resource-status --path "$STATE_FILE" --key "$1")" == "owned" ]] && printf true || printf false
}

MODEL_WRITE_NAME="${MODEL_WRITE_ID##*/}"
REPEATED_WRITES_NAME="${REPEATED_WRITES_ID##*/}"
DEPLOYMENT_REVIEW_NAME="${DEPLOYMENT_REVIEW_ID##*/}"
WORKBOOK_NAME="${WORKBOOK_ID##*/}"

say "Deploying only lab-owned Sentinel rules and workbook"
az deployment group create \
  --name defender-ai-model-security-sentinel \
  --resource-group "$WORKSPACE_RG" \
  --subscription "$SUBSCRIPTION_ID" \
  --template-file "$LAB_DIR/infra/sentinel-rules.bicep" \
  --parameters \
    workspaceName="$WORKSPACE_NAME" \
    location="$WORKSPACE_LOCATION" \
    ownerMarker="$OWNER_MARKER" \
    modelWriteRuleName="$MODEL_WRITE_NAME" \
    repeatedWritesRuleName="$REPEATED_WRITES_NAME" \
    deploymentReviewRuleName="$DEPLOYMENT_REVIEW_NAME" \
    workbookName="$WORKBOOK_NAME" \
    deployModelWriteRule="$(owned_bool "$MODEL_WRITE_KEY")" \
    deployRepeatedWritesRule="$(owned_bool "$REPEATED_WRITES_KEY")" \
    deployDeploymentReviewRule="$(owned_bool "$DEPLOYMENT_REVIEW_KEY")" \
    deployWorkbook="$(owned_bool workbook)" \
  --only-show-errors -o none

verify_shared_resource() {
  local kind="$1" resource_id="$2" display_name="$3" api_version="$4" output="$5"
  resource_get "$resource_id" "$api_version" "$output" "$TEMP_DIR/verify.err" || {
    cat "$TEMP_DIR/verify.err" >&2
    fail "expected shared resource is unavailable after deployment: $resource_id"
  }
  python3 "$STATE_TOOL" validate-resource --kind "$kind" --display-name "$display_name" <"$output"
}
verify_shared_resource rule "$MODEL_WRITE_ID" "$MODEL_WRITE_DISPLAY" 2024-03-01 "$TEMP_DIR/verify-model-write.json"
verify_shared_resource rule "$REPEATED_WRITES_ID" "$REPEATED_WRITES_DISPLAY" 2024-03-01 "$TEMP_DIR/verify-repeated-writes.json"
verify_shared_resource rule "$DEPLOYMENT_REVIEW_ID" "$DEPLOYMENT_REVIEW_DISPLAY" 2024-03-01 "$TEMP_DIR/verify-deployment-review.json"
verify_shared_resource workbook "$WORKBOOK_ID" "$WORKBOOK_DISPLAY" 2022-04-01 "$TEMP_DIR/verify-workbook.json"

say "Building model artifacts"
PAYLOAD_DIR="$LAB_DIR/payloads"
if [[ ! -x "$PAYLOAD_DIR/.venv/bin/python" ]]; then
  python3 -m venv "$PAYLOAD_DIR/.venv"
fi
"$PAYLOAD_DIR/.venv/bin/python" -m pip install --disable-pip-version-check --quiet \
  --only-binary=:all: \
  --requirement "$PAYLOAD_DIR/requirements.txt"
"$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_clean_model.py"
MODEL_FILES=("$PAYLOAD_DIR/artifacts/clean_iris_rf.pkl")
if [[ "$BUILD_UNSAFE_PAYLOADS" == "true" ]]; then
  export CONFIRM_UNSAFE_MODEL_ARTIFACTS
  "$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_malicious_reduce.py"
  "$PAYLOAD_DIR/.venv/bin/python" "$PAYLOAD_DIR/build_secret_exposed.py"
  MODEL_FILES+=(
    "$PAYLOAD_DIR/artifacts/malicious_reduce.pkl"
    "$PAYLOAD_DIR/artifacts/secret_exposed_model.pkl"
  )
elif [[ -e "$PAYLOAD_DIR/artifacts/malicious_reduce.pkl" || -e "$PAYLOAD_DIR/artifacts/secret_exposed_model.pkl" ]]; then
  printf 'Unsafe artifacts from an earlier run remain on disk but will not be registered.\n'
fi

say "Registering the artifacts built by this run"
for model_file in "${MODEL_FILES[@]}"; do
  model_file_name="$(basename "$model_file")"
  model_name="${model_file_name%.*}"
  model_name="${model_name//_/-}"
  printf 'Registering %s\n' "$model_name"
  az ml model create \
    --name "$model_name" \
    --path "$model_file" \
    --type custom_model \
    --resource-group "$RG" \
    --workspace-name "$AML_WORKSPACE_NAME" \
    --subscription "$SUBSCRIPTION_ID" \
    --only-show-errors -o none
done

python3 "$STATE_TOOL" complete-deployment --path "$STATE_FILE"

say "Deployment complete"
printf '%s\n' \
  "AML workspace: $AML_WORKSPACE_NAME" \
  "Sentinel workspace: $WORKSPACE_ID" \
  "Lifecycle manifest: $STATE_FILE" \
  "Defender model findings are available in Defender for Cloud or CLI SARIF. Sentinel content is disabled-by-default AzureActivity audit context only." \
  "Cleanup: SUBSCRIPTION_ID=$SUBSCRIPTION_ID SENTINEL_WS_ID=$WORKSPACE_ID ./scripts/cleanup.sh"
