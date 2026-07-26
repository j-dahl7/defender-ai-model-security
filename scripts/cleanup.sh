#!/usr/bin/env bash
# Remove only resources proven to be owned by this lab lifecycle manifest and
# restore only the Defender pricing fields changed by this run.

set -euo pipefail
umask 077

RG="${RG:-ai-model-sec-lab-rg}"
SUBSCRIPTION_ID="${SUBSCRIPTION_ID:?Set SUBSCRIPTION_ID explicitly}"
SENTINEL_WS_ID="${SENTINEL_WS_ID:?Set SENTINEL_WS_ID to the exact Sentinel Log Analytics workspace resource ID}"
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

ACTIVE_SUBSCRIPTION="$(az account show --query id -o tsv --only-show-errors)"
[[ "${ACTIVE_SUBSCRIPTION,,}" == "${SUBSCRIPTION_ID,,}" ]] || \
  fail "Azure CLI is using subscription $ACTIVE_SUBSCRIPTION, not explicit SUBSCRIPTION_ID $SUBSCRIPTION_ID"
SUBSCRIPTION_ID="${SUBSCRIPTION_ID,,}"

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

python3 "$STATE_TOOL" validate \
  --path "$STATE_FILE" \
  --subscription "$SUBSCRIPTION_ID" \
  --workspace-id "$WORKSPACE_ID" \
  --workspace-rg "$WORKSPACE_RG" \
  --workspace-name "$WORKSPACE_NAME" \
  --workspace-location "$WORKSPACE_LOCATION" \
  --resource-group "$RG"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_DIR"' EXIT

pricing_url() {
  printf 'https://management.azure.com/subscriptions/%s/providers/Microsoft.Security/pricings/%s?api-version=%s' \
    "$SUBSCRIPTION_ID" "$1" "$PRICING_API_VERSION"
}

fetch_pricing() {
  az rest --method GET --url "$(pricing_url "$1")" --only-show-errors -o json >"$2"
}

say "Restoring only Defender pricing changed by this lifecycle run"
for plan in CloudPosture AI; do
  fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
  action="$(python3 "$STATE_TOOL" restore-action --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json")"
  case "$action" in
    skip)
      printf '%s was not changed by this run (or was already restored); leaving it untouched.\n' "$plan"
      ;;
    already)
      python3 "$STATE_TOOL" mark-plan-restored --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"
      printf '%s already matches its captured prior state.\n' "$plan"
      ;;
    restore)
      python3 "$STATE_TOOL" restore-body --path "$STATE_FILE" --plan "$plan" >"$TEMP_DIR/${plan}-prior.json"
      az rest --method PUT --url "$(pricing_url "$plan")" \
        --body "@$TEMP_DIR/${plan}-prior.json" --only-show-errors -o none
      fetch_pricing "$plan" "$TEMP_DIR/${plan}.json"
      python3 "$STATE_TOOL" mark-plan-restored --path "$STATE_FILE" --plan "$plan" <"$TEMP_DIR/${plan}.json"
      printf '%s restored to the exact captured prior state.\n' "$plan"
      ;;
    *) fail "unexpected restore action for $plan: $action" ;;
  esac
done

resource_get() {
  local resource_id="$1" api_version="$2" output="$3" errors="$4"
  az rest --method GET \
    --url "https://management.azure.com${resource_id}?api-version=${api_version}" \
    --only-show-errors -o json >"$output" 2>"$errors"
}

delete_owned_shared_resource() {
  local kind="$1" key="$2" display_name="$3" api_version="$4"
  local status resource_id slug document errors
  status="$(python3 "$STATE_TOOL" resource-status --path "$STATE_FILE" --key "$key")"
  case "$status" in
    unrecorded)
      printf '%s was never claimed by this run; leaving it untouched.\n' "$key"
      return
      ;;
    reused)
      printf '%s predated this run; leaving it untouched.\n' "$key"
      return
      ;;
    owned) ;;
    *) fail "invalid ownership state for $key: $status" ;;
  esac
  resource_id="$(python3 "$STATE_TOOL" resource-id --path "$STATE_FILE" --key "$key")"
  slug="${key//[:\/]/_}"
  document="$TEMP_DIR/delete-${slug}.json"
  errors="$TEMP_DIR/delete-${slug}.err"
  if resource_get "$resource_id" "$api_version" "$document" "$errors"; then
    python3 "$STATE_TOOL" validate-resource --kind "$kind" --display-name "$display_name" <"$document"
    az rest --method DELETE \
      --url "https://management.azure.com${resource_id}?api-version=${api_version}" \
      --only-show-errors -o none
    printf 'Deleted exact lab-owned resource: %s\n' "$resource_id"
  elif grep -Eiq '(^|[^0-9])404([^0-9]|$)|ResourceNotFound|NotFound' "$errors"; then
    printf '%s is already absent.\n' "$key"
  else
    cat "$errors" >&2
    fail "could not safely inspect $key before deletion"
  fi
}

say "Deleting exact lab-owned Sentinel resources"
delete_owned_shared_resource rule \
  "rule:rule-aml-model-write-audit" \
  "AI Model Security - AML model registration or update observed" \
  2024-03-01
delete_owned_shared_resource rule \
  "rule:rule-repeat-aml-writes" \
  "AI Model Security - Repeated AML model or deployment writes by same caller" \
  2024-03-01
delete_owned_shared_resource rule \
  "rule:rule-aml-deployment-review" \
  "AI Model Security - AML endpoint deployment write requires scan verification" \
  2024-03-01
delete_owned_shared_resource workbook workbook "AI Model Security - AML Activity Audit Dashboard" 2022-04-01

say "Deleting only the provenance-tagged lab resource group"
RG_EXISTS="$(az group exists --name "$RG" --subscription "$SUBSCRIPTION_ID" -o tsv --only-show-errors)"
if [[ "$RG_EXISTS" == "true" ]]; then
  [[ "$(python3 "$STATE_TOOL" resource-group-status --path "$STATE_FILE")" == "owned" ]] || \
    fail "the lifecycle manifest does not own resource group $RG"
  GROUP_DOCUMENT="$(az group show --name "$RG" --subscription "$SUBSCRIPTION_ID" --only-show-errors -o json)"
  printf '%s' "$GROUP_DOCUMENT" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
expected_id, marker = sys.argv[1].lower(), sys.argv[2]
if str(doc.get("id", "")).rstrip("/").lower() != expected_id.rstrip("/"):
    raise SystemExit("resource-group ID does not match the lifecycle target")
if (doc.get("tags") or {}).get("provenance") != marker:
    raise SystemExit("resource group lacks the exact lab provenance tag")
' "/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RG}" "$OWNER_MARKER"
  az group delete --name "$RG" --subscription "$SUBSCRIPTION_ID" --yes --only-show-errors -o none
  printf 'Deleted resource group %s.\n' "$RG"
elif [[ "$RG_EXISTS" == "false" ]]; then
  printf 'Resource group %s is already absent.\n' "$RG"
else
  fail "could not determine resource-group existence"
fi

KEY_VAULT_NAME=""
KEY_VAULT_ID=""
KEY_VAULT_LOCATION=""
if KEY_VAULT_NAME="$(python3 "$STATE_TOOL" infrastructure-field --path "$STATE_FILE" --field keyVaultName 2>/dev/null)"; then
  KEY_VAULT_ID="$(python3 "$STATE_TOOL" infrastructure-field --path "$STATE_FILE" --field keyVaultId)"
  KEY_VAULT_LOCATION="$(python3 "$STATE_TOOL" infrastructure-field --path "$STATE_FILE" --field location)"
fi

if [[ -n "$KEY_VAULT_NAME" ]]; then
  expected_confirmation="PURGE-${KEY_VAULT_NAME}"
  if [[ -z "${CONFIRM_EXACT_KEY_VAULT_PURGE:-}" ]]; then
    printf 'Soft-deleted Key Vault %s is retained for recovery. To purge only this exact vault, rerun cleanup with CONFIRM_EXACT_KEY_VAULT_PURGE=%s.\n' \
      "$KEY_VAULT_NAME" "$expected_confirmation"
  elif [[ "$CONFIRM_EXACT_KEY_VAULT_PURGE" != "$expected_confirmation" ]]; then
    fail "Key Vault purge confirmation must be exactly $expected_confirmation"
  else
    say "Purging the one exact Key Vault recorded in the lifecycle manifest"
    DELETED_VAULT="$(az keyvault show-deleted \
      --name "$KEY_VAULT_NAME" \
      --location "$KEY_VAULT_LOCATION" \
      --subscription "$SUBSCRIPTION_ID" \
      --only-show-errors -o json)"
    printf '%s' "$DELETED_VAULT" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
name, vault_id = sys.argv[1], sys.argv[2].rstrip("/").lower()
if doc.get("name") != name:
    raise SystemExit("deleted Key Vault name does not match the manifest")
recorded = str((doc.get("properties") or {}).get("vaultId", "")).rstrip("/").lower()
if recorded != vault_id:
    raise SystemExit("deleted Key Vault resource ID does not match the manifest")
' "$KEY_VAULT_NAME" "$KEY_VAULT_ID"
    az keyvault purge \
      --name "$KEY_VAULT_NAME" \
      --location "$KEY_VAULT_LOCATION" \
      --subscription "$SUBSCRIPTION_ID" \
      --only-show-errors
    printf 'Permanently purged exact Key Vault %s; this purge is not recoverable.\n' "$KEY_VAULT_NAME"
  fi
fi

python3 "$STATE_TOOL" complete-cleanup --path "$STATE_FILE"
say "Cleanup complete; lifecycle manifest retained as an audit record"
