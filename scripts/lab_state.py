#!/usr/bin/env python3
"""Fail-closed lifecycle state for the Defender AI model-security lab."""

from __future__ import annotations

import argparse
import copy
import json
import os
import stat
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
LAB_ID = "defender-ai-model-security"
OWNER_MARKER = "nine-lives-zero-trust:defender-ai-model-security:v2"
PLANS = ("CloudPosture", "AI")
RULES = {
    "rule-aml-model-write-audit": "AI Model Security - AML model registration or update observed",
    "rule-repeat-aml-writes": "AI Model Security - Repeated AML model or deployment writes by same caller",
    "rule-aml-deployment-review": "AI Model Security - AML endpoint deployment write requires scan verification",
}
WORKBOOK_DISPLAY = "AI Model Security - AML Activity Audit Dashboard"


class StateError(RuntimeError):
    pass


def canonical_id(value: str) -> str:
    return value.strip().rstrip("/").lower()


def parse_bool(value: str | bool) -> bool:
    if isinstance(value, bool):
        return value
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    raise StateError(f"expected true or false, got {value!r}")


def normalized_enabled(value: Any) -> str:
    lowered = str(value).lower()
    if value is True or lowered == "true":
        return "True"
    if value is False or lowered == "false":
        return "False"
    raise StateError(f"invalid extension state {value!r}")


def normalize_pricing(document: dict[str, Any]) -> dict[str, Any]:
    properties = document.get("properties", document)
    if not isinstance(properties, dict) or not properties.get("pricingTier"):
        raise StateError("pricing response lacks properties.pricingTier")
    pricing_tier = str(properties["pricingTier"])
    if pricing_tier not in ("Free", "Standard"):
        raise StateError(f"pricing response has an unsupported tier: {pricing_tier!r}")
    result: dict[str, Any] = {"pricingTier": pricing_tier}
    if properties.get("subPlan") not in (None, ""):
        result["subPlan"] = str(properties["subPlan"])
    if properties.get("enforce") not in (None, ""):
        result["enforce"] = normalized_enabled(properties["enforce"])
    extensions = []
    extension_names: set[str] = set()
    for raw in properties.get("extensions") or []:
        if not isinstance(raw, dict) or not raw.get("name"):
            raise StateError("pricing response contains an invalid extension")
        if str(raw["name"]) in extension_names:
            raise StateError("pricing response contains duplicate extension names")
        extension_names.add(str(raw["name"]))
        item = {
            "name": str(raw["name"]),
            "isEnabled": normalized_enabled(raw.get("isEnabled", "False")),
        }
        if "additionalExtensionProperties" in raw:
            if not isinstance(raw["additionalExtensionProperties"], dict):
                raise StateError("extension additional properties must be an object")
            item["additionalExtensionProperties"] = copy.deepcopy(
                raw["additionalExtensionProperties"]
            )
        extensions.append(item)
    if extensions:
        result["extensions"] = sorted(extensions, key=lambda item: item["name"])
    return result


def desired_pricing(plan: str, prior: dict[str, Any]) -> dict[str, Any]:
    if plan not in PLANS:
        raise StateError(f"unsupported Defender plan {plan!r}")
    desired = copy.deepcopy(prior)
    desired["pricingTier"] = "Standard"
    return desired


def deterministic_uuid(workspace_id: str, purpose: str) -> str:
    material = f"{OWNER_MARKER}|{canonical_id(workspace_id)}|{purpose}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, material))


def target_definition(
    subscription: str,
    workspace_id: str,
    workspace_rg: str,
    workspace_name: str,
    workspace_location: str,
    resource_group: str,
) -> dict[str, Any]:
    subscription = subscription.strip().lower()
    workspace = canonical_id(workspace_id)
    expected = canonical_id(
        f"/subscriptions/{subscription}/resourceGroups/{workspace_rg}/providers/"
        f"Microsoft.OperationalInsights/workspaces/{workspace_name}"
    )
    if workspace != expected:
        raise StateError("Sentinel workspace ID does not match the exact target fields")
    return {
        "subscriptionId": subscription,
        "workspace": {
            "id": workspace,
            "resourceGroup": workspace_rg,
            "name": workspace_name,
            "location": workspace_location,
        },
        "resourceGroup": {
            "id": canonical_id(
                f"/subscriptions/{subscription}/resourceGroups/{resource_group}"
            ),
            "name": resource_group,
        },
    }


def expected_resources(target: dict[str, Any]) -> dict[str, str]:
    workspace = target["workspace"]["id"]
    subscription = target["subscriptionId"]
    workspace_rg = target["workspace"]["resourceGroup"]
    resources = {
        "workbook": canonical_id(
            f"/subscriptions/{subscription}/resourceGroups/{workspace_rg}/providers/"
            f"Microsoft.Insights/workbooks/{deterministic_uuid(workspace, 'workbook')}"
        )
    }
    for seed in RULES:
        resources[f"rule:{seed}"] = canonical_id(
            f"{workspace}/providers/Microsoft.SecurityInsights/alertRules/"
            f"{deterministic_uuid(workspace, seed)}"
        )
    return resources


def atomic_write(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(state, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_state(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise StateError("refusing a symlinked lifecycle manifest")
    if not path.is_file():
        raise StateError(f"required lifecycle manifest is missing: {path}")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StateError(f"cannot read lifecycle manifest: {exc}") from exc
    if not isinstance(state, dict):
        raise StateError("lifecycle manifest root must be an object")
    return state


def validate_state(state: dict[str, Any], target: dict[str, Any]) -> None:
    if (
        state.get("schemaVersion") != SCHEMA_VERSION
        or state.get("labId") != LAB_ID
        or state.get("ownerMarker") != OWNER_MARKER
    ):
        raise StateError("lifecycle manifest schema or provenance is invalid")
    recorded = state.get("target") or {}
    for section, keys in (
        (None, ("subscriptionId",)),
        ("workspace", ("id", "resourceGroup", "name", "location")),
        ("resourceGroup", ("id", "name")),
    ):
        left = recorded if section is None else recorded.get(section) or {}
        right = target if section is None else target[section]
        for key in keys:
            if canonical_id(str(left.get(key, ""))) != canonical_id(str(right[key])):
                raise StateError(f"lifecycle target mismatch at {section or 'target'}.{key}")
    expected = expected_resources(target)
    if state.get("expectedResources") != expected:
        raise StateError("exact shared-resource IDs in the lifecycle manifest are invalid")
    ownership = state.get("resourceGroupOwnership") or {}
    if not all(isinstance(ownership.get(key), bool) for key in ("existedBefore", "ownedByLab")):
        raise StateError("resource-group ownership flags are invalid")
    if ownership["existedBefore"] == ownership["ownedByLab"]:
        raise StateError("resource-group ownership flags are inconsistent")
    resources = state.get("resources")
    if not isinstance(resources, dict):
        raise StateError("shared-resource ownership records are missing")
    for key, record in resources.items():
        if not isinstance(record, dict):
            raise StateError(f"shared-resource ownership record is invalid: {key}")
        if key not in expected or canonical_id(str(record.get("id", ""))) != expected[key]:
            raise StateError(f"shared-resource ownership record is invalid: {key}")
        if not all(isinstance(record.get(flag), bool) for flag in ("existedBefore", "ownedByLab")):
            raise StateError(f"shared-resource ownership flags are invalid: {key}")
        if record["existedBefore"] == record["ownedByLab"]:
            raise StateError(f"shared-resource ownership flags are inconsistent: {key}")
    pricing = state.get("pricing") or {}
    for plan in PLANS:
        record = pricing.get(plan) or {}
        prior = record.get("prior")
        if not isinstance(prior, dict) or normalize_pricing(prior) != prior:
            raise StateError(f"{plan} prior pricing snapshot is invalid")
        if record.get("desired") != desired_pricing(plan, prior):
            raise StateError(f"{plan} desired pricing does not match its snapshot")
        if not all(
            isinstance(record.get(flag), bool)
            for flag in ("changedByRun", "applied", "restored")
        ):
            raise StateError(f"{plan} pricing lifecycle flags are invalid")
        if record["applied"] and not record["changedByRun"]:
            raise StateError(f"{plan} cannot be applied without being owned by this run")
        if record["restored"] and not record["changedByRun"]:
            raise StateError(f"{plan} cannot be restored without being owned by this run")


def ensure_state(
    path: Path,
    target: dict[str, Any],
    pricing_documents: dict[str, Any],
    resource_group_existed: bool,
) -> tuple[dict[str, Any], bool]:
    if path.exists() or path.is_symlink():
        state = load_state(path)
        validate_state(state, target)
        if state.get("cleanupComplete"):
            raise StateError("cleanup is complete; archive/remove the manifest for a new run")
        if not state["resourceGroupOwnership"]["ownedByLab"]:
            raise StateError("the target resource group predates this manifest")
        return state, False
    pricing = {}
    for plan in PLANS:
        prior = normalize_pricing(pricing_documents[plan])
        pricing[plan] = {
            "prior": prior,
            "desired": desired_pricing(plan, prior),
            "changedByRun": False,
            "applied": False,
            "restored": False,
        }
    state = {
        "schemaVersion": SCHEMA_VERSION,
        "labId": LAB_ID,
        "ownerMarker": OWNER_MARKER,
        "target": copy.deepcopy(target),
        "expectedResources": expected_resources(target),
        "resourceGroupOwnership": {
            "existedBefore": resource_group_existed,
            "ownedByLab": not resource_group_existed,
        },
        "resources": {},
        "pricing": pricing,
        "deploymentComplete": False,
        "cleanupComplete": False,
    }
    atomic_write(path, state)
    return state, True


def claim_resource(
    state: dict[str, Any], key: str, resource_id: str, exists: bool, valid: bool
) -> str:
    expected = state["expectedResources"].get(key)
    if expected is None or canonical_id(resource_id) != expected:
        raise StateError(f"{key} does not match its deterministic exact ID")
    if exists and not valid:
        raise StateError(f"{key} exists but does not have valid lab provenance")
    record = state["resources"].get(key)
    if record is None:
        if exists:
            raise StateError(
                f"{key} predates this lifecycle manifest; refusing to adopt it"
            )
        record = {"id": expected, "existedBefore": False, "ownedByLab": True}
        state["resources"][key] = record
    elif not record["ownedByLab"]:
        raise StateError(f"{key} is not owned by this lifecycle manifest")
    return "owned" if record["ownedByLab"] else "reuse"


def plan_action(state: dict[str, Any], plan: str, current: dict[str, Any]) -> str:
    record = state["pricing"][plan]
    normalized = normalize_pricing(current)
    if record["restored"]:
        raise StateError(f"{plan} pricing was already restored")
    if record["changedByRun"]:
        if normalized == record["desired"]:
            return "applied"
        if not record["applied"] and normalized == record["prior"]:
            return "change"
        raise StateError(f"{plan} pricing drifted after this run claimed it")
    if normalized != record["prior"]:
        raise StateError(f"{plan} pricing changed after the manifest snapshot")
    return "reuse" if normalized == record["desired"] else "change"


def restore_action(state: dict[str, Any], plan: str, current: dict[str, Any]) -> str:
    record = state["pricing"][plan]
    if not record["changedByRun"] or record["restored"]:
        return "skip"
    normalized = normalize_pricing(current)
    if normalized == record["prior"]:
        return "already"
    if normalized != record["desired"]:
        raise StateError(f"{plan} current pricing no longer matches this run's state")
    return "restore"


def read_json() -> dict[str, Any]:
    try:
        value = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        raise StateError(f"stdin is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise StateError("stdin JSON must be an object")
    return value


def validate_resource(kind: str, document: dict[str, Any], display_name: str) -> None:
    properties = document.get("properties") or {}
    if kind == "rule":
        if display_name != properties.get("displayName"):
            raise StateError("analytics-rule display name does not match")
        if OWNER_MARKER not in str(properties.get("description", "")):
            raise StateError("analytics-rule owner marker is missing")
    elif kind == "workbook":
        if display_name != properties.get("displayName"):
            raise StateError("workbook display name does not match")
        if (document.get("tags") or {}).get("provenance") != OWNER_MARKER:
            raise StateError("workbook provenance tag is missing")
    else:
        raise StateError(f"unsupported shared-resource kind {kind!r}")


def add_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--workspace-id", required=True)
    parser.add_argument("--workspace-rg", required=True)
    parser.add_argument("--workspace-name", required=True)
    parser.add_argument("--workspace-location", required=True)
    parser.add_argument("--resource-group", required=True)


def target_from_args(args: argparse.Namespace) -> dict[str, Any]:
    return target_definition(
        args.subscription,
        args.workspace_id,
        args.workspace_rg,
        args.workspace_name,
        args.workspace_location,
        args.resource_group,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--path", required=True, type=Path)
    init.add_argument("--resource-group-existed", required=True)
    add_target_args(init)
    validate = commands.add_parser("validate")
    validate.add_argument("--path", required=True, type=Path)
    add_target_args(validate)
    claim = commands.add_parser("claim")
    claim.add_argument("--path", required=True, type=Path)
    claim.add_argument("--key", required=True)
    claim.add_argument("--id", required=True)
    claim.add_argument("--exists", required=True)
    claim.add_argument("--valid", required=True)
    for name in ("resource-id", "resource-status"):
        item = commands.add_parser(name)
        item.add_argument("--path", required=True, type=Path)
        item.add_argument("--key", required=True)
    for name in (
        "plan-action",
        "mark-plan-applied",
        "restore-action",
        "mark-plan-restored",
    ):
        item = commands.add_parser(name)
        item.add_argument("--path", required=True, type=Path)
        item.add_argument("--plan", choices=PLANS, required=True)
    for name in ("mark-plan-change", "plan-body", "restore-body"):
        item = commands.add_parser(name)
        item.add_argument("--path", required=True, type=Path)
        item.add_argument("--plan", choices=PLANS, required=True)
    identifier = commands.add_parser("identifier")
    identifier.add_argument("--workspace-id", required=True)
    identifier.add_argument("--purpose", required=True)
    resource_validation = commands.add_parser("validate-resource")
    resource_validation.add_argument("--kind", choices=("rule", "workbook"), required=True)
    resource_validation.add_argument("--display-name", required=True)
    infrastructure = commands.add_parser("set-infrastructure")
    infrastructure.add_argument("--path", required=True, type=Path)
    infrastructure.add_argument("--workspace-name", required=True)
    infrastructure.add_argument("--key-vault-name", required=True)
    infrastructure.add_argument("--key-vault-id", required=True)
    infrastructure.add_argument("--location", required=True)
    for name in ("infrastructure-field",):
        item = commands.add_parser(name)
        item.add_argument("--path", required=True, type=Path)
        item.add_argument("--field", required=True)
    for name in ("resource-group-status", "complete-deployment", "complete-cleanup"):
        item = commands.add_parser(name)
        item.add_argument("--path", required=True, type=Path)
    args = parser.parse_args()

    if args.command == "identifier":
        if args.purpose not in (*RULES.keys(), "workbook"):
            raise StateError("unknown deterministic identifier purpose")
        print(deterministic_uuid(args.workspace_id, args.purpose))
        return 0
    if args.command == "validate-resource":
        validate_resource(args.kind, read_json(), args.display_name)
        return 0
    if args.command == "init":
        state, created = ensure_state(
            args.path,
            target_from_args(args),
            read_json(),
            parse_bool(args.resource_group_existed),
        )
        print("created" if created else "existing")
        return 0
    if args.command == "validate":
        validate_state(load_state(args.path), target_from_args(args))
        return 0

    state = load_state(args.path)
    if args.command == "claim":
        result = claim_resource(
            state,
            args.key,
            args.id,
            parse_bool(args.exists),
            parse_bool(args.valid),
        )
        atomic_write(args.path, state)
        print(result)
    elif args.command == "resource-id":
        print(state["expectedResources"][args.key])
    elif args.command == "resource-status":
        record = state["resources"].get(args.key)
        print("unrecorded" if record is None else ("owned" if record["ownedByLab"] else "reused"))
    elif args.command == "plan-action":
        print(plan_action(state, args.plan, read_json()))
    elif args.command == "mark-plan-change":
        if plan_action(state, args.plan, read_json()) != "change":
            raise StateError(f"{args.plan} is not in a safe state to change")
        state["pricing"][args.plan]["changedByRun"] = True
        state["pricing"][args.plan]["applied"] = False
        atomic_write(args.path, state)
    elif args.command == "plan-body":
        print(json.dumps({"properties": state["pricing"][args.plan]["desired"]}, separators=(",", ":")))
    elif args.command == "mark-plan-applied":
        if normalize_pricing(read_json()) != state["pricing"][args.plan]["desired"]:
            raise StateError(f"{args.plan} pricing write did not reach desired state")
        state["pricing"][args.plan]["changedByRun"] = True
        state["pricing"][args.plan]["applied"] = True
        atomic_write(args.path, state)
    elif args.command == "restore-action":
        print(restore_action(state, args.plan, read_json()))
    elif args.command == "restore-body":
        record = state["pricing"][args.plan]
        print(json.dumps({"properties": record["prior"]}, separators=(",", ":")))
    elif args.command == "mark-plan-restored":
        if not state["pricing"][args.plan]["changedByRun"]:
            raise StateError(f"{args.plan} was not changed by this run")
        if normalize_pricing(read_json()) != state["pricing"][args.plan]["prior"]:
            raise StateError(f"{args.plan} restore did not reproduce captured state")
        state["pricing"][args.plan]["restored"] = True
        atomic_write(args.path, state)
    elif args.command == "set-infrastructure":
        expected_prefix = state["target"]["resourceGroup"]["id"] + "/providers/microsoft.keyvault/vaults/"
        if not canonical_id(args.key_vault_id).startswith(expected_prefix):
            raise StateError("Key Vault is outside the exact lab resource group")
        state["infrastructure"] = {
            "workspaceName": args.workspace_name,
            "keyVaultName": args.key_vault_name,
            "keyVaultId": canonical_id(args.key_vault_id),
            "location": args.location,
        }
        atomic_write(args.path, state)
    elif args.command == "infrastructure-field":
        value = (state.get("infrastructure") or {}).get(args.field)
        if value is None:
            raise StateError(f"infrastructure field is unavailable: {args.field}")
        print(value)
    elif args.command == "resource-group-status":
        print("owned" if state["resourceGroupOwnership"]["ownedByLab"] else "reused")
    elif args.command == "complete-deployment":
        missing = set(state["expectedResources"]) - set(state["resources"])
        if missing:
            raise StateError(
                "cannot complete deployment before every shared resource is claimed: "
                + ", ".join(sorted(missing))
            )
        for plan in PLANS:
            record = state["pricing"][plan]
            if record["changedByRun"] and not record["applied"]:
                raise StateError(f"cannot complete deployment before {plan} is verified")
        state["deploymentComplete"] = True
        atomic_write(args.path, state)
    elif args.command == "complete-cleanup":
        for plan in PLANS:
            record = state["pricing"][plan]
            if record["changedByRun"] and not record["restored"]:
                raise StateError(f"cannot complete cleanup before {plan} is restored")
        state["cleanupComplete"] = True
        atomic_write(args.path, state)
    else:
        raise StateError(f"unsupported command {args.command}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StateError as exc:
        print(f"state error: {exc}", file=sys.stderr)
        raise SystemExit(2)
