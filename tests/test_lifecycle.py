from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts import lab_state


class LifecycleStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.subscription = "11111111-2222-3333-4444-555555555555"
        self.workspace_id = (
            f"/subscriptions/{self.subscription}/resourceGroups/sentinel-rg/providers/"
            "Microsoft.OperationalInsights/workspaces/sentinel-law"
        )
        self.target = lab_state.target_definition(
            self.subscription,
            self.workspace_id,
            "sentinel-rg",
            "sentinel-law",
            "eastus2",
            "ai-model-sec-lab-rg",
        )
        self.pricing_documents = {
            "CloudPosture": {
                "properties": {
                    "pricingTier": "Free",
                    "enforce": "True",
                }
            },
            "AI": {
                "properties": {
                    "pricingTier": "Standard",
                    "extensions": [
                        {
                            "name": "AIPromptEvidence",
                            "isEnabled": "False",
                            "additionalExtensionProperties": {"retentionDays": "30"},
                        }
                    ],
                }
            },
        }

    def test_rerun_preserves_original_pricing_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            first, created = lab_state.ensure_state(
                path, self.target, self.pricing_documents, False
            )
            self.assertTrue(created)
            first_snapshot = copy.deepcopy(first["pricing"])

            unrelated_current = {
                "CloudPosture": {"properties": {"pricingTier": "Standard"}},
                "AI": {"properties": {"pricingTier": "Free"}},
            }
            second, created = lab_state.ensure_state(
                path, self.target, unrelated_current, False
            )
            self.assertFalse(created)
            self.assertEqual(first_snapshot, second["pricing"])
            self.assertEqual("True", second["pricing"]["CloudPosture"]["prior"]["enforce"])

            desired_ai = second["pricing"]["AI"]["desired"]
            extensions = {item["name"]: item for item in desired_ai["extensions"]}
            self.assertNotIn("AIModelScanner", extensions)
            self.assertEqual("False", extensions["AIPromptEvidence"]["isEnabled"])
            self.assertEqual(
                {"retentionDays": "30"},
                extensions["AIPromptEvidence"]["additionalExtensionProperties"],
            )

    def test_target_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            lab_state.ensure_state(path, self.target, self.pricing_documents, False)
            drifted = lab_state.target_definition(
                self.subscription,
                self.workspace_id.replace("sentinel-law", "other-law"),
                "sentinel-rg",
                "other-law",
                "eastus2",
                "ai-model-sec-lab-rg",
            )
            with self.assertRaisesRegex(lab_state.StateError, "target mismatch"):
                lab_state.ensure_state(path, drifted, self.pricing_documents, False)

    def test_unmarked_shared_resource_collision_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state, _ = lab_state.ensure_state(
                path, self.target, self.pricing_documents, False
            )
            key = "rule:rule-aml-model-write-audit"
            with self.assertRaisesRegex(lab_state.StateError, "provenance"):
                lab_state.claim_resource(
                    state,
                    key,
                    state["expectedResources"][key],
                    exists=True,
                    valid=False,
                )

    def test_even_provenance_marked_preexisting_resource_is_not_adopted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state, _ = lab_state.ensure_state(
                path, self.target, self.pricing_documents, False
            )
            key = "rule:rule-aml-model-write-audit"
            with self.assertRaisesRegex(lab_state.StateError, "refusing to adopt"):
                lab_state.claim_resource(
                    state,
                    key,
                    state["expectedResources"][key],
                    exists=True,
                    valid=True,
                )

    def test_restore_requires_unchanged_desired_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state, _ = lab_state.ensure_state(
                path, self.target, self.pricing_documents, False
            )
            record = state["pricing"]["CloudPosture"]
            record["changedByRun"] = True
            record["applied"] = True

            self.assertEqual(
                "restore",
                lab_state.restore_action(state, "CloudPosture", record["desired"]),
            )
            self.assertEqual(
                "already",
                lab_state.restore_action(state, "CloudPosture", record["prior"]),
            )
            drifted = copy.deepcopy(record["desired"])
            drifted["enforce"] = "False"
            with self.assertRaisesRegex(lab_state.StateError, "no longer matches"):
                lab_state.restore_action(state, "CloudPosture", drifted)

    def test_manifest_contains_only_exact_deterministic_resource_ids(self) -> None:
        expected = lab_state.expected_resources(self.target)
        self.assertEqual(4, len(expected))
        for resource_id in expected.values():
            self.assertTrue(resource_id.startswith(f"/subscriptions/{self.subscription}"))
            self.assertNotIn("*", resource_id)


class CleanupStaticSafetyTests(unittest.TestCase):
    def test_cleanup_has_no_prefix_enumeration_or_manual_free_tier(self) -> None:
        cleanup = Path("scripts/cleanup.sh").read_text(encoding="utf-8")
        forbidden = (
            "list-deleted",
            "starts_with",
            "--tier Free",
            "pricing create",
            "amlmodelsec-kv-*",
            "|| true",
        )
        for value in forbidden:
            self.assertNotIn(value, cleanup)
        self.assertIn("CONFIRM_EXACT_KEY_VAULT_PURGE", cleanup)
        self.assertIn("properties", cleanup)
        self.assertIn("vaultId", cleanup)


if __name__ == "__main__":
    unittest.main()
