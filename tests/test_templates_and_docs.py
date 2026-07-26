from __future__ import annotations

import json
import unittest
from pathlib import Path


class SentinelContractTests(unittest.TestCase):
    def test_every_rule_has_provenance_and_conditional_deployment(self) -> None:
        bicep = Path("infra/sentinel-rules.bicep").read_text(encoding="utf-8")
        self.assertEqual(3, bicep.count("Owner: ${ownerMarker}."))
        for condition in (
            "if (deployModelWriteRule)",
            "if (deployRepeatedWritesRule)",
            "if (deployDeploymentReviewRule)",
            "if (deployWorkbook)",
        ):
            self.assertIn(condition, bicep)
        self.assertIn("provenance: ownerMarker", bicep)

    def test_detection_language_matches_available_telemetry(self) -> None:
        bicep = Path("infra/sentinel-rules.bicep").read_text(encoding="utf-8")
        self.assertIn("WriteEvents = count()", bicep)
        self.assertIn("does not identify malicious behavior or a scan result", bicep)
        self.assertIn("does not claim a scan was absent or incomplete", bicep)
        self.assertNotIn("before scan completed", bicep.lower())
        self.assertNotIn("  (SecurityAlert", bicep)
        self.assertNotIn("Ai.AIModelScan", bicep)
        self.assertIn("enabled: enableAuditRules", bicep)

    def test_workbook_repeats_evidence_limits(self) -> None:
        workbook = json.loads(Path("infra/workbook.json").read_text(encoding="utf-8"))
        text = json.dumps(workbook)
        self.assertIn("no Defender model-scan verdicts", text)
        self.assertIn("not proof of compromise", text)
        self.assertNotIn("SecurityAlert", text)
        self.assertNotIn("Ai.AIModelScan", text)

    def test_infrastructure_exposes_exact_key_vault_id_for_cleanup(self) -> None:
        main = Path("infra/main.bicep").read_text(encoding="utf-8")
        self.assertIn("output kvId string = kv.id", main)


class DeploymentStaticSafetyTests(unittest.TestCase):
    def test_provenance_marker_is_consistent_across_lifecycle_tools(self) -> None:
        deploy = Path("scripts/deploy-lab.sh").read_text(encoding="utf-8")
        cleanup = Path("scripts/cleanup.sh").read_text(encoding="utf-8")
        state = Path("scripts/lab_state.py").read_text(encoding="utf-8")
        marker = "nine-lives-zero-trust:defender-ai-model-security:v2"
        self.assertIn(marker, deploy)
        self.assertIn(marker, cleanup)
        self.assertIn(marker, state)

    def test_deploy_has_no_fail_open_or_implicit_shared_mutation(self) -> None:
        deploy = Path("scripts/deploy-lab.sh").read_text(encoding="utf-8")
        for forbidden in (
            "|| true",
            "az provider register",
            "az security pricing create",
            "AIPromptEvidence\",\"isEnabled\":\"True",
        ):
            self.assertNotIn(forbidden, deploy)
        self.assertIn("SUBSCRIPTION_ID=\"${SUBSCRIPTION_ID:?", deploy)
        self.assertIn("CONFIRM_SUBSCRIPTION_SCOPE", deploy)
        self.assertIn("CONFIRM_PORTAL_AI_MODEL_SECURITY", deploy)
        self.assertNotIn("AIModelScanner", deploy)
        self.assertIn("onboardingStates/default", deploy)
        self.assertIn("mark-plan-change", deploy)
        self.assertIn("mark-plan-applied", deploy)

    def test_default_deploy_does_not_build_unsafe_artifacts(self) -> None:
        deploy = Path("scripts/deploy-lab.sh").read_text(encoding="utf-8")
        self.assertIn('BUILD_UNSAFE_PAYLOADS="${BUILD_UNSAFE_PAYLOADS:-false}"', deploy)
        self.assertIn("CONFIRM_UNSAFE_MODEL_ARTIFACTS", deploy)
        clean_position = deploy.index("build_clean_model.py")
        guard_position = deploy.index('if [[ "$BUILD_UNSAFE_PAYLOADS" == "true" ]]', clean_position)
        unsafe_position = deploy.index("build_malicious_reduce.py", clean_position)
        self.assertLess(guard_position, unsafe_position)


if __name__ == "__main__":
    unittest.main()
