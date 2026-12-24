from __future__ import annotations

import re
import unittest
from pathlib import Path


class SupplyChainTests(unittest.TestCase):
    def test_active_and_reusable_workflows_are_identical(self) -> None:
        active = Path(".github/workflows/model-scan.yml").read_text(encoding="utf-8")
        reusable = Path("ci/github-actions-model-scan.yml").read_text(encoding="utf-8")
        self.assertEqual(active, reusable)

    def test_every_action_is_pinned_to_full_commit_sha(self) -> None:
        workflow = Path(".github/workflows/model-scan.yml").read_text(encoding="utf-8")
        uses = re.findall(r"^\s*uses:\s*([^\s#]+)", workflow, flags=re.MULTILINE)
        self.assertGreaterEqual(len(uses), 3)
        for action in uses:
            self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")

    #: First Azure/login release that sends the OIDC token to `az login` through
    #: standard input. Earlier releases put it on the command line, which other
    #: local users of a shared Linux runner can read.
    MINIMUM_AZURE_LOGIN_VERSION = (3, 1, 1)

    def test_azure_login_keeps_the_oidc_token_off_the_command_line(self) -> None:
        workflow = Path(".github/workflows/model-scan.yml").read_text(encoding="utf-8")
        login = re.search(
            r"^\s*uses:\s*Azure/login@[0-9a-f]{40} # v(\d+)\.(\d+)\.(\d+)$",
            workflow,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(login, "the Azure login pin must name its exact release")
        self.assertGreaterEqual(
            tuple(int(part) for part in login.groups()), self.MINIMUM_AZURE_LOGIN_VERSION
        )

    def test_installer_requires_https_and_checksum(self) -> None:
        installer = Path("scripts/install-defender-cli.sh").read_text(encoding="utf-8")
        for required in (
            "DEFENDER_CLI_SHA256",
            "--proto '=https'",
            "--tlsv1.2",
            "sha256sum --check --status",
            "[[ \"$DEFENDER_CLI_URL\" == https://* ]]",
        ):
            self.assertIn(required, installer)
        self.assertNotRegex(installer, r"curl[^\n]*(?:\\\n[^\n]*)*\|\s*(?:ba)?sh\b")
        self.assertNotIn("eval ", installer)

    def test_ci_does_not_generate_or_scan_demo_payloads(self) -> None:
        workflow = Path(".github/workflows/model-scan.yml").read_text(encoding="utf-8")
        self.assertNotIn("payloads/artifacts", workflow)
        self.assertNotIn("build_malicious", workflow)
        self.assertIn("find models", workflow)
        self.assertIn("missing runs array", workflow)

    def test_python_runtime_dependencies_are_exactly_pinned(self) -> None:
        requirements = Path("payloads/requirements.txt").read_text(encoding="utf-8")
        package_lines = [
            line.strip()
            for line in requirements.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertTrue(package_lines)
        for line in package_lines:
            self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[^=\s]+$")

    def test_readme_declares_standalone_status_and_has_no_stale_site_links(self) -> None:
        readme = Path("README.md").read_text(encoding="utf-8")
        self.assertIn("There is currently no published companion blog post", readme)
        self.assertIn("intentionally omitted", readme)
        self.assertNotIn("ninelivesinfosec.com", readme)
        self.assertNotIn("symlinked from", readme)
        self.assertNotIn("curl -sL", readme)


if __name__ == "__main__":
    unittest.main()
