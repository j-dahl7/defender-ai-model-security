from __future__ import annotations

import os
import pickletools
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


PAYLOAD_DIR = Path(__file__).resolve().parents[1] / "payloads"
sys.path.insert(0, str(PAYLOAD_DIR))

import build_malicious_reduce  # noqa: E402


class UnsafePayloadBoundaryTests(unittest.TestCase):
    def test_reduce_builder_refuses_without_exact_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ, {}, clear=True
        ):
            output = Path(directory)
            with self.assertRaisesRegex(SystemExit, "Refusing to build"):
                build_malicious_reduce.main(output)
            self.assertFalse((output / "malicious_reduce.pkl").exists())

    def test_reduce_builder_is_bounded_and_inspected_without_loading(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ,
            {"CONFIRM_UNSAFE_MODEL_ARTIFACTS": "BUILD-PICKLE-RCE-DEMO"},
            clear=True,
        ):
            output = Path(directory)
            build_malicious_reduce.main(output)
            artifact = output / "malicious_reduce.pkl"
            data = artifact.read_bytes()

            opcodes = [operation.name for operation, _, _ in pickletools.genops(data)]
            self.assertIn("REDUCE", opcodes)
            self.assertIn(b"/tmp/defender-ai-model-security-PWNED", data)
            lowered = data.lower()
            for forbidden in (b"http://", b"https://", b"curl ", b"wget ", b"rm -"):
                self.assertNotIn(forbidden, lowered)
            self.assertFalse(artifact.is_symlink())

    def test_builder_does_not_print_or_embed_an_unpickle_recipe(self) -> None:
        source = (PAYLOAD_DIR / "build_malicious_reduce.py").read_text(encoding="utf-8")
        self.assertNotIn("pickle.load(", source)
        self.assertNotIn("joblib.load(", source)
        self.assertIn("Do not unpickle it", source)

    def test_optional_torch_builder_gates_before_importing_torch(self) -> None:
        source = (PAYLOAD_DIR / "build_unsafe_torchscript.py").read_text(
            encoding="utf-8"
        )
        guard = source.index("require_unsafe_confirmation()")
        torch_import = source.index("import torch")
        self.assertLess(guard, torch_import)
        self.assertIn("/tmp/defender-ai-model-security-TORCH-PWNED", source)
        self.assertNotIn("https://", source)

    def test_fake_source_credentials_are_not_contiguous_literals(self) -> None:
        source = (PAYLOAD_DIR / "build_secret_exposed.py").read_text(encoding="utf-8")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", source)
        self.assertNotIn("ghp_1234567890abcdef", source)


if __name__ == "__main__":
    unittest.main()
