"""Build an optional, explicitly gated unsafe PyTorch checkpoint.

The generated .pt file contains a pickle reducer that writes one fixed local
sentinel under /tmp if deserialized. It performs no network access, but it is
still a code-execution payload and must never be loaded outside a disposable
lab. The default deploy does not install Torch, build this file, or register it.
"""

from __future__ import annotations

import os
from pathlib import Path

from build_utils import atomic_artifact, require_unsafe_confirmation


SENTINEL_COMMAND = (
    "printf 'torch.load triggered bounded demo code execution\\n' "
    "> /tmp/defender-ai-model-security-TORCH-PWNED"
)


class UnsafeOp:
    def __reduce__(self):
        return (os.system, (SENTINEL_COMMAND,))


def main(out_dir: Path) -> None:
    require_unsafe_confirmation()
    try:
        import torch
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise SystemExit(
            "Torch is optional and must be reviewed and installed explicitly before building this sample."
        ) from exc

    state_dict = {
        "model.fc.weight": torch.randn(10, 5),
        "model.fc.bias": torch.randn(10),
        "_metadata": UnsafeOp(),
    }
    out_path = out_dir.resolve(strict=False) / "unsafe_torchscript.pt"
    with atomic_artifact(out_dir, out_path.name) as temporary:
        torch.save(state_dict, temporary)
    print(f"Wrote gated unsafe artifact {out_path} ({out_path.stat().st_size} bytes)")
    print("Do not load it. Use a non-executing model scanner in a disposable lab.")


if __name__ == "__main__":
    main(Path(__file__).resolve().parent / "artifacts")
