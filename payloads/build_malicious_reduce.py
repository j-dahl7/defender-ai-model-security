"""Build an explicitly gated pickle deserialization code-execution sample.

The serialized object invokes a fixed local-only command if someone ignores
the warning and unpickles it. It performs no network access and can only write
one sentinel file under /tmp, but it is still executable untrusted data.
Never load the generated artifact; inspect it with a non-executing scanner or
``pickletools`` inside a disposable lab.
"""

from __future__ import annotations

import os
import pickle
from pathlib import Path

from build_utils import atomic_artifact, require_unsafe_confirmation


SENTINEL_COMMAND = (
    "printf 'model load triggered bounded demo code execution\\n' "
    "> /tmp/defender-ai-model-security-PWNED"
)


class ReducePayload:
    """Invoke the fixed sentinel command if the artifact is deserialized."""

    def __reduce__(self):
        return (os.system, (SENTINEL_COMMAND,))


def main(out_dir: Path) -> None:
    require_unsafe_confirmation()
    out_path = out_dir.resolve(strict=False) / "malicious_reduce.pkl"
    with atomic_artifact(out_dir, out_path.name) as temporary:
        with temporary.open("wb") as stream:
            pickle.dump(ReducePayload(), stream)
    print(f"Wrote gated unsafe artifact {out_path} ({out_path.stat().st_size} bytes)")
    print("Do not unpickle it. Use Defender CLI or pickletools for non-executing inspection.")


if __name__ == "__main__":
    main(Path(__file__).resolve().parent / "artifacts")
