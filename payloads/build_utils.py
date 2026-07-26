"""Shared safety controls for locally generated lab artifacts."""

from __future__ import annotations

import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


UNSAFE_CONFIRMATION = "BUILD-PICKLE-RCE-DEMO"


def require_unsafe_confirmation() -> None:
    """Require an explicit acknowledgement before producing code-execution data."""

    if os.environ.get("CONFIRM_UNSAFE_MODEL_ARTIFACTS") != UNSAFE_CONFIRMATION:
        raise SystemExit(
            "Refusing to build a deserialization code-execution artifact. "
            f"Set CONFIRM_UNSAFE_MODEL_ARTIFACTS={UNSAFE_CONFIRMATION} only in a disposable lab."
        )


@contextmanager
def atomic_artifact(out_dir: Path, filename: str) -> Iterator[Path]:
    """Yield a private temporary path and atomically publish the final artifact."""

    if Path(filename).name != filename:
        raise ValueError("artifact filename must not contain a path")
    if out_dir.is_symlink():
        raise RuntimeError(f"refusing a symlinked output directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    if not out_dir.is_dir() or out_dir.is_symlink():
        raise RuntimeError(f"output location is not a real directory: {out_dir}")
    resolved_dir = out_dir.resolve(strict=True)
    destination = resolved_dir / filename
    if destination.is_symlink():
        raise RuntimeError(f"refusing a symlinked artifact destination: {destination}")

    descriptor, temporary_name = tempfile.mkstemp(
        dir=resolved_dir,
        prefix=f".{filename}.",
        suffix=".tmp",
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        yield temporary
        if not temporary.is_file() or temporary.is_symlink():
            raise RuntimeError("artifact builder did not produce a regular file")
        os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
