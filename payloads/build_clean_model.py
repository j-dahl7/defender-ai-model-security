"""Build a clean baseline model.

Trains a RandomForest on sklearn's iris dataset and persists it via joblib
(pickle under the hood). This is the negative control — Defender should NOT
alert on this file.
"""
from __future__ import annotations

import joblib
from pathlib import Path
from sklearn.datasets import load_iris
from sklearn.ensemble import RandomForestClassifier

from build_utils import atomic_artifact


def main(out_dir: Path) -> None:
    X, y = load_iris(return_X_y=True)
    model = RandomForestClassifier(n_estimators=10, random_state=42)
    model.fit(X, y)
    out_path = out_dir.resolve(strict=False) / "clean_iris_rf.pkl"
    with atomic_artifact(out_dir, out_path.name) as temporary:
        joblib.dump(model, temporary)
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main(Path(__file__).resolve().parent / "artifacts")
