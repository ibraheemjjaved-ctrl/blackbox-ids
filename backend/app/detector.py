"""detector.py - runs Model B on the capture agent's live summaries.

Model B is trained by ml/train_model_b.py and saved as /models/model_b.joblib.
It holds two models:
  classifier  Random Forest -> Normal / PortScan / Flood / BruteForce, with a confidence 0-1
  anomaly     Isolation Forest trained on normal traffic only -> "does this look unlike
              anything normal we recorded?" (shown on the Live page, never raises an alert)

If the file is missing, predict() returns None for every row and the dashboard shows "—".
If the file changes (you retrained), the new one is loaded automatically - no restart needed.
"""
import os
import threading

import joblib

MODEL_PATH = "/models/model_b.joblib"

_lock = threading.Lock()
_cache = {"mtime": None, "bundle": None}


def _bundle():
    try:
        mtime = os.path.getmtime(MODEL_PATH)
    except OSError:
        return None                           # not trained yet
    with _lock:
        if _cache["mtime"] != mtime:
            _cache["bundle"] = joblib.load(MODEL_PATH)
            _cache["mtime"] = mtime
        return _cache["bundle"]


def is_ready() -> bool:
    return _bundle() is not None


def predict(feature_rows: list[dict]) -> list[dict | None]:
    """feature_rows: one dict per sender (packets, bytes, avg_size, ...).
    Returns one {"label", "confidence", "unusual"} per row, or None if there's no model."""
    bundle = _bundle()
    if bundle is None or not feature_rows:
        return [None] * len(feature_rows)

    names = bundle["features"]
    X = [[float(row[n]) for n in names] for row in feature_rows]

    probs = bundle["classifier"].predict_proba(X)
    classes = bundle["classifier"].classes_
    scores = bundle["anomaly"].decision_function(X)        # below 0 = unlike normal traffic
    cutoff = bundle.get("anomaly_cutoff", 0.0)

    out = []
    for p, score in zip(probs, scores):
        best = int(p.argmax())
        out.append({
            "label": str(classes[best]),
            "confidence": round(float(p[best]), 3),
            "unusual": bool(score < cutoff),
        })
    return out
