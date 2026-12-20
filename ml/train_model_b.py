"""train_model_b.py - train Model B on our own recordings from the capture agent.

Run it with:   docker compose run --rm trainer-b

What it does:
 1. reads every CSV in /recordings (made by: capture_agent.py --record <label>)
 2. each row = one sender's 5-second summary, 12 numbers + a label (no IP addresses)
 3. splits each recording by time: first 80% of it for training, last 20% for testing
    (neighbouring 5-second windows look almost the same, so a random split would let the
     model "see" the test rows during training and the score would be fake)
 4. trains a Random Forest  -> Normal / PortScan / Flood / BruteForce
 5. trains an Isolation Forest on Normal rows only -> flags traffic unlike anything normal
 6. saves model_b.joblib + model_b_report.json + a confusion matrix picture into /models
The API picks up the new model by itself within a few seconds - no restart needed.
"""
import argparse
import glob
import json
import os
import sys
import time
from datetime import datetime, timezone

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             classification_report, confusion_matrix)

REC_DIR = "/recordings"
OUT_DIR = "/models"

# must match FEATURES in agent/capture_agent.py, in the same order
FEATURES = ["packets", "bytes", "avg_size", "unique_dst_ports", "syn_count", "syn_ratio",
            "rst_count", "tcp_count", "udp_count", "icmp_count", "top_port", "top_port_share"]
LABEL_MAP = {"normal": "Normal", "portscan": "PortScan", "flood": "Flood", "bruteforce": "BruteForce"}
ALL_CLASSES = ["Normal", "PortScan", "Flood", "BruteForce"]
MIN_ROWS = 20          # fewer rows than this for a label = not enough to learn from


def load_recordings():
    files = sorted(glob.glob(os.path.join(REC_DIR, "*.csv")))
    if not files:
        sys.exit(f"No recordings found in the recordings folder. Record some with capture_agent.py --record first.")
    parts = []
    for i, path in enumerate(files):
        df = pd.read_csv(path)
        missing = [c for c in FEATURES + ["window_start", "label"] if c not in df.columns]
        if missing:
            print(f"  skipping {os.path.basename(path)}: missing columns {missing}")
            continue
        df["label"] = df["label"].map(LABEL_MAP)
        df = df.dropna(subset=["label"])
        df["recording"] = i
        parts.append(df)
        print(f"  {os.path.basename(path)}: {len(df)} rows {df['label'].value_counts().to_dict()}")
    if not parts:
        sys.exit("None of the recordings could be used.")
    return pd.concat(parts, ignore_index=True)


def time_split(df, test_share):
    """In every recording, per label: earliest windows -> train, latest windows -> test."""
    train_idx, test_idx = [], []
    for _, group in df.groupby(["recording", "label"]):
        group = group.sort_values("window_start")
        cut = int(round(len(group) * (1 - test_share)))
        cut = min(max(cut, 1), len(group) - 1) if len(group) > 1 else len(group)
        train_idx += group.index[:cut].tolist()
        test_idx += group.index[cut:].tolist()
    return df.loc[train_idx], df.loc[test_idx]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--trees", type=int, default=200)
    p.add_argument("--test-share", type=float, default=0.2)
    args = p.parse_args()
    start = time.time()

    print("Reading recordings...")
    df = load_recordings()
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df = df.dropna(subset=FEATURES)

    counts = df["label"].value_counts()
    print("\nRows per label:", counts.to_dict())
    too_few = [c for c, n in counts.items() if n < MIN_ROWS]
    if too_few:
        sys.exit(f"Not enough rows for {too_few} (need at least {MIN_ROWS} each). Record for longer.")
    if "Normal" not in counts or len(counts) < 2:
        sys.exit("Need Normal recordings plus at least one attack type.")
    classes = [c for c in ALL_CLASSES if c in counts]

    train, test = time_split(df, args.test_share)
    X_train, y_train = train[FEATURES].to_numpy(), train["label"].to_numpy()
    X_test, y_test = test[FEATURES].to_numpy(), test["label"].to_numpy()
    print(f"Train rows: {len(train)}   Test rows: {len(test)}")

    clf = RandomForestClassifier(n_estimators=args.trees, max_depth=20, min_samples_leaf=2,
                                 class_weight="balanced", n_jobs=-1, random_state=42)
    t0 = time.time()
    clf.fit(X_train, y_train)

    normal_train = X_train[y_train == "Normal"]
    iso = IsolationForest(n_estimators=200, contamination="auto", random_state=42).fit(normal_train)
    # flag as "unusual" anything stranger than the strangest 1% of normal training traffic
    cutoff = float(np.percentile(iso.decision_function(normal_train), 1))
    train_secs = time.time() - t0

    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    report = classification_report(y_test, y_pred, labels=classes, output_dict=True, zero_division=0)
    print("\n" + classification_report(y_test, y_pred, labels=classes, digits=4, zero_division=0))
    print("Confusion matrix (rows = real label, columns = predicted):")
    print(pd.DataFrame(cm, index=classes, columns=classes).to_string())

    unusual_attacks = float((iso.decision_function(X_test[y_test != "Normal"]) < cutoff).mean()) \
        if (y_test != "Normal").any() else None

    joblib.dump({"classifier": clf, "anomaly": iso, "anomaly_cutoff": cutoff,
                 "features": FEATURES, "classes": classes,
                 "trained_at": datetime.now(timezone.utc).isoformat()},
                os.path.join(OUT_DIR, "model_b.joblib"), compress=3)

    summary = {
        "model": "RandomForestClassifier + IsolationForest",
        "trees": args.trees,
        "features": FEATURES,
        "recordings": int(df["recording"].nunique()),
        "rows_used_per_label": counts.to_dict(),
        "train_rows": len(train),
        "test_rows": len(test),
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "per_class": {c: {k: round(v, 4) for k, v in report[c].items()} for c in classes},
        "confusion_matrix": {"labels": classes, "matrix": cm.tolist()},
        "feature_importance": dict(zip(FEATURES, clf.feature_importances_.round(4).tolist())),
        "attack_windows_flagged_unusual": None if unusual_attacks is None else round(unusual_attacks, 4),
        "training_seconds": round(train_secs, 1),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(os.path.join(OUT_DIR, "model_b_report.json"), "w") as f:
        json.dump(summary, f, indent=2)

    fig, ax = plt.subplots(figsize=(6, 5))
    ConfusionMatrixDisplay(cm, display_labels=classes).plot(ax=ax, cmap="Blues", colorbar=False)
    ax.set_title("Model B - test windows")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "model_b_confusion_matrix.png"), dpi=120)

    print(f"\nSaved Model B to the models folder ({time.time() - start:.1f} s). "
          "The API will start using it within a few seconds.")


if __name__ == "__main__":
    main()
