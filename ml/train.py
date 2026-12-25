"""
Phase 4: Train an Isolation Forest on baseline feature windows and
pick an anomaly threshold from held-out normal data.
"""
import argparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES = [
    "event_count", "distinct_rules", "max_level", "mean_level", "high_level_count",
    "auth_fail", "auth_success", "invalid_user", "sudo_count",
    "fim_added", "fim_modified", "fim_deleted",
    "distinct_srcip", "distinct_srcuser", "hour_sin", "hour_cos",
]
# Skewed count features get log(1 + x); levels and hour encodings stay as they are
LOG_COLS = [
    "event_count", "distinct_rules", "high_level_count",
    "auth_fail", "auth_success", "invalid_user", "sudo_count",
    "fim_added", "fim_modified", "fim_deleted",
    "distinct_srcip", "distinct_srcuser",
]


def prepare(df):
    X = df[FEATURES].astype(float).copy()
    X[LOG_COLS] = np.log1p(X[LOG_COLS])
    return X


def anomaly_score(model, X):
    # score_samples: higher = more normal. Flip it so higher = more anomalous.
    return -model.score_samples(X)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="features.csv")
    ap.add_argument("--percentile", type=float, default=99.0,
                    help="threshold = this percentile of validation scores")
    ap.add_argument("--val-frac", type=float, default=0.2)
    ap.add_argument("--out", default="model.joblib")
    args = ap.parse_args()

    df = pd.read_csv(args.data, parse_dates=["window"]).sort_values("window")
    if len(df) < 500:
        print(f"WARNING: only {len(df)} windows. Fine for a smoke test, "
              f"too few for a real model (aim for 850+).\n")

    split = int(len(df) * (1 - args.val_frac))
    train, val = df.iloc[:split], df.iloc[split:]
    print(f"Train: {len(train)} windows  {train['window'].min()} -> {train['window'].max()}")
    print(f"Val:   {len(val)} windows  {val['window'].min()} -> {val['window'].max()}")

    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42)
    model.fit(prepare(train))

    val_scores = anomaly_score(model, prepare(val))
    threshold = float(np.percentile(val_scores, args.percentile))
    flagged = int((val_scores > threshold).sum())
    per_day = 288 * (100 - args.percentile) / 100

    print(f"\nThreshold ({args.percentile}th pct of validation): {threshold:.4f}")
    print(f"Validation windows over threshold: {flagged}/{len(val)}")
    print(f"Expected false alarms at 5-min windows: ~{per_day:.1f} per day")

    val = val.assign(score=val_scores)
    cols = ["window", "score", "event_count", "auth_fail", "sudo_count",
            "fim_added", "max_level"]
    print("\nMost anomalous validation windows (should look ordinary):")
    print(val.nlargest(5, "score")[cols].to_string(index=False))

    joblib.dump({
        "model": model,
        "features": FEATURES,
        "log_cols": LOG_COLS,
        "threshold": threshold,
        "percentile": args.percentile,
        "trained_on": [str(train["window"].min()), str(train["window"].max())],
    }, args.out)
    print(f"\nSaved model bundle to {args.out}")
