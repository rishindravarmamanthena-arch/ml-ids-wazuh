"""
Phase 5: Score every window, label attack windows from attacks.csv,
and compute detection metrics (AUC-ROC, precision, recall).
"""
import argparse
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (roc_auc_score, roc_curve, precision_score,
                             recall_score, f1_score, confusion_matrix)
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from train import prepare, anomaly_score


def label_windows(windows, attacks, window_min=5):
    lab = pd.Series(0, index=windows.index)
    for _, a in attacks.iterrows():
        start = pd.Timestamp(a["start_utc"])
        end = pd.Timestamp(a["end_utc"])
        # a window [w, w+5min) is an attack window if it overlaps the attack
        hit = (windows["window"] <= end) & (windows["window"] + pd.Timedelta(minutes=window_min) > start)
        lab[hit] = 1
    return lab


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="all.csv")
    ap.add_argument("--attacks", default="attacks.csv")
    ap.add_argument("--model", default="model.joblib")
    args = ap.parse_args()

    bundle = joblib.load(args.model)
    model, threshold = bundle["model"], bundle["threshold"]

    df = pd.read_csv(args.data, parse_dates=["window"])
    df["window"] = pd.to_datetime(df["window"], utc=True)
    attacks = pd.read_csv(args.attacks)

    df["score"] = anomaly_score(model, prepare(df))
    df["label"] = label_windows(df, attacks).values
    df["pred"] = (df["score"] > threshold).astype(int)

    n_attack = int(df["label"].sum())
    print(f"Total windows: {len(df)}   Attack windows: {n_attack}   Normal: {len(df)-n_attack}\n")

    auc = roc_auc_score(df["label"], df["score"])
    prec = precision_score(df["label"], df["pred"], zero_division=0)
    rec = recall_score(df["label"], df["pred"], zero_division=0)
    f1 = f1_score(df["label"], df["pred"], zero_division=0)
    tn, fp, fn, tp = confusion_matrix(df["label"], df["pred"]).ravel()

    print(f"AUC-ROC:    {auc:.3f}")
    print(f"Precision:  {prec:.3f}")
    print(f"Recall:     {rec:.3f}")
    print(f"F1 score:   {f1:.3f}")
    print(f"Confusion:  TP={tp} FP={fp} FN={fn} TN={tn}\n")

    print("Attack windows and whether caught:")
    cols = ["window", "score", "pred", "event_count", "auth_fail",
            "invalid_user", "sudo_count", "fim_added", "fim_modified", "distinct_srcip"]
    print(df[df["label"] == 1][cols].to_string(index=False))

    # ROC curve
    fpr, tpr, _ = roc_curve(df["label"], df["score"])
    plt.figure(figsize=(6, 5))
    plt.plot(fpr, tpr, label=f"AUC = {auc:.3f}", linewidth=2)
    plt.plot([0, 1], [0, 1], "k--", alpha=0.4)
    plt.xlabel("False Positive Rate"); plt.ylabel("True Positive Rate")
    plt.title("ROC Curve — Isolation Forest IDS"); plt.legend(); plt.grid(alpha=0.3)
    plt.tight_layout(); plt.savefig("roc_curve.png", dpi=150)

    # Score timeline
    plt.figure(figsize=(11, 4))
    normal = df[df["label"] == 0]; atk = df[df["label"] == 1]
    plt.scatter(normal["window"], normal["score"], s=12, label="normal", alpha=0.6)
    plt.scatter(atk["window"], atk["score"], s=60, color="red", label="attack", zorder=5)
    plt.axhline(threshold, color="orange", linestyle="--", label=f"threshold {threshold:.3f}")
    plt.xlabel("time"); plt.ylabel("anomaly score"); plt.title("Anomaly score over time")
    plt.legend(); plt.grid(alpha=0.3); plt.tight_layout(); plt.savefig("score_timeline.png", dpi=150)

    df.to_csv("scored.csv", index=False)
    print("\nSaved roc_curve.png, score_timeline.png, scored.csv")
