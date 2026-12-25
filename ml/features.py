"""
Phase 3: Turn Wazuh archive events into one feature row
per (host, time window).
"""
import argparse
import glob
import gzip
import json

import numpy as np
import pandas as pd

ARCHIVE_GLOB = "/var/ossec/logs/archives/**/*"


def open_any(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def archive_files():
    files = glob.glob(ARCHIVE_GLOB, recursive=True)
    return sorted(f for f in files if f.endswith(".json") or f.endswith(".json.gz"))


def parse_events(paths):
    rows = []
    for path in paths:
        with open_any(path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                agent = e.get("agent", {})
                if agent.get("id", "000") == "000":
                    continue  # skip the manager's self-monitoring
                rule = e.get("rule", {})
                groups = rule.get("groups", [])
                data = e.get("data", {})
                fim = e.get("syscheck", {}).get("event")
                rows.append({
                    "ts": e.get("timestamp"),
                    "agent": agent.get("name"),
                    "rule_id": rule.get("id"),
                    # NaN for events no rule matched, so they don't dilute severity
                    "level": rule["level"] if "level" in rule else np.nan,
                    "auth_fail": int(any(g in groups for g in
                                         ("authentication_failed", "authentication_failures"))),
                    "auth_success": int("authentication_success" in groups),
                    "invalid_user": int("invalid_login" in groups),
                    "sudo": int("sudo" in groups),
                    "fim_added": int(fim == "added"),
                    "fim_modified": int(fim == "modified"),
                    "fim_deleted": int(fim == "deleted"),
                    "srcip": data.get("srcip"),
                    "srcuser": data.get("srcuser"),
                })
    df = pd.DataFrame(rows)
    df["ts"] = pd.to_datetime(df["ts"], format="%Y-%m-%dT%H:%M:%S.%f%z",
                              utc=True, errors="coerce")
    return df.dropna(subset=["ts", "agent"])


def fill_within_segments(part, window_min, max_gap_min):
    """Add zero rows for quiet windows, but only inside periods the host was up.
    A gap longer than max_gap_min means the host was off: leave it out."""
    freq = f"{window_min}min"
    idx = part.index.sort_values()
    gaps = idx.to_series().diff() > pd.Timedelta(minutes=max_gap_min)
    segment_id = gaps.cumsum()
    pieces = []
    for _, seg in part.groupby(segment_id.values):
        full_idx = pd.date_range(seg.index.min(), seg.index.max(), freq=freq, name="window")
        pieces.append(seg.reindex(full_idx, fill_value=0))
    return pd.concat(pieces), int(gaps.sum())


def build_features(df, window_min, max_gap_min):
    df["window"] = df["ts"].dt.floor(f"{window_min}min")
    feats = df.groupby(["agent", "window"]).agg(
        event_count=("ts", "size"),
        distinct_rules=("rule_id", "nunique"),
        max_level=("level", "max"),
        mean_level=("level", "mean"),
        high_level_count=("level", lambda s: int((s >= 7).sum())),
        auth_fail=("auth_fail", "sum"),
        auth_success=("auth_success", "sum"),
        invalid_user=("invalid_user", "sum"),
        sudo_count=("sudo", "sum"),
        fim_added=("fim_added", "sum"),
        fim_modified=("fim_modified", "sum"),
        fim_deleted=("fim_deleted", "sum"),
        distinct_srcip=("srcip", "nunique"),
        distinct_srcuser=("srcuser", "nunique"),
    )
    feats[["max_level", "mean_level"]] = feats[["max_level", "mean_level"]].fillna(0)

    full = []
    for agent, part in feats.groupby(level="agent"):
        part = part.droplevel("agent")
        part, n_gaps = fill_within_segments(part, window_min, max_gap_min)
        print(f"  {agent}: {n_gaps} downtime gap(s) excluded")
        part["agent"] = agent
        full.append(part.reset_index())
    out = pd.concat(full, ignore_index=True)

    hour = out["window"].dt.hour + out["window"].dt.minute / 60
    out["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    out["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=int, default=5, help="window size in minutes")
    ap.add_argument("--max-gap", type=int, default=15,
                    help="gaps longer than this (minutes) are treated as host downtime")
    ap.add_argument("--start", help="only events at/after this UTC time, e.g. 2026-09-29T04:55")
    ap.add_argument("--end", help="only events before this UTC time")
    ap.add_argument("--out", default="features.csv")
    args = ap.parse_args()

    files = archive_files()
    print(f"Reading {len(files)} archive file(s)...")
    events = parse_events(files)
    if args.start:
        events = events[events["ts"] >= pd.Timestamp(args.start, tz="UTC")]
    if args.end:
        events = events[events["ts"] < pd.Timestamp(args.end, tz="UTC")]
    print(f"Using {len(events):,} agent events "
          f"from {events['ts'].min()} to {events['ts'].max()}")

    feats = build_features(events, args.window, args.max_gap)
    feats.to_csv(args.out, index=False)
    print(f"\nWrote {len(feats):,} windows to {args.out}\n")
    print(feats.drop(columns=["agent", "window"]).describe().T[["mean", "max"]].round(2))
