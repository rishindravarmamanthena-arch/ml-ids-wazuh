#!/usr/bin/env bash
# Wraps an attack command, logging its exact start/end time (UTC) for labeling.
# Usage: ./attack.sh <label> <command...>
LOG="$HOME/attack_log.csv"
[ -f "$LOG" ] || echo "label,start_utc,end_utc" > "$LOG"

LABEL="$1"; shift
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo ">>> [$LABEL] start $START"
"$@"
END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "$LABEL,$START,$END" >> "$LOG"
echo ">>> [$LABEL] end   $END"
echo
