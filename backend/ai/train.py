from __future__ import annotations

import argparse
import json
import sqlite3
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from ai.datasets import load_files
from ai.detector import MIN_TRAINING_WINDOWS, model_path, save_model, train_model
from ai.features import FEATURE_SCHEMA_VERSION, WINDOW_SECONDS, group_windows, window_features
from ai.ranges import cap_per_host, iter_range_events, make_range, parse_range_args, select_windows
from database.database import get_database_path, save_ai_training_windows


def alerted_event_ids(db_path: Path) -> set[str]:
    connection = sqlite3.connect(db_path)
    try:
        return {row[0] for row in connection.execute("SELECT DISTINCT event_id FROM alerts")}
    except sqlite3.OperationalError:
        return set()
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the XDR Isolation Forest on benign windows")
    parser.add_argument("--db", type=Path, nargs="*", default=None,
                        help="One or more XDR SQLite databases (default: XDR_DATABASE_PATH)")
    parser.add_argument("--since", help="ISO start of the clean baseline period (inclusive)")
    parser.add_argument("--until", help="ISO end of the clean baseline period (exclusive)")
    parser.add_argument("--range", dest="ranges", nargs="+", action="append", default=[],
                        metavar="START END [HOSTS]",
                        help="Clean baseline period START END, optionally only for comma-separated HOSTS; "
                             "repeat for several periods. Windows are kept by their real UTC start time.")
    parser.add_argument("--hosts", nargs="*", help="Only use these host_ids")
    parser.add_argument("--max-windows-per-host", type=int, default=None,
                        help="Randomly keep at most this many clean windows per host (balances hosts)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for --max-windows-per-host")
    parser.add_argument("--files", nargs="*", default=[], help="Extra benign JSON/JSONL/ZIP files")
    parser.add_argument("--keep-alerted", action="store_true",
                        help="Keep windows containing rule alerts (dropped by default)")
    parser.add_argument("--target-fpr", type=float, default=0.01,
                        help="Share of baseline windows allowed above the threshold (default 0.01)")
    parser.add_argument("--min-windows", type=int, default=MIN_TRAINING_WINDOWS)
    parser.add_argument("--out", type=Path, default=None, help="Model path (default: XDR_AI_MODEL_PATH)")
    args = parser.parse_args()

    try:
        ranges = parse_range_args(args.ranges)
        if args.since or args.until:
            ranges.append(make_range(args.since, args.until))
    except ValueError as error:
        raise SystemExit(f"Bad time range: {error}") from error

    file_events = load_files(args.files)
    db_paths = args.db if args.db else ([] if args.files else [get_database_path()])
    alerted: set[str] = set()
    for db_path in db_paths:
        if not Path(db_path).exists():
            raise SystemExit(f"Database not found: {db_path}")
        alerted |= alerted_event_ids(Path(db_path))
    db_events = iter_range_events(db_paths, ranges)
    if not file_events and not db_events:
        raise SystemExit("No events found for training")

    # Time ranges apply to database windows; benign files are used as a whole.
    windows = select_windows(group_windows(db_events), ranges)
    for key, window_events in group_windows(file_events).items():
        windows.setdefault(key, []).extend(window_events)
    if args.hosts:  # filter on the mapped host, so Suricata/Wazuh events of that host stay in
        wanted = {host.lower() for host in args.hosts}
        windows = {key: value for key, value in windows.items() if key[0].lower() in wanted}

    per_host: dict[str, dict] = defaultdict(lambda: {"windows": 0, "dropped_alerted": 0, "capped": 0})
    if alerted and not args.keep_alerted:
        clean = {}
        for key, window_events in windows.items():
            if any(str(event.get("event_id")) in alerted for event in window_events):
                per_host[key[0]]["dropped_alerted"] += 1
            else:
                clean[key] = window_events
        windows = clean
    capped = cap_per_host(windows, args.max_windows_per_host, args.seed)
    for host, _ in set(windows) - set(capped):
        per_host[host]["capped"] += 1
    windows = capped
    for host, start in sorted(windows):
        stats = per_host[host]
        stats["windows"] += 1
        stats.setdefault("first", start.isoformat())
        stats["last"] = start.isoformat()
    dropped = sum(stats["dropped_alerted"] for stats in per_host.values())

    rows = []
    training_samples = []
    for (host_id, start), window_events in windows.items():
        features = window_features(window_events)
        rows.append(features)
        training_samples.append({
            "host_id": host_id,
            "window_start": start.isoformat(),
            "window_end": (start + timedelta(seconds=WINDOW_SECONDS)).isoformat(),
            "label": "benign",
            "features": features,
            "source_event_ids": [str(event.get("event_id")) for event in window_events
                                 if event.get("event_id") is not None],
        })
    try:
        bundle = train_model(rows, target_fpr=args.target_fpr, min_windows=args.min_windows)
    except ValueError as error:
        raise SystemExit(f"Training aborted: {error}. Each window is 5 minutes of activity on one "
                         "host; keep the EDR agent running longer (Sysmon must be installed).") from error
    bundle["hosts"] = sorted({host for host, _ in windows})
    path = save_model(bundle, args.out or model_path())
    saved_samples = save_ai_training_windows(
        "baseline", training_samples, FEATURE_SCHEMA_VERSION
    )

    print("=== AI MODEL TRAINED ===")
    print(json.dumps({
        "model_path": str(path),
        "version": bundle["version"],
        "events": len(db_events) + len(file_events),
        "ranges": [time_range.describe() for time_range in ranges] or "whole database",
        "training_windows": bundle["training_windows"],
        "saved_training_samples": saved_samples,
        "feature_version": FEATURE_SCHEMA_VERSION,
        "dropped_alerted_windows": dropped,
        "hosts": bundle["hosts"],
        "per_host": {host: per_host[host] for host in sorted(per_host)},
        "target_fpr": bundle["target_fpr"],
        "forest_threshold": round(bundle["threshold"], 4),
        "novelty_threshold": round(bundle["novelty_threshold"], 4),
        "constant_features": bundle["constant_features"],
    }, indent=2))
    if len(bundle["constant_features"]) > len(bundle["feature_names"]) // 2:
        print("WARNING: more than half of the features never vary in the baseline. "
              "Check that Sysmon is installed and collect a longer, more varied baseline.")


if __name__ == "__main__":
    main()
