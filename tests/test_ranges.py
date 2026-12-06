import json
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))

from ai import train  # noqa: E402
from ai.datasets import iter_db_events  # noqa: E402
from ai.features import group_windows  # noqa: E402
from ai.ranges import cap_per_host, iter_range_events, make_range, parse_range_args, select_windows  # noqa: E402

UTC = timezone.utc
ICT = timezone(timedelta(hours=7))
IMAGES = ["C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\explorer.exe",
          "C:\\Windows\\System32\\conhost.exe", "C:\\Program Files\\App\\app.exe"]


def make_db(path: Path, rows: list[tuple]) -> Path:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, timestamp TEXT, event_type TEXT, "
                       "source TEXT, host_id TEXT, severity TEXT, raw_json TEXT)")
    connection.execute("CREATE TABLE alerts (alert_id TEXT, event_id TEXT)")
    connection.executemany("INSERT INTO events VALUES (?, ?, ?, 'edr', ?, 'low', ?)", rows)
    connection.commit()
    connection.close()
    return path


def edr_row(event_id: str, host: str, timestamp: str, rng: random.Random | None = None) -> tuple:
    image = rng.choice(IMAGES) if rng else IMAGES[0]
    raw = {"source": "sysmon", "event_type": "process_create",
           "data": {"Image": image, "CommandLine": image, "ParentImage": IMAGES[1]}}
    return (event_id, timestamp, "process_create", host, json.dumps(raw))


def test_make_range_parses_hosts_and_rejects_bad_ranges() -> None:
    ranges = parse_range_args([["2026-11-21T00:00Z", "2026-11-27T02:00Z", "WIN10-01,Win10-02"],
                               ["2026-12-06T18:06:02Z", "2026-12-07T18:06Z"]])
    assert ranges[0].hosts == frozenset({"win10-01", "win10-02"})
    assert ranges[0].start == datetime(2026, 11, 21, tzinfo=UTC)
    assert ranges[1].hosts is None
    with pytest.raises(ValueError):
        make_range("2026-12-07T00:00Z", "2026-12-06T00:00Z")
    with pytest.raises(ValueError):
        parse_range_args([["2026-12-06T00:00Z"]])
    with pytest.raises(ValueError):
        make_range("yesterday", None)


def test_windows_are_selected_by_real_time_not_stored_text(tmp_path: Path) -> None:
    db = make_db(tmp_path / "x.sqlite3", [
        edr_row("utc-in", "WIN10-01", "2026-11-21T01:30:00Z"),
        edr_row("ict-in", "WIN10-01", "2026-11-21T08:40:00+07:00"),   # 01:40 UTC
        edr_row("utc-out", "WIN10-01", "2026-11-21T03:00:00Z"),
        edr_row("ict-out", "WIN10-01", "2026-11-21T07:50:00+07:00"),  # 00:50 UTC
        edr_row("other-host", "WEB-SRV", "2026-11-21T01:30:00Z"),
    ])
    ranges = [make_range("2026-11-21T01:00:00Z", "2026-11-21T02:00:00Z", ["WIN10-01"])]

    # The plain text filter misplaces "+07:00" stamps by seven hours.
    text_ids = {e["event_id"] for e in iter_db_events(db, "2026-11-21T01:00:00Z", "2026-11-21T02:00:00Z")}
    assert "ict-in" not in text_ids

    windows = select_windows(group_windows(iter_range_events([db], ranges)), ranges)
    kept = {event["event_id"] for events in windows.values() for event in events}
    assert kept == {"utc-in", "ict-in"}
    assert {host for host, _ in windows} == {"WIN10-01"}


def test_range_events_are_deduplicated_across_databases_and_ranges(tmp_path: Path) -> None:
    rows = [edr_row("same", "WIN10-01", "2026-11-21T01:30:00Z")]
    first, second = make_db(tmp_path / "a.sqlite3", rows), make_db(tmp_path / "b.sqlite3", rows)
    ranges = [make_range("2026-11-21T01:00Z", "2026-11-21T02:00Z"), make_range("2026-11-21T01:15Z", None)]
    assert len(iter_range_events([first, second], ranges)) == 1


def test_cap_per_host_is_reproducible_and_spans_periods() -> None:
    old = datetime(2026, 11, 21, tzinfo=UTC)
    new = datetime(2026, 12, 6, 18, tzinfo=UTC)
    windows = {("WIN10-01", base + timedelta(minutes=5 * i)): [] for base in (old, new) for i in range(100)}
    windows.update({("WEB-SRV", new + timedelta(minutes=5 * i)): [] for i in range(30)})

    capped = cap_per_host(windows, 50, seed=1)
    assert cap_per_host(windows, 50, seed=1).keys() == capped.keys()
    assert sum(1 for host, _ in capped if host == "WIN10-01") == 50
    assert sum(1 for host, _ in capped if host == "WEB-SRV") == 30
    assert {start.month for host, start in capped if host == "WIN10-01"} == {11, 12}
    assert cap_per_host(windows, None) is windows


def test_train_uses_each_range_with_its_own_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture) -> None:
    rng = random.Random(3)
    rows, n = [], 0

    def add_windows(host: str, start: datetime, count: int, tz: timezone = UTC) -> None:
        nonlocal n
        for i in range(count):
            for _ in range(rng.randint(1, 5)):
                stamp = (start + timedelta(minutes=5 * i, seconds=rng.randint(0, 299))).astimezone(tz)
                rows.append(edr_row(f"e{n}", host, stamp.isoformat(), rng))
                n += 1

    november, december = datetime(2026, 11, 21, tzinfo=UTC), datetime(2026, 12, 6, 18, 10, tzinfo=UTC)
    add_windows("Win10-01", november, 40, ICT)   # old baseline, local offset
    add_windows("WEB-SRV", november, 10)         # November server windows must not be used
    add_windows("WIN10-01", december, 20)
    add_windows("WEB-SRV", december, 20)
    db = make_db(tmp_path / "xdr.sqlite3", rows)

    monkeypatch.setattr(sys, "argv", [
        "train", "--db", str(db), "--min-windows", "20", "--out", str(tmp_path / "model.joblib"),
        "--range", "2026-11-21T00:00Z", "2026-11-22T00:00Z", "WIN10-01",
        "--range", "2026-12-06T18:06:02Z", "2026-12-07T18:06Z",
    ])
    train.main()
    report = json.loads(capsys.readouterr().out.split("=== AI MODEL TRAINED ===", 1)[1].split("\nWARNING", 1)[0])

    assert report["per_host"]["WIN10-01"]["windows"] == 60
    assert report["per_host"]["WEB-SRV"]["windows"] == 20
    assert report["per_host"]["WEB-SRV"]["first"].startswith("2026-12-06")
    assert report["training_windows"] == 80
