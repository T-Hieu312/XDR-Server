"""Select training/evaluation windows by real time, host and per-host quota.

Stored timestamps are not uniform: EDR and recent Wazuh/Suricata events are
UTC ("...Z"), older Wazuh/Suricata events keep a local offset ("...+07:00").
Comparing them as text shifts the latter by hours, so the database is read
with a text filter widened by a day on each side and windows are then kept by
their real (UTC) start time.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Sequence

from ai.datasets import iter_db_events
from ai.features import parse_timestamp

TEXT_FILTER_PAD = timedelta(days=1)  # larger than any UTC offset (max 14 h)

Window = tuple[str, datetime]


@dataclass(frozen=True)
class TimeRange:
    start: datetime | None
    end: datetime | None
    hosts: frozenset[str] | None = None  # lower-case host ids; None means every host

    def contains(self, host: str, window_start: datetime) -> bool:
        if self.hosts is not None and host.lower() not in self.hosts:
            return False
        if self.start is not None and window_start < self.start:
            return False
        return self.end is None or window_start < self.end

    def describe(self) -> dict[str, Any]:
        return {"start": self.start.isoformat() if self.start else None,
                "end": self.end.isoformat() if self.end else None,
                "hosts": sorted(self.hosts) if self.hosts else "all"}


def _bound(text: str | None) -> datetime | None:
    if not text:
        return None
    value = parse_timestamp(text)
    if value is None:
        raise ValueError(f"invalid timestamp: {text!r}")
    return value


def make_range(start: str | None, end: str | None, hosts: Iterable[str] | None = None) -> TimeRange:
    """Build a range; hosts may be given as several items and/or comma-separated."""
    begin, finish = _bound(start), _bound(end)
    if begin and finish and begin >= finish:
        raise ValueError(f"range start {start} is not before end {end}")
    names = frozenset(name.strip().lower() for item in (hosts or []) for name in item.split(",") if name.strip())
    return TimeRange(begin, finish, names or None)


def parse_range_args(items: Sequence[Sequence[str]]) -> list[TimeRange]:
    """Turn repeated ``--range START END [HOSTS]`` values into ranges."""
    ranges = []
    for item in items:
        if len(item) not in (2, 3):
            raise ValueError("--range takes START END [HOST1,HOST2,...]")
        ranges.append(make_range(item[0], item[1], item[2:]))
    return ranges


def iter_range_events(db_paths: Iterable[str | Path], ranges: Sequence[TimeRange]) -> list[dict[str, Any]]:
    """Events that may fall in any range, read with a widened text filter.

    Events are de-duplicated by event_id, so overlapping ranges or a database
    restored from a backup that is also passed do not count twice.
    """
    events: dict[str, dict[str, Any]] = {}
    for db_path in db_paths:
        for time_range in ranges or [TimeRange(None, None)]:
            since = (time_range.start - TEXT_FILTER_PAD).strftime("%Y-%m-%d") if time_range.start else None
            until = (time_range.end + TEXT_FILTER_PAD).strftime("%Y-%m-%d") if time_range.end else None
            for event in iter_db_events(db_path, since, until):
                events[str(event.get("event_id"))] = event
    return list(events.values())


def select_windows(windows: dict[Window, list], ranges: Sequence[TimeRange]) -> dict[Window, list]:
    """Keep windows whose real start time and host fall in at least one range."""
    if not ranges:
        return windows
    return {key: value for key, value in windows.items() if any(r.contains(*key) for r in ranges)}


def cap_per_host(windows: dict[Window, list], limit: int | None, seed: int = 42) -> dict[Window, list]:
    """Randomly keep at most ``limit`` windows per host (reproducible), spread over all periods."""
    if not limit:
        return windows
    by_host: dict[str, list[Window]] = {}
    for key in sorted(windows):
        by_host.setdefault(key[0], []).append(key)
    rng = random.Random(seed)
    kept: dict[Window, list] = {}
    for keys in by_host.values():
        for key in (rng.sample(keys, limit) if len(keys) > limit else keys):
            kept[key] = windows[key]
    return kept
