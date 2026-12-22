import json
import sys
import sqlite3
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))

from ai.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from database.database import init_db, save_ai_training_windows


def test_training_windows_are_persisted_idempotently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "xdr.sqlite3"
    monkeypatch.setenv("XDR_DATABASE_PATH", str(database_path))
    init_db()
    sample = {
        "host_id": "host-01",
        "window_start": "2026-12-22T10:00:00+00:00",
        "window_end": "2026-12-22T10:05:00+00:00",
        "label": "benign",
        "features": dict.fromkeys(FEATURE_NAMES, 0.0),
        "source_event_ids": ["event-01"],
    }

    assert save_ai_training_windows("baseline", [sample], FEATURE_SCHEMA_VERSION) == 1
    assert save_ai_training_windows("baseline", [sample], FEATURE_SCHEMA_VERSION) == 1

    with sqlite3.connect(database_path) as connection:
        rows = connection.execute(
            """SELECT dataset_type, label, feature_version, features_json,
            source_event_ids_json FROM ai_training_windows"""
        ).fetchall()

    assert len(rows) == 1
    dataset_type, label, feature_version, features_json, event_ids_json = rows[0]
    assert (dataset_type, label, feature_version) == (
        "baseline",
        "benign",
        FEATURE_SCHEMA_VERSION,
    )
    assert set(json.loads(features_json)) == set(FEATURE_NAMES)
    assert len(json.loads(features_json)) == 42
    assert json.loads(event_ids_json) == ["event-01"]


def test_training_windows_reject_incomplete_feature_vectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDR_DATABASE_PATH", str(tmp_path / "xdr.sqlite3"))
    init_db()

    with pytest.raises(ValueError, match="complete current feature set"):
        save_ai_training_windows(
            "baseline",
            [{
                "host_id": "host-01",
                "window_start": "2026-12-22T10:00:00+00:00",
                "window_end": "2026-12-22T10:05:00+00:00",
                "label": "benign",
                "features": {"process_count": 1.0},
            }],
            FEATURE_SCHEMA_VERSION,
        )
