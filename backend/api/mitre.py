"""MITRE ATT&CK coverage matrix for the SOC dashboard."""
import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends

from api.security import require_roles
from ai.scenarios import SCENARIOS
from database.database import list_alerts
from detection import attack_matrix

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "detection_rules.json"

router = APIRouter(prefix="/api/mitre", tags=["mitre"])


def _capability() -> set[str]:
    """Techniques the system can detect: from detection rules + AI scenarios."""
    capable: set[str] = set()
    try:
        rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
        for rule in rules:
            capable.update(str(technique) for technique in rule.get("mitre_attack", []))
    except (OSError, json.JSONDecodeError):
        pass
    for scenario in SCENARIOS.values():
        capable.update(str(technique) for technique in scenario.get("mitre", []))
    return capable


@router.get("/coverage")
def coverage(
    _: dict[str, Any] = Depends(require_roles("admin", "analyst", "viewer")),
) -> dict[str, Any]:
    detected: dict[str, int] = {}
    for alert in list_alerts():
        for technique in alert.get("mitre_attack", []) or []:
            key = str(technique)
            detected[key] = detected.get(key, 0) + 1

    capable = _capability()
    tactics = attack_matrix.build_matrix(capable, detected)
    return {
        "tactics": tactics,
        "summary": {
            "techniques_total": len(capable),
            "techniques_detected": sum(1 for technique in capable if detected.get(technique)),
            "detections": sum(detected.values()),
            "tactics_count": len(tactics),
        },
    }
