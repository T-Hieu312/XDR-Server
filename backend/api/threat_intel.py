"""Threat Intelligence feed status for the SOC dashboard."""
from typing import Any

from fastapi import APIRouter, Depends

from api.security import require_roles
from detection.threat_intel import read_status

router = APIRouter(prefix="/api/threat-intel", tags=["threat-intel"])


@router.get("")
def threat_intel_status(
    _: dict[str, Any] = Depends(require_roles("admin", "analyst", "viewer")),
) -> dict[str, Any]:
    meta = read_status()
    totals = meta.get("totals", {})
    return {
        "updated_at": meta.get("updated_at"),
        "sources": meta.get("sources", []),
        "totals": totals,
        "indicator_count": sum(int(value) for value in totals.values()),
    }
