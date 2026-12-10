"""Graduated auto-response.

The lowest-impact, reversible action — ``block_ip`` — is executed automatically
when an event matches a high-confidence IOC IP (confidence 0.95). Every higher
impact action (``isolate_host``, ``kill_process``) still goes through the normal
two-admin approval flow.

Guardrails:
- ``XDR_AUTO_RESPONSE=0`` turns the whole feature off (global kill switch);
- loopback / link-local / multicast / reserved IPs and any address inside
  ``XDR_AUTO_RESPONSE_PROTECT`` (comma/space-separated IPs or CIDRs — put the XDR
  server, DNS/web servers and monitored endpoints here) are never auto-blocked;
- an IP already pending or approved for blocking is skipped (no duplicates).
"""
from __future__ import annotations

import ipaddress
import os
from typing import Any

from database.response import auto_approve_block_ip, has_open_block_for_ip

AUTO_RESPONDER = "system-auto"
_FALSEY = {"0", "false", "no", "off", ""}

# Internal ranges are never auto-blocked: an IOC hit on one is far more likely a
# monitored host than a real external attacker, and blocking it could cut off the
# lab itself. Listed explicitly (not ipaddress.is_private) so behaviour does not
# shift with the Python version's handling of special-use ranges.
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]


def auto_response_enabled() -> bool:
    return os.environ.get("XDR_AUTO_RESPONSE", "1").strip().lower() not in _FALSEY


def _protected_networks() -> list[Any]:
    networks: list[Any] = []
    for token in os.environ.get("XDR_AUTO_RESPONSE_PROTECT", "").replace(",", " ").split():
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return networks


def _blockable(ip: str, protected: list[Any]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.is_multicast or address.is_unspecified:
        return False
    if any(address in network for network in _PRIVATE_NETWORKS):
        return False
    return not any(address in network for network in protected)


def auto_respond_to_matches(
    event: dict[str, Any], matches: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Create auto-approved block_ip requests for high-confidence IOC-IP hits.

    Returns the requests created (empty when nothing qualifies). Best-effort:
    callers should not let a response failure abort event ingestion.
    """
    if not auto_response_enabled():
        return []
    protected = _protected_networks()
    created: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in matches:
        if match.get("id") != "ioc-ip":
            continue
        ip = str(match.get("indicator") or "").strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        if not _blockable(ip, protected) or has_open_block_for_ip(ip):
            continue
        reason = f"Auto-response: traffic matched a known-malicious IP in the IOC feed ({ip})"
        created.append(auto_approve_block_ip(ip, reason, AUTO_RESPONDER))
    return created
