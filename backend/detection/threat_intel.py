"""Pull public Threat Intelligence feeds into the IOC store (rules/ioc.json).

Run from the backend directory:

    python -m detection.threat_intel                 # fetch feeds, update ioc.json
    python -m detection.threat_intel --lab-ip 10.10.10.100   # also flag the lab attacker
    python -m detection.threat_intel --threatfox-key KEY     # if ThreatFox needs auth
    python -m detection.threat_intel --no-threatfox          # IP block lists only

Feeds are free abuse.ch sources. The Feodo/SSLBL block lists give malicious IPs;
abuse.ch ThreatFox adds malicious domains and file hashes, so the IOC store
covers all three indicator types (IP, domain, hash) used by the detection rules.
The detection engine already matches rules/ioc.json against every event, so once
this file is populated an event that touches a known-bad IP, domain or hash
raises an "IOC match" alert automatically. ThreatFox may require a free abuse.ch
Auth-Key; pass --threatfox-key or set ABUSE_CH_AUTH_KEY (it still runs without
one, just skipping ThreatFox if the server rejects the request).

If the XDR server has no outbound internet (FortiGate), run this on a machine
that does and copy the resulting rules/ioc.json over — the format is identical.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

IOC_PATH = Path(__file__).resolve().parents[2] / "rules" / "ioc.json"
USER_AGENT = "xdr-threat-intel/1.0"
TIMEOUT_SECONDS = 20

# (display name, url, ioc category). All are plain-text, one indicator per line,
# '#' for comments.
FEEDS: list[tuple[str, str, str]] = [
    ("abuse.ch Feodo Tracker (active botnet C2)", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "ips"),
    ("abuse.ch Feodo Tracker (aggressive)", "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt", "ips"),
    ("abuse.ch SSLBL (malicious SSL C2)", "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "ips"),
]

# ThreatFox fills in malicious domains and file hashes that the IP-only block
# lists above cannot. It is a typed JSON API (one record per IOC); abuse.ch now
# requires a free Auth-Key, so pass --threatfox-key or set ABUSE_CH_AUTH_KEY.
# get_iocs returns indicators from the last 1-7 days.
THREATFOX_NAME = "abuse.ch ThreatFox (domain / hash / IP)"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_DAYS = 7
_THREATFOX_HASH_TYPES = {"md5_hash", "sha1_hash", "sha256_hash", "sha3_384_hash"}
_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")


def _domain_from_host(host: str) -> str | None:
    host = host.strip().strip("[]").split(":", 1)[0].casefold().rstrip(".")
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None  # an IP literal, not a domain
    except ValueError:
        return host


def _add_threatfox_ioc(buckets: dict[str, set[str]], value: str, ioc_type: str) -> None:
    value = value.strip()
    ioc_type = ioc_type.strip().lower()
    if not value:
        return
    if ioc_type in _THREATFOX_HASH_TYPES:
        lowered = value.casefold()
        if _HEX_RE.match(lowered):
            buckets["file_hashes"].add(lowered)
    elif ioc_type == "domain":
        domain = _domain_from_host(value)
        if domain:
            buckets["domains"].add(domain)
    elif ioc_type == "url":
        host = value.split("://", 1)[-1].split("/", 1)[0]
        domain = _domain_from_host(host)
        if domain:
            buckets["domains"].add(domain)
    elif ioc_type.startswith("ip"):  # "ip:port"
        if "]" in value:                       # [ipv6]:port
            candidate = value.split("]", 1)[0].lstrip("[")
        elif value.count(":") == 1:            # ipv4:port
            candidate = value.rsplit(":", 1)[0]
        else:
            candidate = value                  # bare IP
        ip = _valid_ip(candidate)
        if ip:
            buckets["ips"].add(ip)


def _fetch_threatfox(url: str, auth_key: str | None, days: int = THREATFOX_DAYS) -> dict[str, set[str]]:
    if not auth_key:
        raise ValueError("ThreatFox needs a free abuse.ch Auth-Key "
                         "(pass --threatfox-key or set ABUSE_CH_AUTH_KEY)")
    body = json.dumps({"query": "get_iocs", "days": max(1, min(int(days), 7))}).encode()
    headers = {"User-Agent": USER_AGENT, "Auth-Key": auth_key, "Content-Type": "application/json"}
    request = Request(url, data=body, headers=headers, method="POST")
    with urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 (trusted abuse.ch API)
        payload = json.loads(response.read().decode("utf-8", errors="replace"))
    status = payload.get("query_status")
    if status != "ok":
        raise ValueError(f"ThreatFox query_status={status!r}")
    buckets: dict[str, set[str]] = {"ips": set(), "domains": set(), "file_hashes": set()}
    for item in payload.get("data") or []:
        if isinstance(item, dict):
            _add_threatfox_ioc(buckets, str(item.get("ioc", "")), str(item.get("ioc_type", "")))
    return buckets


def _fetch(url: str) -> list[str]:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 (trusted abuse.ch feeds)
        text = response.read().decode("utf-8", errors="replace")
    lines = []
    for line in text.splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            lines.append(value)
    return lines


def _valid_ip(value: str) -> str | None:
    # Feeds vary: a bare IP per line, or CSV like "firstseen,dstip,dstport".
    # Return the first comma/whitespace token that parses as an IP address.
    for token in value.replace(",", " ").split():
        try:
            return str(ipaddress.ip_address(token.strip()))
        except ValueError:
            continue
    return None


def update(lab_ips: list[str] | None = None, auth_key: str | None = None,
           include_threatfox: bool = True) -> dict[str, Any]:
    buckets: dict[str, set[str]] = {"ips": set(), "domains": set(), "file_hashes": set()}
    sources: list[dict[str, Any]] = []

    for name, url, category in FEEDS:
        source: dict[str, Any] = {"name": name, "url": url, "kind": category,
                                  "fetched_at": datetime.now(timezone.utc).isoformat()}
        try:
            raw = _fetch(url)
            added = 0
            for value in raw:
                normalized = _valid_ip(value) if category == "ips" else value.casefold()
                if normalized:
                    buckets[category].add(normalized)
                    added += 1
            source.update(status="ok", count=added)
        except (URLError, TimeoutError, OSError) as error:
            source.update(status="error", count=0, error=str(error))
        sources.append(source)

    if include_threatfox:
        source = {"name": THREATFOX_NAME, "url": THREATFOX_URL, "kind": "domain / hash / ip",
                  "fetched_at": datetime.now(timezone.utc).isoformat()}
        try:
            threatfox = _fetch_threatfox(THREATFOX_URL, auth_key)
            added = 0
            for category, values in threatfox.items():
                buckets[category].update(values)
                added += len(values)
            source.update(status="ok", count=added,
                          breakdown={category: len(values) for category, values in threatfox.items()})
        except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as error:
            source.update(status="error", count=0, error=str(error))
        sources.append(source)

    for lab_ip in lab_ips or []:
        normalized = _valid_ip(lab_ip)
        if normalized:
            buckets["ips"].add(normalized)
    if lab_ips:
        sources.append({"name": "Lab / manual indicators", "url": None, "kind": "ips",
                        "fetched_at": datetime.now(timezone.utc).isoformat(),
                        "status": "ok", "count": len([ip for ip in lab_ips if _valid_ip(ip)])})

    fetched_any = any(source["status"] == "ok" and source["count"] for source in sources)
    if not fetched_any and IOC_PATH.exists():
        # Every feed failed (likely offline) — keep whatever is already there.
        existing = json.loads(IOC_PATH.read_text(encoding="utf-8"))
        for category in buckets:
            buckets[category].update(existing.get(category, []))

    totals = {category: len(values) for category, values in buckets.items()}
    document = {
        "ips": sorted(buckets["ips"]),
        "domains": sorted(buckets["domains"]),
        "file_hashes": sorted(buckets["file_hashes"]),
        "_meta": {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "sources": sources,
            "totals": totals,
        },
    }
    IOC_PATH.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document["_meta"]


def read_status() -> dict[str, Any]:
    """Return the _meta block for the API; safe when the file is missing/old."""
    try:
        document = json.loads(IOC_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"updated_at": None, "sources": [], "totals": {"ips": 0, "domains": 0, "file_hashes": 0}}
    meta = document.get("_meta") or {}
    meta.setdefault("totals", {category: len(document.get(category, []))
                               for category in ("ips", "domains", "file_hashes")})
    meta.setdefault("updated_at", None)
    meta.setdefault("sources", [])
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Update the XDR IOC store from public TI feeds.")
    parser.add_argument("--lab-ip", action="append", default=[], metavar="IP",
                        help="Extra IP to flag as malicious (e.g. the lab attacker). Repeatable.")
    parser.add_argument("--threatfox-key", default=os.environ.get("ABUSE_CH_AUTH_KEY"), metavar="KEY",
                        help="abuse.ch Auth-Key for ThreatFox (or set ABUSE_CH_AUTH_KEY). Optional.")
    parser.add_argument("--no-threatfox", action="store_true",
                        help="Skip the ThreatFox feed (IP block lists only).")
    args = parser.parse_args()
    meta = update(lab_ips=args.lab_ip, auth_key=args.threatfox_key,
                  include_threatfox=not args.no_threatfox)
    print(f"IOC store updated: {meta['totals']}")
    for source in meta["sources"]:
        breakdown = source.get("breakdown")
        suffix = f" ({source['error']})" if source.get("error") else (
            f" [{', '.join(f'{k}={v}' for k, v in breakdown.items())}]" if breakdown else "")
        print(f"  [{source['status']}] {source['name']}: {source.get('count', 0)}" + suffix)
    print(f"Written to {IOC_PATH}")


if __name__ == "__main__":
    main()
