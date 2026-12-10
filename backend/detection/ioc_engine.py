import ipaddress
import json
import re
from pathlib import Path
from typing import Any

IOC_PATH = Path(__file__).resolve().parents[2] / "rules" / "ioc.json"
DOMAIN_RE = re.compile(r"(?i)(?<![a-z0-9.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?")
IP_TOKEN_RE = re.compile(r"(?<![0-9a-f:.])[0-9a-f:.]{3,}(?![0-9a-f:.])", re.IGNORECASE)
# A maximal hex run (bounded by a non-hex char on both sides) is a candidate
# hash. Looking each run up in the indicator set is equivalent to the old
# per-hash boundary search but independent of the number of known hashes, and it
# matches any hash length (MD5/SHA1/SHA256/SHA512/SHA3...).
HASH_TOKEN_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]+(?![0-9a-f])", re.IGNORECASE)

def load_iocs(path: str | Path = IOC_PATH) -> dict[str, set[str]]:
    with Path(path).open(encoding="utf-8") as ioc_file:
        iocs = json.load(ioc_file)
    if not isinstance(iocs, dict):
        raise ValueError("IOC data must be a JSON object")
    for category in ("ips", "domains", "file_hashes"):
        values = iocs.get(category, [])
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError(f"IOC field {category} must be a list of strings")
    return {
        category: {value.strip().casefold() for value in iocs.get(category, []) if value.strip()}
        for category in ("ips", "domains", "file_hashes")
    }


def find_ip_match(ip: str, iocs: dict[str, Any]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    indicators = iocs.get("ips", ())
    # Fast path: exact indicator (the common case for feed IPs) is an O(1) set
    # lookup, so a large threat-intel feed does not slow per-event detection.
    if ip in indicators or str(address) in indicators:
        return True
    # Slow path: only CIDR / network indicators need range containment.
    for indicator in indicators:
        if "/" not in indicator:
            continue
        try:
            if address in ipaddress.ip_network(indicator, strict=False):
                return True
        except ValueError:
            continue
    return False


def _string_values(value: Any):
    if isinstance(value, dict):
        for child in value.values():
            yield from _string_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _string_values(child)
    elif isinstance(value, str):
        yield value


def _lookup_set(iocs: dict[str, Any], category: str, cache_key: str, strip_dot: bool) -> set[str]:
    """Casefolded lookup set for a category, built once and cached on the IOC dict.

    ``iocs`` is loaded once and reused for a whole batch of events, so normalising
    the (potentially huge) indicator list on every event would dominate detection
    time. Memoising it here keeps per-event matching independent of feed size.
    """
    cached = iocs.get(cache_key)
    if cached is None:
        cached = {value.casefold().rstrip(".") if strip_dot else value.casefold()
                  for value in iocs.get(category, ())}
        try:
            iocs[cache_key] = cached
        except TypeError:  # pragma: no cover - iocs is always a plain dict in practice
            pass
    return cached


def match_iocs(event: dict[str, Any], iocs: dict[str, set[str]]) -> list[dict[str, Any]]:
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    text = "\n".join(_string_values(raw))
    indicators: set[tuple[str, str]] = set()

    for token in IP_TOKEN_RE.findall(text):
        try:
            normalized_ip = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if find_ip_match(normalized_ip, iocs):
            indicators.add(("ip", normalized_ip))

    # Domain: a token matches if it equals a known indicator or is a subdomain
    # of one. Checking each parent suffix against the set is O(labels) per token,
    # so the cost does not grow with the size of the indicator list.
    known_domains = _lookup_set(iocs, "domains", "_domains_cf", strip_dot=True)
    if known_domains:
        for token in DOMAIN_RE.findall(text):
            labels = token.casefold().rstrip(".").split(".")
            for start in range(len(labels) - 1):
                suffix = ".".join(labels[start:])
                if suffix in known_domains:
                    indicators.add(("domain", suffix))

    # Hash: pull hex runs out of the event text and look each up in the indicator
    # set (O(1) per token) instead of scanning the text once per known hash, so a
    # large feed does not slow per-event detection.
    known_hashes = _lookup_set(iocs, "file_hashes", "_hashes_cf", strip_dot=False)
    if known_hashes:
        for token in HASH_TOKEN_RE.findall(text):
            candidate = token.casefold()
            if candidate in known_hashes:
                indicators.add(("hash", candidate))
    return [_ioc_rule(kind, indicator) for kind, indicator in sorted(indicators)]


def _ioc_rule(kind: str, indicator: str) -> dict[str, Any]:
    return {
        "id": f"ioc-{kind}",
        "name": f"IOC match ({kind}): {indicator}",
        "severity": "high",
        "confidence": 0.95,
        "mitre_attack": [],
        "kind": kind,
        "indicator": indicator,
    }
