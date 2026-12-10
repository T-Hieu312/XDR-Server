import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))

from detection.ioc_engine import match_iocs
from detection.rule_engine import load_default_rules, match_event
from response import auto_policy


def test_sysmon_rules_match_nested_fields_case_insensitively() -> None:
    event = {
        "event_type": "process_create",
        "raw": {
            "data": {
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe",
                "CommandLine": "powershell.exe -ENC abc123",
            }
        },
    }

    matches = match_event(event, load_default_rules())

    assert [rule["id"] for rule in matches] == ["edr-encoded-powershell"]


def test_ioc_matching_supports_cidr_domains_and_hashes() -> None:
    sha256 = "a" * 64
    iocs = {
        "ips": ["203.0.113.0/24"],
        "domains": ["malicious.example"],
        "file_hashes": [sha256],
    }
    event = {
        "raw": {
            "data": {
                "DestinationIp": "203.0.113.42",
                "QueryName": "sub.malicious.example",
                "Hashes": f"SHA256={sha256}",
            }
        }
    }

    matches = match_iocs(event, iocs)

    assert {(rule["id"].split("-")[1], rule["name"].rsplit(": ", 1)[-1]) for rule in matches} == {
        ("ip", "203.0.113.42"),
        ("domain", "malicious.example"),
        ("hash", sha256),
    }


def _ioc_ip_match(ip: str) -> dict:
    return {"id": "ioc-ip", "name": f"IOC match (ip): {ip}", "indicator": ip}


@pytest.fixture
def capture_blocks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    blocked: list[str] = []
    monkeypatch.setenv("XDR_AUTO_RESPONSE", "1")
    monkeypatch.delenv("XDR_AUTO_RESPONSE_PROTECT", raising=False)
    monkeypatch.setattr(auto_policy, "has_open_block_for_ip", lambda ip: ip in blocked)
    monkeypatch.setattr(auto_policy, "auto_approve_block_ip",
                        lambda ip, reason, actor: blocked.append(ip) or {"action": "block_ip",
                                                                         "target": {"ip_address": ip}})
    return blocked


def test_auto_response_blocks_public_ioc_ip(capture_blocks: list[str]) -> None:
    created = auto_policy.auto_respond_to_matches({}, [_ioc_ip_match("203.0.113.9")])
    assert capture_blocks == ["203.0.113.9"]
    assert created and created[0]["target"]["ip_address"] == "203.0.113.9"


def test_auto_response_skips_private_and_protected(capture_blocks: list[str],
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDR_AUTO_RESPONSE_PROTECT", "198.51.100.0/24")
    matches = [_ioc_ip_match("10.10.10.100"),    # private — never auto-blocked
               _ioc_ip_match("127.0.0.1"),       # loopback
               _ioc_ip_match("198.51.100.7")]    # in protected allowlist
    assert auto_policy.auto_respond_to_matches({}, matches) == []
    assert capture_blocks == []


def test_auto_response_deduplicates_and_respects_kill_switch(
    capture_blocks: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    auto_policy.auto_respond_to_matches({}, [_ioc_ip_match("203.0.113.9")])
    auto_policy.auto_respond_to_matches({}, [_ioc_ip_match("203.0.113.9")])  # already blocked
    assert capture_blocks == ["203.0.113.9"]
    monkeypatch.setenv("XDR_AUTO_RESPONSE", "0")
    assert auto_policy.auto_respond_to_matches({}, [_ioc_ip_match("45.67.89.10")]) == []
    assert capture_blocks == ["203.0.113.9"]
