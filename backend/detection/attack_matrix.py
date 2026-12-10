"""Static MITRE ATT&CK technique -> tactic map for the coverage heatmap.

The project does not ship the full ATT&CK dataset. This module only knows the
techniques the detection rules, AI scenarios and IOC engine actually reference,
with a human-readable name and the tactic column each belongs to, so the
dashboard can draw an ATT&CK-Navigator-style matrix of what the XDR covers.
"""
from __future__ import annotations

from typing import Any

# ATT&CK Enterprise tactics in the canonical left-to-right order.
TACTICS: list[tuple[str, str]] = [
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]
_TACTIC_ORDER = {tactic_id: index for index, (tactic_id, _) in enumerate(TACTICS)}
_TACTIC_NAME = dict(TACTICS)

# technique id -> (readable name, tactic id)
TECHNIQUE_META: dict[str, tuple[str, str]] = {
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1566.001": ("Spearphishing Attachment", "initial-access"),
    "T1059": ("Command and Scripting Interpreter", "execution"),
    "T1059.001": ("PowerShell", "execution"),
    "T1047": ("Windows Management Instrumentation", "execution"),
    "T1569.002": ("System Services: Service Execution", "execution"),
    "T1204.002": ("User Execution: Malicious File", "execution"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence"),
    "T1053.005": ("Scheduled Task", "persistence"),
    "T1543.003": ("Windows Service", "persistence"),
    "T1136.001": ("Create Account: Local Account", "persistence"),
    "T1098": ("Account Manipulation", "persistence"),
    "T1078": ("Valid Accounts", "defense-evasion"),
    "T1027": ("Obfuscated Files or Information", "defense-evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "defense-evasion"),
    "T1070.001": ("Clear Windows Event Logs", "defense-evasion"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "defense-evasion"),
    "T1110": ("Brute Force", "credential-access"),
    "T1110.001": ("Brute Force: Password Guessing", "credential-access"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "credential-access"),
    "T1003.002": ("OS Credential Dumping: SAM", "credential-access"),
    "T1003.003": ("OS Credential Dumping: NTDS", "credential-access"),
    "T1046": ("Network Service Discovery", "discovery"),
    "T1087": ("Account Discovery", "discovery"),
    "T1082": ("System Information Discovery", "discovery"),
    "T1016": ("System Network Configuration Discovery", "discovery"),
    "T1057": ("Process Discovery", "discovery"),
    "T1033": ("System Owner/User Discovery", "discovery"),
    "T1021.001": ("Remote Services: RDP", "lateral-movement"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "lateral-movement"),
    "T1021.006": ("Remote Services: Windows Remote Management", "lateral-movement"),
    "T1071": ("Application Layer Protocol", "command-and-control"),
    "T1071.004": ("Application Layer Protocol: DNS", "command-and-control"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1568.002": ("Dynamic Resolution: DGA", "command-and-control"),
    "T1048.003": ("Exfiltration Over Unencrypted Non-C2 Protocol", "exfiltration"),
    "T1498": ("Network Denial of Service", "impact"),
    "T1499": ("Endpoint Denial of Service", "impact"),
    "T1486": ("Data Encrypted for Impact", "impact"),
    "T1490": ("Inhibit System Recovery", "impact"),
}


def technique_name(technique_id: str) -> str:
    meta = TECHNIQUE_META.get(technique_id)
    return meta[0] if meta else technique_id


def technique_tactic(technique_id: str) -> str:
    meta = TECHNIQUE_META.get(technique_id)
    return meta[1] if meta else "discovery"


def build_matrix(capable: set[str], detected: dict[str, int]) -> list[dict[str, Any]]:
    """Group every capable/detected technique by tactic, in ATT&CK order."""
    technique_ids = set(capable) | set(detected)
    columns: dict[str, list[dict[str, Any]]] = {}
    for technique_id in technique_ids:
        tactic_id = technique_tactic(technique_id)
        columns.setdefault(tactic_id, []).append(
            {
                "id": technique_id,
                "name": technique_name(technique_id),
                "capable": technique_id in capable,
                "detected": int(detected.get(technique_id, 0)),
            }
        )
    result: list[dict[str, Any]] = []
    for tactic_id in sorted(columns, key=lambda tid: _TACTIC_ORDER.get(tid, 999)):
        techniques = sorted(columns[tactic_id], key=lambda item: item["id"])
        result.append(
            {
                "id": tactic_id,
                "name": _TACTIC_NAME.get(tactic_id, tactic_id.title()),
                "techniques": techniques,
                "detected_count": sum(1 for item in techniques if item["detected"]),
                "total": len(techniques),
            }
        )
    return result
