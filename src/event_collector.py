import json
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime

POWERSHELL_QUERY = """
$events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
} -MaxEvents 100 -ErrorAction SilentlyContinue)

if ($events.Count -eq 0) {
    '[]'
}
else {
    $events | ForEach-Object {
        $_.ToXml()
    } | ConvertTo-Json -Compress
}
"""


def collect_failed_logons():
    """Retrieve recent failed logon events from Windows Security logs."""

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            POWERSHELL_QUERY,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Windows event collection failed: {result.stderr.strip()}"
        )

    if not result.stdout.strip():
        return []

    events = json.loads(result.stdout)

    if isinstance(events, dict):
        events = [events]

    return [parse_failed_logon(event)
            for event in events
            ]


def parse_failed_logon(event_xml):
    """Convert a Windows failed logon event into a SentinelAI event."""

    root = ET.fromstring(event_xml)

    system = root.find("{*}System")
    event_data = root.find("{*}EventData")

    if system is None or event_data is None:
        raise ValueError("Invalid Windows event XML structure")

    time_created = system.find("{*}TimeCreated")

    if time_created is None:
        raise ValueError("Windows event timestamp is missing")

    timestamp = time_created.attrib.get("SystemTime")

    if not timestamp:
        raise ValueError("Windows event timestamp is missing")

    fields = {
        item.attrib.get("Name"): item.text
        for item in event_data.findall("{*}Data")
    }

    source_ip = fields.get("IpAddress")

    if source_ip in (None, "", "-"):
        source_ip = None

    return {
        "event_type": "failed_login",
        "source_ip": source_ip,
        "timestamp": timestamp,
        "username": fields.get("TargetUserName"),
        "event_id": 4625,
    }