"""Create or update ten on-demand OWASP Agentic 2026 searches in Splunk."""

from __future__ import annotations

import os
import sys
from urllib.parse import quote

import requests
import urllib3

from export_demo_evidence import detection_searches


NAMES = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}


def main() -> int:
    base = os.environ.get("SPLUNK_REST_URL", "https://localhost:8089").rstrip("/")
    user = os.environ.get("SPLUNK_USER", "admin")
    password = os.environ.get("SPLUNK_PASSWORD", "Password1")
    verify_tls = os.environ.get("SPLUNK_VERIFY_TLS", "false").lower() == "true"
    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    endpoint = base + "/servicesNS/admin/search/saved/searches"
    auth = (user, password)
    installed = []
    for asi, spl in detection_searches():
        name = f"OWASP Agentic 2026 {asi} - {NAMES[asi]}"
        url = endpoint + "/" + quote(name, safe="")
        current = requests.get(url, auth=auth, params={"output_mode": "json"},
                               verify=verify_tls, timeout=30)
        if current.status_code not in (200, 404):
            current.raise_for_status()
        data = {
            "search": "search " + spl,
            "description": "Instrumented action-proposal detection. Validated on a safe deterministic replay; tune before production use.",
            "is_scheduled": "0",
            "disabled": "0",
            "is_visible": "1",
            "dispatch.earliest_time": "-30d",
            "dispatch.latest_time": "now",
        }
        if current.status_code == 404:
            response = requests.post(endpoint, auth=auth, data={"name": name, **data},
                                     verify=verify_tls, timeout=30)
            action = "created"
        else:
            response = requests.post(url, auth=auth, data=data,
                                     verify=verify_tls, timeout=30)
            action = "updated"
        response.raise_for_status()
        check = requests.get(url, auth=auth, params={"output_mode": "json"},
                             verify=verify_tls, timeout=30)
        check.raise_for_status()
        entry = check.json()["entry"][0]
        actual = entry["content"]["search"]
        if actual != "search " + spl:
            raise RuntimeError(f"Saved search text mismatch for {asi}")
        installed.append((asi, action, entry["name"]))
    for asi, action, name in installed:
        print(f"{asi}: {action}: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
