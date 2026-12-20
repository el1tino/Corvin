"""Example integration: feeding Corvin from a phishing/email-threat scanner.

This is the reference implementation for the build spec's demo scenario:
"a confirmed phishing-borne data exfiltration should arrive as a
pre-populated incident with personal-data-involved already set, so the
GDPR path lights up automatically."

It is deliberately a plain `requests` script, not a Corvin module; it
models what a *separate* system (the builder's existing Python client-server
email/threat scanner, or any other SIEM/EDR) would run when it confirms a
phishing incident involving data exfiltration. Point CORVIN_URL at a
running Corvin instance and adapt `build_payload()` to pull real fields
from your scanner's own alert data.

Each sending system has its own Standard Webhooks secret on the server
(WEBHOOK_SOURCES), and the call is signed with it: Corvin takes the source
from whichever secret verifies, never from the payload.

Usage:
    CORVIN_URL=http://localhost:8000 CORVIN_WEBHOOK_SECRET=whsec_... \\
        python scripts/phishing_scanner_webhook_client.py

Without CORVIN_WEBHOOK_SECRET it uses the demo source's published secret,
which a development server accepts and a production server refuses.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import UTC, datetime

import requests

# The demo source's secret, published in app/config.py and .env.example.
DEMO_SECRET = "whsec_Y29ydmluLWRlbW8tb25seS13ZWJob29rLXNlY3JldCE="


def build_payload(*, affected_mailboxes: int, records_exfiltrated: int) -> dict:
    now = datetime.now(UTC)
    return {
        "schema_version": 1,
        "title": "Phishing-borne data exfiltration (customer CRM export)",
        "description": (
            "The scanner flagged an inbound phishing email that led to a mailbox compromise. "
            "Forensics confirmed the attacker used the compromised mailbox to exfiltrate a CRM "
            "export containing customer records before the account was disabled."
        ),
        "source_reference": str(uuid.uuid4()),
        # The scanner's own detection and triage times. Corvin keeps them as
        # claims; its awareness time starts when the alert arrives, until a
        # person there confirms or moves it.
        "detected_at": now.isoformat(),
        "awareness_at": now.isoformat(),
        "facts": {
            # The scanner already knows this was a data-exfiltration event,
            # so it pre-populates the GDPR-relevant facts, which is the whole point
            # of a direct SOC-to-reporting integration versus a human
            # re-typing the incident into a GRC register later.
            "personal_data_involved": True,
            "breach_likely_risk_to_individuals": True,
            "breach_likely_high_risk_to_individuals": records_exfiltrated > 1000,
            "data_subjects_affected_count": records_exfiltrated,
            "data_loss_confidentiality": True,
            # A confirmed mailbox compromise used to exfiltrate data is a
            # successful, malicious and unauthorised access (DORA, Delegated
            # Regulation 2024/1772 Article 9(5)(b)). The DORA facts the
            # scanner cannot know are left out for a person to answer.
            "malicious_unauthorised_access": True,
            "critical_services_affected": False,
            "affected_clients_pct": round(min(affected_mailboxes / 500 * 100, 100), 1),
            "downtime_minutes": 0,
            "member_states_affected_count": 1,
            "economic_impact_amount_eur": 0,
            "severe_operational_disruption": False,
            "significant_financial_loss": False,
            "affects_other_persons_considerable_damage": False,
        },
    }


def signed_headers(body: bytes, secret: str) -> dict[str, str]:
    """Standard Webhooks: HMAC-SHA256 over "{id}.{timestamp}.{body}", keyed
    with the base64 bytes after "whsec_"."""
    message_id = f"msg_{uuid.uuid4().hex}"
    timestamp = str(int(time.time()))
    key = base64.b64decode(secret.removeprefix("whsec_"))
    digest = hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()
    return {
        "Content-Type": "application/json",
        "webhook-id": message_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(digest).decode(),
    }


def send(payload: dict) -> requests.Response:
    base_url = os.environ.get("CORVIN_URL", "http://localhost:8000")
    secret = os.environ.get("CORVIN_WEBHOOK_SECRET")
    if not secret:
        print("CORVIN_WEBHOOK_SECRET is not set: signing with the published demo secret.")
        secret = DEMO_SECRET
    # Sign the exact bytes that are sent.
    body = json.dumps(payload).encode()
    return requests.post(
        f"{base_url}/webhook/incidents", data=body, headers=signed_headers(body, secret), timeout=10
    )


def main() -> None:
    payload = build_payload(affected_mailboxes=1, records_exfiltrated=4300)
    response = send(payload)
    print(f"POST /webhook/incidents -> {response.status_code}")
    print(response.json() if response.ok else response.text)


if __name__ == "__main__":
    main()
