"""The demo alert: a phishing scanner that confirmed a data exfiltration.

"A confirmed phishing-borne data exfiltration should arrive as a
pre-populated incident with personal-data-involved already set, so the GDPR
path lights up automatically" (the build spec's demo scenario).

It shows what a system that knows its own facts sends; the sending itself is
scripts/send_to_corvin.py, which is what a real SIEM uses
(docs/connect-a-siem.md).

Usage:
    docker compose exec web python -m scripts.phishing_scanner_webhook_client

or, without Docker, `python -m scripts.phishing_scanner_webhook_client` from
the repository's folder, with CORVIN_URL set if Corvin is not on port 8000.

Without CORVIN_WEBHOOK_SECRET it uses the demo source's published secret,
which a development server accepts and a production server refuses.
"""

from __future__ import annotations

import os
import sys
import uuid
from datetime import UTC, datetime

from scripts.send_to_corvin import NotSent, report, send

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


def main() -> int:
    url = os.environ.get("CORVIN_URL", "http://localhost:8000")
    secret = os.environ.get("CORVIN_WEBHOOK_SECRET")
    if not secret:
        print("CORVIN_WEBHOOK_SECRET is not set: signing with the published demo secret.")
    payload = build_payload(affected_mailboxes=1, records_exfiltrated=4300)
    try:
        print(report(payload, send(payload, url, secret or DEMO_SECRET), url))
    except NotSent as exc:
        print(f"Not sent to Corvin. {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
