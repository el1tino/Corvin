"""Regenerate the README screenshots in docs/screenshots/.

Boots the app against a throwaway SQLite database, seeds the demo users,
drives the demo walkthrough through the JSON API (webhook -> classify ->
confirm -> drafts), then photographs the dashboard and the incident page
with a headless Chromium via Playwright.

Usage:
    pip install playwright requests && python -m scripts.capture_screenshots

Only needed when the UI changes; the images are committed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests
from playwright.sync_api import sync_playwright

from app.audit.checkpoint import generate_signing_key

OUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
PASSWORD = "CorvinDemo!2026"
# One sending system per alert source in the demo, each with its own secret.
SOURCES = ("phishing-scanner", "datadog", "cloudflare", "wazuh", "intune")
SECRETS = {
    name: "whsec_" + base64.b64encode(hashlib.sha256(f"screenshots {name}".encode()).digest()).decode()
    for name in SOURCES
}


def _signed_post(base: str, body: dict) -> dict:
    """POST an alert signed the Standard Webhooks way with its source's secret."""
    raw = json.dumps({"schema_version": 1, **body}).encode()
    message_id, timestamp = f"msg_{uuid.uuid4().hex}", str(int(time.time()))
    key = base64.b64decode(SECRETS[body["source_system"]].removeprefix("whsec_"))
    digest = hmac.new(key, f"{message_id}.{timestamp}.".encode() + raw, hashlib.sha256).digest()
    headers = {
        "Content-Type": "application/json",
        "webhook-id": message_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(digest).decode(),
    }
    return requests.post(f"{base}/webhook/incidents", data=raw, headers=headers, timeout=5).json()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if requests.get(url, timeout=1).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Server at {url} did not come up")


def _seed_demo_incident(base: str) -> str:
    token = requests.post(
        f"{base}/auth/token", data={"username": "compliance@corvin.demo", "password": PASSWORD}, timeout=5
    ).json()["access_token"]
    auth = {"Authorization": f"Bearer {token}"}

    now = datetime.now(UTC)
    incident = _signed_post(
        base,
        {
            "title": "Phishing-borne exfiltration of customer CRM export",
            "description": (
                "A finance team mailbox was compromised via a credential-phishing link. The attacker used "
                "it to pull a CRM export containing customer records before the account was disabled."
            ),
            "source_system": "phishing-scanner",
            "source_reference": "PS-2026-0913-0042",
            "detected_at": (now - timedelta(minutes=80)).isoformat(),
            "awareness_at": (now - timedelta(minutes=62)).isoformat(),
            "facts": {
                "critical_services_affected": True,
                "malicious_unauthorised_access": True,
                "affected_clients_pct": 12,
                "affected_clients_count": 8600,
                "affected_financial_counterparts_pct": 0,
                "affected_transactions_count_pct": 0,
                "affected_transactions_value_pct": 0,
                "relevant_clients_or_counterparts_affected": False,
                "reputational_impact": False,
                "incident_duration_hours": 1,
                "downtime_minutes": 45,
                "downtime_affects_critical_functions": False,
                "member_states_affected_count": 1,
                "data_loss_confidentiality": True,
                "data_loss_adverse_impact": True,
                "data_loss_integrity": False,
                "data_loss_availability": False,
                "data_loss_authenticity": False,
                "economic_impact_amount_eur": 150000,
                "personal_data_involved": True,
                "breach_likely_risk_to_individuals": True,
                "breach_likely_high_risk_to_individuals": True,
                "data_subjects_affected_count": 4300,
                "severe_operational_disruption": False,
                "significant_financial_loss": False,
                "affects_other_persons_considerable_damage": False,
            },
        },
    )
    incident_id = incident["id"]

    def confirm_claim(alert: dict) -> None:
        # A person confirms the time the sender claimed; it starts at receipt.
        if alert.get("claimed_awareness_at"):
            requests.post(
                f"{base}/api/incidents/{alert['id']}/awareness",
                headers=auth,
                json={"awareness_at": alert["claimed_awareness_at"]},
                timeout=5,
            )

    confirm_claim(incident)

    # One incident per dashboard state, so every tab has something in it.
    def hook(title: str, system: str, ref: str, aware_hours_ago: float | None = None, facts=None) -> str:
        body = {"title": title, "source_system": system, "source_reference": ref, "facts": facts or {}}
        if aware_hours_ago is not None:
            body["awareness_at"] = (now - timedelta(hours=aware_hours_ago)).isoformat()
        alert = _signed_post(base, body)
        confirm_claim(alert)
        return alert["id"]

    def classify(i: str, confirm: bool = True) -> None:
        run = requests.post(f"{base}/api/incidents/{i}/classify", headers=auth, timeout=5).json()
        if confirm:
            requests.post(
                f"{base}/api/incidents/{i}/classify/confirm",
                headers=auth,
                json={"classification_run_id": run["latest_classification"]["id"]},
                timeout=5,
            )

    outage = {
        "affected_clients_pct": 18, "critical_services_affected": True, "downtime_minutes": 210,
        "downtime_affects_critical_functions": True, "malicious_unauthorised_access": False,
        "affected_clients_count": 52000, "affected_financial_counterparts_pct": 2,
        "affected_transactions_count_pct": 25, "affected_transactions_value_pct": 19,
        "relevant_clients_or_counterparts_affected": False, "reputational_impact": False,
        "incident_duration_hours": 4, "data_loss_adverse_impact": False,
        "member_states_affected_count": 2, "data_loss_confidentiality": False, "data_loss_integrity": False,
        "data_loss_availability": True, "data_loss_authenticity": False, "economic_impact_amount_eur": 340000,
        "severe_operational_disruption": True, "significant_financial_loss": False,
        "affects_other_persons_considerable_damage": False, "personal_data_involved": False,
        "breach_likely_risk_to_individuals": False,
    }  # fmt: skip
    classify(hook("Payments API outage after failed database migration", "datadog", "DD-77120", 27, outage))
    classify(
        hook("Credential stuffing against the customer portal", "cloudflare", "CF-5531", 3, outage), False
    )
    hook("Unusual outbound traffic spike from reporting database", "wazuh", "WZ-118823")
    cause = {"root_cause": "human_error"}
    closed = hook("Single laptop briefly off VPN", "intune", "IN-2210")
    requests.post(f"{base}/api/incidents/{closed}/close", headers=auth, json=cause, timeout=5)

    run = requests.post(f"{base}/api/incidents/{incident_id}/classify", headers=auth, timeout=5).json()
    requests.post(
        f"{base}/api/incidents/{incident_id}/classify/confirm",
        headers=auth,
        json={"classification_run_id": run["latest_classification"]["id"]},
        timeout=5,
    )
    for framework, stage in (("dora", "dora_initial"), ("gdpr", "gdpr_article_33")):
        requests.post(
            f"{base}/api/incidents/{incident_id}/drafts",
            headers=auth,
            json={"framework": framework, "stage": stage},
            timeout=10,
        )
    # One signed checkpoint, so the Audit page shows them switched on.
    requests.post(f"{base}/api/audit/checkpoint", headers=auth, timeout=10).raise_for_status()
    return incident_id


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    base = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory() as tmp:
        env = {
            **os.environ,
            "DATABASE_URL": f"sqlite:///{tmp}/screenshots.db",
            "WEBHOOK_SOURCES": json.dumps({name: {"secrets": [secret]} for name, secret in SECRETS.items()}),
            "JWT_SECRET_KEY": "screenshot-only-jwt-secret-at-least-32-bytes",
            "DEFAULT_TIMEZONE": "Europe/Helsinki",
            # A throwaway key: the screenshots show signed checkpoints switched on.
            "AUDIT_SIGNING_KEY": generate_signing_key(),
        }
        subprocess.run([sys.executable, "-m", "scripts.demo_seed"], env=env, check=True, capture_output=True)
        server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"],
            env=env,
        )
        try:
            _wait_for(f"{base}/healthz")
            incident_id = _seed_demo_incident(base)

            with sync_playwright() as pw:
                # CORVIN_CHROMIUM lets a machine with a preinstalled Chromium skip
                # `playwright install` (e.g. sandboxes with /opt/pw-browsers).
                browser = pw.chromium.launch(executable_path=os.environ.get("CORVIN_CHROMIUM") or None)
                page = browser.new_page(viewport={"width": 1280, "height": 800}, device_scale_factor=2)
                page.goto(f"{base}/login")
                page.fill("input[name=username]", "compliance@corvin.demo")
                page.fill("input[name=password]", PASSWORD)
                page.click("button[type=submit]")
                page.wait_for_url(f"{base}/dashboard")
                # The monthly check, so the dashboard shows its result.
                page.get_by_role("button", name="Check now").click()
                page.wait_for_url(f"{base}/dashboard?msg=*")
                page.goto(f"{base}/dashboard")
                page.screenshot(path=str(OUT_DIR / "dashboard.png"))

                page.goto(f"{base}/incidents/{incident_id}")
                # Screen-sized, like the other README shots, so they line up in a grid.
                page.screenshot(path=str(OUT_DIR / "incident.png"))
                # The reasons are folded away once a decision is confirmed.
                page.locator("#classification details").evaluate_all("all => all.forEach(d => d.open = true)")
                # Each section by its heading: it is named after it.
                for heading, name in (
                    ("Classification", "classification"),
                    ("Deadline clocks", "clocks"),
                    ("Audit trail", "audit"),
                ):
                    page.get_by_role("region", name=heading, exact=True).screenshot(
                        path=str(OUT_DIR / f"{name}.png"), timeout=10_000
                    )

                page.context.clear_cookies()
                page.goto(f"{base}/login")
                page.fill("input[name=username]", "admin@corvin.demo")
                page.fill("input[name=password]", PASSWORD)
                page.click("button[type=submit]")
                page.wait_for_url(f"{base}/dashboard")
                page.goto(f"{base}/settings")
                page.screenshot(path=str(OUT_DIR / "settings.png"))

                page.goto(f"{base}/audit")
                page.get_by_role("button", name="Verify trail").click()
                page.wait_for_url(f"{base}/audit?msg=*")
                page.screenshot(path=str(OUT_DIR / "audit-trail.png"))

                phone = browser.new_context(
                    viewport={"width": 390, "height": 844},
                    device_scale_factor=2,
                    storage_state=page.context.storage_state(),
                ).new_page()
                phone.goto(f"{base}/dashboard")
                phone.screenshot(path=str(OUT_DIR / "dashboard-phone.png"))
                browser.close()
        finally:
            server.terminate()
            server.wait(timeout=10)

    print(f"Wrote screenshots to {OUT_DIR}")


if __name__ == "__main__":
    main()
