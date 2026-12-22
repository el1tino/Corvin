"""The one file a SIEM needs to feed Corvin (scripts/send_to_corvin.py),
run against the real webhook over HTTP."""

import ast
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conftest import WAZUH_SECRET, WEBHOOK_SECRET, bearer

from scripts import send_to_corvin as sender

SCRIPT = Path(sender.__file__)


class Door:
    """An HTTP server in front of the app. `first` holds answers to give
    before letting calls through: a status, or None to hang up."""

    def __init__(self, client):
        door = self
        self.first: list[tuple[int, dict] | None] = []
        self.ids: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                door.ids.append(self.headers["webhook-id"])
                if door.first:
                    answer = door.first.pop(0)
                    if answer is None:
                        return self.connection.close()
                    status, headers = answer
                    content = b"{}"
                else:
                    passed = client.post(self.path, content=body, headers=dict(self.headers))
                    status, headers, content = passed.status_code, {}, passed.content
                self.send_response(status)
                for name, value in {**headers, "Content-Length": str(len(content))}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def door(app_client, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    door = Door(app_client)
    monkeypatch.setenv("CORVIN_URL", door.url)
    monkeypatch.setenv("CORVIN_WEBHOOK_SECRET", WEBHOOK_SECRET)
    yield door
    door.close()


def _send(payload, door, secret=WEBHOOK_SECRET, waits=None):
    return sender.send(payload, door.url, secret, pause=(waits if waits is not None else []).append)


def _incidents(client) -> list[dict]:
    return client.get("/api/incidents", headers=bearer(client, "compliance")).json()


# --- the connection test -------------------------------------------------------------


def test_a_connection_test_opens_no_incident(app_client, door, capsys):
    assert sender.main(["--test"]) == 0
    assert "It works. Corvin knows this sender as phishing-scanner" in capsys.readouterr().out
    assert _incidents(app_client) == []
    headers = bearer(app_client, "compliance")
    [call] = app_client.get("/api/webhook-deliveries", headers=headers).json()["deliveries"]
    assert (call["outcome"], call["source"], call["incident_id"]) == ("test", "phishing-scanner", None)

    # The full address works as well.
    assert sender.main(["--test", "--url", door.url + "/webhook/incidents"]) == 0


def test_a_test_with_the_wrong_secret_says_so(app_client, door, monkeypatch, capsys):
    monkeypatch.setenv("CORVIN_WEBHOOK_SECRET", "whsec_" + "QUJD" * 10)
    assert sender.main(["--test"]) == 1
    assert "No configured source's secret" in capsys.readouterr().err
    assert len(door.ids) == 1  # a refusal is not tried again


# --- from the command line -----------------------------------------------------------


def test_an_alert_from_the_command_line(app_client, door, capsys):
    call = ["--title", "Ransomware on a file server", "--reference", "case-42"]
    call += ["--detected-at", "2026-03-10T08:00:00Z", "--fact", "critical_services_affected=true"]
    call += ["--fact", "downtime_minutes=45", "--fact", "affected_clients_pct=12.5"]
    assert sender.main(call) == 0
    [incident] = _incidents(app_client)
    assert f"/incidents/{incident['id']}" in capsys.readouterr().out
    assert incident["claimed_detected_at"].startswith("2026-03-10T08:00")
    assert incident["facts"] == {
        "critical_services_affected": True,
        "downtime_minutes": 45,
        "affected_clients_pct": 12.5,
    }
    assert sender.main(call) == 0
    assert "Already in Corvin" in capsys.readouterr().out
    assert len(_incidents(app_client)) == 1


def test_a_misspelled_fact_is_pointed_out(app_client, door, capsys):
    assert sender.main(["--title", "X", "--fact", "personal_data_involvd=true"]) == 0
    assert "no fact by this name, so it decides nothing: personal_data_involvd" in capsys.readouterr().err


@pytest.mark.parametrize(
    "call", [[], ["--title", "X", "--fact", "nonsense"], ["--title", "X", "--detected-at", "yesterday"]]
)
def test_a_wrong_call_is_explained(call, capsys):
    with pytest.raises(SystemExit):
        sender.main(call)
    assert "error:" in capsys.readouterr().err


def test_the_demo_alert_of_the_readme(app_client, door, monkeypatch, capsys):
    from scripts import phishing_scanner_webhook_client as demo

    assert demo.main() == 0
    [incident] = _incidents(app_client)
    assert incident["facts"]["personal_data_involved"] is True
    assert incident["id"] in capsys.readouterr().out
    monkeypatch.setenv("CORVIN_WEBHOOK_SECRET", "")  # the published secret, which this server lacks
    assert demo.main() == 1
    assert "No configured source" in capsys.readouterr().out


# --- Splunk and Wazuh ---------------------------------------------------------------

SPLUNK = {
    "sid": "scheduler_admin_search_W2_at_14232356_132",
    "search_name": "Mass download from the customer database",
    "results_link": "https://splunk.example/app/search/@go?sid=scheduler_admin_search_W2",
    "owner": "admin",
    "app": "search",
    "result": {
        "_time": "1773129600.250",
        "_raw": "user=j.virtanen action=export rows=4300",
        "host": "db-prod-7",
        "user": "j.virtanen",
        "corvin_personal_data_involved": "true",
        "corvin_data_subjects_affected_count": "4300",
        "corvin_critical_services_affected": "",
    },
}
WAZUH = {
    "id": "1773129600.49031",
    "timestamp": "2026-03-10T08:00:00.123+0000",
    "rule": {
        "id": "100210",
        "level": 13,
        "description": "Ransom note written to a file share",
        "groups": ["syscheck", "corvin_malicious_unauthorised_access"],
    },
    "agent": {"id": "007", "name": "files-1", "ip": "10.0.0.5"},
    "full_log": "File '/srv/share/README_DECRYPT.txt' added",
}


def _run(args, stdin=""):
    """As the SIEM runs it: a process of its own, with none of Corvin around.
    SENDER_PYTHON tries it on an older Python."""
    python = os.environ.get("SENDER_PYTHON", sys.executable)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CORVIN_") and k != "PYTHONPATH"}
    return subprocess.run(
        [python, "-I", str(SCRIPT), *args], input=stdin, env=env, capture_output=True, text=True
    )


def test_splunk_runs_it_as_a_custom_alert_action(app_client, door, tmp_path):
    secret = tmp_path / "corvin.secret"
    secret.write_text(WEBHOOK_SECRET + "\n")
    call = {**SPLUNK, "configuration": {"url": door.url, "secret": f"file:{secret}"}}
    done = _run(["--execute"], json.dumps(call))
    assert done.returncode == 0, done.stderr
    [incident] = _incidents(app_client)
    assert incident["title"] == "Mass download from the customer database"
    assert incident["claimed_detected_at"].startswith("2026-03-10T08:00:00")
    assert incident["facts"] == {"personal_data_involved": True, "data_subjects_affected_count": 4300}
    assert SPLUNK["results_link"] in incident["description"]
    # The log line stays in Splunk.
    assert "virtanen" not in json.dumps(incident)


def test_two_results_of_one_search_are_two_incidents_unless_named_the_same():
    other = {**SPLUNK, "result": {**SPLUNK["result"], "host": "db-prod-8"}}
    first, second = (sender.from_splunk(c)["source_reference"] for c in (SPLUNK, other))
    assert first != second and first == sender.from_splunk(SPLUNK)["source_reference"]
    named = {**SPLUNK, "result": {"corvin_reference": "db-export", "corvin_title": "Customer data exported"}}
    payload = sender.from_splunk(named)
    assert (payload["source_reference"], payload["title"]) == ("db-export", "Customer data exported")
    assert "facts" not in payload


def test_wazuh_runs_it_as_a_custom_integration(app_client, door, tmp_path):
    alert = tmp_path / "custom-corvin-1773129600.alert"
    alert.write_text(json.dumps(WAZUH))
    done = _run([str(alert), WAZUH_SECRET, door.url])
    assert done.returncode == 0, done.stderr
    [incident] = _incidents(app_client)
    assert (incident["source_system"], incident["source_reference"]) == ("wazuh", WAZUH["id"])
    assert incident["title"] == "Ransom note written to a file share"
    assert incident["claimed_detected_at"].startswith("2026-03-10T08:00:00")
    assert incident["facts"] == {"malicious_unauthorised_access": True}
    assert "files-1" in incident["description"] and "README_DECRYPT" not in json.dumps(incident)


def test_an_alert_with_nothing_in_it_still_arrives():
    assert sender.from_splunk({})["title"] == "Splunk alert"
    assert sender.from_wazuh({})["title"] == "Wazuh alert"
    assert sender.alert("  \n ")["title"] == "Alert without a title"
    assert "detected_at" not in sender.alert("X", detected_at="10/03/2026 08:00")


# --- when something is wrong --------------------------------------------------------


def test_it_tries_again_and_never_makes_two_incidents(app_client, door):
    waits = []
    door.first = [(503, {}), None]
    answer = _send(sender.alert("X"), door, waits=waits)
    assert answer["repeat_delivery"] is False
    assert len(door.ids) == 3 and len(set(door.ids)) == 1
    assert waits == [5, 10]
    assert len(_incidents(app_client)) == 1


def test_it_waits_a_minute_when_corvin_says_it_is_too_much(door):
    waits = []
    door.first = [(429, {})]
    _send(sender.alert("X"), door, waits=waits)
    assert waits == [60]


def test_it_gives_up_and_says_why(door):
    door.first = [(503, {})] * 3
    with pytest.raises(sender.NotSent, match="503.*tried 3 times"):
        _send(sender.alert("X"), door)


@pytest.mark.parametrize("answer", [(302, {"Location": "/login"}), (200, {})])
def test_a_login_page_or_another_service_is_not_taken_for_corvin(app_client, door, answer):
    door.first = [answer]
    with pytest.raises(sender.NotSent):
        _send(sender.alert("X"), door)
    assert _incidents(app_client) == [] and len(door.ids) == 1


@pytest.mark.parametrize(
    ("url", "secret", "why"),
    [
        ("http://corvin.example.com", WEBHOOK_SECRET, "Use https"),
        ("corvin.example.com", WEBHOOK_SECRET, "address"),
        (None, WEBHOOK_SECRET, "address"),
        ("https://corvin.example.com", None, "whsec_"),
        ("https://corvin.example.com", "plain-password", "whsec_"),
        ("https://corvin.example.com", "file:/nowhere/corvin.secret", "can't be read"),
    ],
)
def test_a_wrong_address_or_secret_is_refused_before_anything_is_sent(url, secret, why):
    with pytest.raises(sender.NotSent, match=why):
        sender.send(sender.alert("X"), url, secret)


def test_it_needs_only_python():
    """It is copied to machines with an older Python and nothing of Corvin."""
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 7))
    imported = {
        name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for name in ([a.name for a in node.names] if isinstance(node, ast.Import) else [node.module])
    }
    assert imported <= sys.stdlib_module_names
