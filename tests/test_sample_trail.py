"""The frozen sample trail (tests/fixtures/sample-trail) keeps verifying, and
a change to any of its formats is found."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "tests" / "fixtures" / "sample-trail"


def verify(trail: Path) -> subprocess.CompletedProcess:
    keys = (SAMPLE / "public-keys.txt").read_text().split()
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_audit_export.py"), str(trail)]
        + ["--checkpoints", str(SAMPLE / "checkpoints.jsonl")]
        + [part for key in keys for part in ("--public-key", key)]
        + ["--timestamp-ca", str(SAMPLE / "timestamp-ca.pem")],
        capture_output=True,
        text=True,
    )


def test_the_sample_trail_verifies():
    result = verify(SAMPLE / "trail.json")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: chain of 36 events verified" in result.stdout
    assert "2 checkpoint(s) verified" in result.stdout and "2 timestamp(s)" in result.stdout
    assert "was erased (event #35)" in result.stdout


def test_the_sample_holds_every_format():
    events = json.loads((SAMPLE / "trail.json").read_text())["events"]
    assert {e["hash_version"] for e in events} == {1, 2, 3, 4}


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_a_changed_event_is_found_in_every_format(tmp_path, version):
    trail = json.loads((SAMPLE / "trail.json").read_text())
    event = next(e for e in trail["events"] if e["hash_version"] == version)
    event["summary"] += " (changed)"
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(trail))
    result = verify(changed)
    assert result.returncode == 1 and f"FAIL at event #{event['seq']}" in result.stdout, result.stdout


def _changed(tmp_path, change) -> subprocess.CompletedProcess:
    trail = json.loads((SAMPLE / "trail.json").read_text())
    change(trail)
    path = tmp_path / "changed.json"
    path.write_text(json.dumps(trail))
    return verify(path)


def _edit_a_record(trail):
    record = next(r for r in trail["records"] if r["type"] == "incident" and r["fields"].get("title"))
    record["fields"]["title"] += " (changed)"


@pytest.mark.parametrize("older", [2, 3, 4, 5])
def test_calling_the_file_older_does_not_skip_the_newer_checks(tmp_path, older):
    """The format line decides which checks run, and nothing signs it. What
    the events themselves show about the Corvin that wrote them does."""

    def change(trail):
        _edit_a_record(trail)
        trail["format"] = f"corvin-audit-export/{older}"
        del trail["manifest"]

    result = _changed(tmp_path, change)
    assert result.returncode == 1, result.stdout
    if older < 5:
        assert f"calls itself format {older}, but holds events that only format 5 or newer" in result.stdout
    else:
        assert "title differs" in result.stdout


def test_a_manifest_is_checked_whatever_the_file_calls_itself(tmp_path):
    result = _changed(tmp_path, lambda trail: trail.update(format="corvin-audit-export/5"))
    assert result.returncode == 1 and "calls itself format 5, but holds a manifest" in result.stdout


def test_a_field_the_trail_never_recorded_is_named(tmp_path):
    """Corvin adds columns over time and records each from the next change
    on, so this is no proof of tampering; but the file must not pass as if
    that field had been checked."""

    def change(trail):
        record = next(r for r in trail["records"] if r["type"] == "incident")
        record["fields"]["approved_by_authority"] = "yes"

    result = _changed(tmp_path, change)
    assert result.returncode == 0, result.stdout
    assert "not recorded in the trail, so not checked: incident approved_by_authority" in result.stdout


def test_an_export_from_before_records_says_that_they_are_not_checked(tmp_path):
    """Old exports still pass (ground rule 5), without claiming more."""
    trail = json.loads((SAMPLE / "trail.json").read_text())
    events = [e for e in trail["events"] if e["hash_version"] < 4]
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"format": "corvin-audit-export/3", "scope": "full", "events": events}))
    script = ROOT / "scripts" / "verify_audit_export.py"
    result = subprocess.run([sys.executable, str(script), str(old)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "the incidents, decisions, drafts and approvals are not in this file" in result.stdout


def test_one_incidents_events_cannot_pass_for_the_full_trail(tmp_path):
    def change(trail):
        keys = ("seq", "hash_version", "hash_alg", "prev_hash", "body_hash", "hash")
        trail["chain"] = [{k: e.get(k) for k in keys} for e in trail["events"]]
        del trail["events"][10]
        del trail["manifest"]
        trail["format"] = "corvin-audit-export/5"

    result = _changed(tmp_path, change)
    assert result.returncode == 1 and "events were left out" in result.stdout, result.stdout
