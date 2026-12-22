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
