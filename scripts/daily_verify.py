"""The daily check of the audit trail from another host (brief item M6).

Run it once a day, from cron or a systemd timer, on a machine the Corvin
host and its database cannot reach into; the signer's host is a good place.
Each run collects the full trail with a token that opens nothing else and

- checks it with scripts/verify_audit_export.py: the chain, every event, the
  records behind the decisions, and the signed checkpoints;
- compares it with its own memory of the last good check. That event must
  still be there with the same hash, so deleted or rewritten history shows
  even without signed checkpoints, and the trail must have grown, because
  Corvin logs every collection: a trail that has not is an old copy;
- writes a report a non-engineer can read. The trail itself is never stored
  here, and the report holds no incident content and no names;
- raises the alarm when the check fails, and also when it could not be done.

Settings (environment):
    VERIFIER_CORVIN_URL         where Corvin answers, e.g. https://corvin.example.eu
    VERIFIER_TOKEN              the same value as AUDIT_VERIFIER_TOKEN in Corvin
    VERIFIER_DIR                folder for the reports and last-good.json, the memory
    VERIFIER_CHECKPOINTS        checkpoints kept outside Corvin, e.g. the signer's log (recommended)
    VERIFIER_PUBLIC_KEYS        public keys that sign them, comma-separated (recommended)
    VERIFIER_TIMESTAMP_CA       PEM file with the timestamp authority's certificate, when
                                checkpoints are timestamped (AUDIT_TIMESTAMP_URL in Corvin)
    VERIFIER_ALERT_WEBHOOK_URL  Slack-compatible webhook, told about every run that does not pass
    VERIFIER_HEARTBEAT_URL      called after every run that passes, so that a monitor such as
                                healthchecks.io raises the alarm when the runs stop

Run with
    python -m scripts.daily_verify
Exit code 0: passed. 1: the check failed. 2: it could not be done. Anything
but a pass is also printed to stderr, which cron can mail.
docs/routine-verification.md has the setup and what to do when it fails.
"""

from __future__ import annotations

import html
import json
import os
import socket
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from app.audit.delivery import DeliveryError, DestinationError, check_url, get
from app.notifications import NotificationFailed, WebhookNotifier, ping_heartbeat
from scripts import verify_audit_export as verifier

EXPORT_PATH = "/api/audit/verifier/export"
MEMORY_FILE = "last-good.json"
FETCH_TIMEOUT = 300.0

PASSED, FAILED, NOT_CHECKED = "passed", "failed", "not-checked"
EXIT_CODES = {PASSED: 0, FAILED: 1, NOT_CHECKED: 2}


class ConfigError(ValueError):
    """A setting is missing or cannot work."""


class CouldNotCheck(Exception):
    """The trail was not checked. Says nothing about whether it is intact."""


@dataclass(frozen=True)
class Config:
    corvin_url: str
    token: str = field(repr=False)
    folder: Path
    checkpoints: str = ""
    public_keys: tuple[str, ...] = ()
    timestamp_ca: str = ""
    alert_url: str = field(default="", repr=False)
    heartbeat_url: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Config:
        for name in ("VERIFIER_CORVIN_URL", "VERIFIER_TOKEN", "VERIFIER_DIR"):
            if not env.get(name):
                raise ConfigError(f"{name} is not set")
        for name in ("VERIFIER_CORVIN_URL", "VERIFIER_ALERT_WEBHOOK_URL", "VERIFIER_HEARTBEAT_URL"):
            if env.get(name):
                try:
                    check_url(env[name], name)
                except DestinationError as exc:
                    raise ConfigError(str(exc)) from exc
        folder = Path(env["VERIFIER_DIR"])
        if not folder.is_dir():
            raise ConfigError(f"VERIFIER_DIR {str(folder)!r} is not a folder")
        return cls(
            corvin_url=env["VERIFIER_CORVIN_URL"].rstrip("/"),
            token=env["VERIFIER_TOKEN"],
            folder=folder,
            checkpoints=env.get("VERIFIER_CHECKPOINTS", ""),
            public_keys=tuple(k.strip() for k in env.get("VERIFIER_PUBLIC_KEYS", "").split(",") if k.strip()),
            timestamp_ca=env.get("VERIFIER_TIMESTAMP_CA", ""),
            alert_url=env.get("VERIFIER_ALERT_WEBHOOK_URL", ""),
            heartbeat_url=env.get("VERIFIER_HEARTBEAT_URL", ""),
        )


@dataclass(frozen=True)
class Memory:
    """The end of the trail at the last check that passed."""

    seq: int
    hash: str
    checked_at: datetime


@dataclass(frozen=True)
class Outcome:
    result: str
    detail: str = ""  # what went wrong, for a run that did not pass
    checked: verifier.Checked | None = None
    kept_checkpoints: int = 0  # from VERIFIER_CHECKPOINTS, not from Corvin
    previous: Memory | None = None


# --- the check -------------------------------------------------------------------------


def read_memory(folder: Path) -> Memory | None:
    try:
        data = json.loads((folder / MEMORY_FILE).read_text(encoding="utf-8"))
        return Memory(int(data["seq"]), str(data["hash"]), datetime.fromisoformat(data["checked_at"]))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CouldNotCheck(
            f"The memory of the last good check, {MEMORY_FILE}, cannot be read: {exc}"
        ) from exc


def remember(folder: Path, links: list[dict], now: datetime) -> None:
    last = links[-1] if links else {"seq": 0, "hash": verifier.GENESIS_HASH}
    data = {"seq": last["seq"], "hash": last["hash"], "checked_at": now.isoformat()}
    # Replaced in one step, so a crash never leaves half a memory.
    unfinished = folder / f"{MEMORY_FILE}.new"
    unfinished.write_text(json.dumps(data) + "\n", encoding="utf-8")
    unfinished.replace(folder / MEMORY_FILE)


def fetch_export(config: Config) -> dict:
    try:
        status, body = get(
            config.corvin_url + EXPORT_PATH,
            headers={"Authorization": f"Bearer {config.token}"},
            timeout=FETCH_TIMEOUT,
        )
    except DeliveryError as exc:
        raise CouldNotCheck(f"The trail could not be collected from {config.corvin_url}: {exc}") from exc
    if status == 401:
        raise CouldNotCheck(
            "Corvin refused the token (HTTP 401): VERIFIER_TOKEN here and AUDIT_VERIFIER_TOKEN in Corvin "
            "must be the same"
        )
    if status != 200:
        raise CouldNotCheck(f"Corvin answered HTTP {status} instead of the trail")
    try:
        export = json.loads(body)
    except ValueError as exc:
        raise CouldNotCheck("Corvin's answer was not an audit export") from exc
    if not isinstance(export, dict):
        raise CouldNotCheck("Corvin's answer was not an audit export")
    return export


def compare_with_memory(links: list[dict], memory: Memory) -> None:
    when = moment(memory.checked_at)
    if len(links) < memory.seq:
        raise verifier.Failure(
            f"the trail ends at event #{len(links)}, but at the last good check ({when}) it reached "
            f"event #{memory.seq}: the newest events were deleted",
            len(links) + 1,
        )
    if memory.seq and links[memory.seq - 1]["hash"] != memory.hash:
        raise verifier.Failure(
            f"event #{memory.seq} is not the one that was there at the last good check ({when}): "
            "history was rewritten",
            memory.seq,
        )
    if len(links) == memory.seq:
        raise verifier.Failure(
            f"the trail has not grown since the last good check ({when}). Corvin records every collection, "
            "so this is an old copy, not the trail as it is now"
        )


def run_check(config: Config) -> Outcome:
    """One check. Never raises: whatever stops it is an outcome to report."""
    previous = None
    try:
        previous = read_memory(config.folder)
        # Read before the trail is collected: a checkpoint signed in between
        # would cover events that are not in the copy yet.
        try:
            kept = verifier.read_checkpoints(config.checkpoints) if config.checkpoints else []
        except (OSError, ValueError) as exc:
            raise CouldNotCheck(f"VERIFIER_CHECKPOINTS cannot be read: {exc}") from exc
        try:
            timestamp_ca = Path(config.timestamp_ca).read_bytes() if config.timestamp_ca else None
        except OSError as exc:
            raise CouldNotCheck(f"VERIFIER_TIMESTAMP_CA cannot be read: {exc}") from exc
        export = fetch_export(config)
        try:
            checked = verifier.check(export, kept, list(config.public_keys), timestamp_ca)
            if checked.scope != "the full trail":
                raise verifier.Failure("Corvin sent one incident's trail instead of the full one")
            if previous is not None:
                compare_with_memory(checked.links, previous)
        except verifier.Failure:
            raise
        except Exception as exc:
            raise verifier.Failure(f"the trail is not in the form Corvin writes ({exc!r})") from exc
    except verifier.Failure as exc:
        text = str(exc)
        return Outcome(FAILED, text[:1].upper() + text[1:], previous=previous)
    except CouldNotCheck as exc:
        return Outcome(NOT_CHECKED, str(exc), previous=previous)
    except Exception as exc:  # a daily check must never die without a word
        return Outcome(NOT_CHECKED, f"The check itself stopped: {exc!r}", previous=previous)
    return Outcome(PASSED, checked=checked, kept_checkpoints=len(kept), previous=previous)


# --- the report ------------------------------------------------------------------------


def moment(when: datetime) -> str:
    when = when.astimezone(UTC)
    return f"{when.day} {when:%B %Y at %H:%M} UTC"


HEADLINES = {
    PASSED: "Passed",
    FAILED: "Failed: act on this today",
    NOT_CHECKED: "Not checked: the check could not be done",
}
LEADS = {
    PASSED: "Nothing recorded in Corvin's audit trail has been changed, removed or replaced.",
    FAILED: "Corvin's audit trail is not what it should be. Do not rely on it as evidence until someone has "
    "found out why.",
    NOT_CHECKED: "This says nothing about whether the audit trail is intact. It means nobody knows until the "
    "check runs again.",
}
STEPS = {
    PASSED: [
        "Nothing. Keep this report: it is evidence that the trail was checked, and what was found.",
    ],
    FAILED: [
        "Tell whoever leads security and whoever leads compliance. Treat it as a security incident until it "
        "is explained.",
        "Do not repair, restore or update Corvin yet. First take a copy of its database, and keep this "
        "report.",
        "Ask whether Corvin was restored from a backup since the last good check. If so, this is expected: "
        "the events after the backup are gone.",
        "Give a technical person this report. The page docs/routine-verification.md in the Corvin repository "
        "says how to go on.",
    ],
    NOT_CHECKED: [
        "Give a technical person this report and ask them to run the check again today.",
        "If Corvin itself is down, that comes first: statutory deadlines keep running.",
    ],
}
LIMITS = [
    "It shows that records were not changed after they were made. It cannot show that what people entered "
    "was true or complete.",
    "It cannot find something that was never recorded.",
]


def findings(outcome: Outcome) -> list[tuple[str, str]]:
    """What was checked, as questions and answers."""
    done, before = outcome.checked, outcome.previous
    assert done is not None  # only a check that ran has findings
    total = len(done.links)
    if before is None:
        since = "This was the first check from this machine, so there was nothing to compare with yet."
    else:
        since = (
            f"Yes. Event {before.seq:,}, the last one on {moment(before.checked_at)}, is still in its place. "
            f"The trail has grown by {total - before.seq:,} since."
        )
    if outcome.kept_checkpoints:
        signed = f"Yes. Checkpoints compared: {done.checkpoints:,}."
    elif done.checkpoints:
        signed = (
            "Only the newest one could be checked, and Corvin supplied it. Copies kept outside Corvin make "
            "this check stronger (VERIFIER_CHECKPOINTS)."
        )
    else:
        signed = "Not checked: there are none. Signed checkpoints make this check stronger."
    rows = [
        (
            "Has any event been changed, removed or slipped in?",
            f"No. All {total:,} events are in their place, unchanged.",
        ),
        ("Is everything from the last check still there?", since),
        ("Does the trail match the signed checkpoints?", signed),
        ("Does an outside clock confirm when events were recorded?", outside_clock(done.stamps)),
    ]
    if done.records is None:
        said = "Not checked: this Corvin is too old to include them."
    else:
        said = f"Yes. Records compared: {done.records:,}."
        if done.unrecorded:
            said += f" Not recorded in the trail, so not checked: {', '.join(done.unrecorded)}."
    rows.append(("Do incidents, decisions, drafts and approvals still say what was recorded?", said))
    if done.contents is not None:
        rows.append(
            (
                "Are the details of each event about an incident unchanged?",
                f"Yes. Events compared: {done.contents:,}.",
            )
        )
    if done.erased:
        rows.append(
            (
                "Was anything erased?",
                f"{len(done.erased):,} incident(s), through Corvin's erasure procedure. The erasure is on "
                "record; the content is gone and could not be checked.",
            )
        )
    return rows


def outside_clock(stamps: verifier.Stamps | None) -> str:
    if stamps is None:
        return "Not checked: this machine has no timestamp authority set (VERIFIER_TIMESTAMP_CA)."
    if not stamps.count or stamps.at is None:
        return "No: no checkpoint carries a timestamp, so the times rest on Corvin's own clock."
    text = (
        f"Yes. {', '.join(stamps.authorities)} confirms that every event up to {stamps.up_to:,} existed by "
        f"{moment(stamps.at)}. Timestamps checked: {stamps.count:,}."
    )
    notes = verifier.stamp_notes(stamps)
    return text + "".join(f" {note[:1].upper()}{note[1:]}." for note in notes)


STYLE = """
body { font: 16px/1.5 system-ui, sans-serif; color: #1c2430; background: #fff; margin: 2rem auto;
       max-width: 46rem; padding: 0 1rem; }
h1 { font-size: 1.6rem; margin-bottom: .5rem; } h2 { font-size: 1.15rem; margin-top: 2rem; }
.verdict { font-size: 1.25rem; font-weight: 700; padding: .75rem 1rem; border-left: .5rem solid; }
.passed { background: #e8f5ec; border-color: #1f7a3d; }
.failed { background: #fdeaea; border-color: #b3261e; }
.not-checked { background: #fff4dc; border-color: #9a6700; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: .6rem .75rem .6rem 0; }
tr { border-top: 1px solid #d5dae1; }
th { font-weight: 600; width: 45%; } .detail { overflow-wrap: anywhere; }
"""


def render_report(config: Config, outcome: Outcome, now: datetime) -> str:
    """A page that needs nothing else: no scripts, no images, prints as is.
    Everything from the export is escaped."""
    e = html.escape

    def items(tag: str, texts: list[str]) -> str:
        return f"<{tag}>" + "".join(f"<li>{e(text)}</li>" for text in texts) + f"</{tag}>"

    before = moment(outcome.previous.checked_at) if outcome.previous else "none on this machine"
    parts = [
        f'<p class="verdict {outcome.result}">{e(HEADLINES[outcome.result])}</p>',
        f"<p>{e(LEADS[outcome.result])}</p>",
        "<table>",
        f"<tr><th>Checked</th><td>{e(moment(now))}</td></tr>",
        f"<tr><th>Corvin at</th><td>{e(config.corvin_url)}</td></tr>",
        f"<tr><th>Checked from</th><td>{e(socket.gethostname())}</td></tr>",
        f"<tr><th>Last good check before this one</th><td>{e(before)}</td></tr>",
        "</table>",
    ]
    if outcome.result == PASSED:
        rows = "".join(f"<tr><th>{e(q)}</th><td>{e(a)}</td></tr>" for q, a in findings(outcome))
        parts += ["<h2>What was checked</h2>", f"<table>{rows}</table>"]
    else:
        parts += ["<h2>What went wrong</h2>", f'<p class="detail">{e(outcome.detail)}.</p>']
        if outcome.result == FAILED:
            parts.append("<p>The check stops at the first problem, so there may be more.</p>")
    parts += [
        "<h2>What to do</h2>",
        items("ol" if len(STEPS[outcome.result]) > 1 else "ul", STEPS[outcome.result]),
    ]
    parts += ["<h2>What this check cannot show</h2>", items("ul", LIMITS)]
    if outcome.checked is not None:
        last = outcome.checked.links[-1] if outcome.checked.links else None
        technical = [f"Newest event: #{last['seq']}, hash {last['hash']}."] if last else []
        if outcome.checked.checkpoints and not config.public_keys:
            technical.append(
                "The key that signed the checkpoints came from Corvin itself. Set VERIFIER_PUBLIC_KEYS to a "
                "copy kept here for a stronger check."
            )
        parts += ["<h2>For a technical reader</h2>", items("ul", technical)]
    title = f"Corvin audit trail check, {now.day} {now:%B %Y}: {outcome.result.replace('-', ' ')}"
    body = "\n".join(parts)
    return (
        f'<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>{e(title)}</title>\n'
        f"<style>{STYLE}</style>\n</head>\n"
        f"<body>\n<h1>Corvin audit trail check</h1>\n{body}\n</body>\n</html>\n"
    )


def write_report(config: Config, outcome: Outcome, now: datetime) -> Path:
    path = config.folder / f"audit-check-{now:%Y-%m-%dT%H%M%SZ}-{outcome.result}.html"
    path.write_text(render_report(config, outcome, now), encoding="utf-8")
    return path


# --- telling people --------------------------------------------------------------------


def raise_alarm(config: Config, outcome: Outcome, report: Path | None) -> None:
    """Printed for cron to mail, and sent to the webhook."""
    subject = f"Corvin audit trail check: {HEADLINES[outcome.result]}"
    text = f"{outcome.detail}."
    if report is not None:
        text += f"\nReport: {report} on {socket.gethostname()}"
    print(f"{subject}\n{text}", file=sys.stderr)
    if not config.alert_url:
        return
    try:
        # Slack reads <...> as a link or a mention, and part of the text can come from the export.
        WebhookNotifier(config.alert_url).send(subject, html.escape(text, quote=False))
    except NotificationFailed as exc:
        print(f"The alert was not delivered: {exc}", file=sys.stderr)


def main() -> int:
    try:
        config = Config.from_env(os.environ)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_CODES[NOT_CHECKED]

    now = datetime.now(UTC)
    outcome, report = run_check(config), None
    try:
        report = write_report(config, outcome, now)
        if outcome.checked is not None:
            remember(config.folder, outcome.checked.links, now)
    except OSError as exc:
        # Without its report and memory a pass is not finished.
        unsaved = f"The result could not be saved in VERIFIER_DIR: {exc}"
        outcome = (
            Outcome(FAILED, f"{outcome.detail}. {unsaved}")
            if outcome.result == FAILED
            else Outcome(NOT_CHECKED, unsaved)
        )

    if outcome.result != PASSED:
        raise_alarm(config, outcome, report)
        return EXIT_CODES[outcome.result]
    assert outcome.checked is not None
    print(f"Passed: {len(outcome.checked.links)} events checked. Report: {report}")
    if config.heartbeat_url:
        try:
            ping_heartbeat(config.heartbeat_url)
        except NotificationFailed as exc:
            print(f"The check passed, but the monitor was not told: {exc}", file=sys.stderr)
    return EXIT_CODES[PASSED]


if __name__ == "__main__":
    sys.exit(main())
