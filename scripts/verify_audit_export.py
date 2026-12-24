#!/usr/bin/env python3
"""Verify a Corvin audit export on its own, without Corvin.

Works on both exports: one incident's (Incident page, "Download
machine-verifiable JSON export") and the full trail (Audit page). Uses only
the Python standard library, except for checking signatures (checkpoints and
the manifest), which needs the `cryptography` package, and timestamps, which
need `tsp-client`.

What it checks:

1. The chain, from event 1 to the last one. For format 3 and 4 links (RFC 8785):
       hash = SHA-256(JCS({"format": "corvin-audit-link/3", "hash_alg": "sha-256",
                           "prev_hash": ..., "seq": ..., "body_hash": ...}))
   ("corvin-audit-link/4" for format 4).
   For format 2 links:
       hash = SHA-256("corvin-audit-v2|" + prev_hash + "|" + seq + "|" + body_hash)
   Format 1 links (events written before format 2) are recomputed from their
   content when the export includes it; in a single-incident export, other
   incidents' format 1 links can only be checked for linkage. Formats never
   go down along the chain.
2. Every event included in full: its body hash recomputed from its content
   and salt, and its place in the chain. The first format 4 event after
   older ones must be the transition record that names the last of them;
   when the export includes it, its fields and its signature (if signed,
   and the cryptography package is installed) are checked.
3. Signed checkpoints (--checkpoints, plus the one inside the export): each
   signature, and that the chain still reaches the checkpoint with the same
   hash there. A chain that ends before a checkpoint means the newest events
   were deleted; a different hash means history was rewritten. Each
   checkpoint names its key (key_id, the first 16 hex digits of SHA-256 of
   the raw public key); after a key rotation, pass --public-key once per
   key and each checkpoint is checked with the key it names.

4. The records behind the decisions (exports from format 4 on): the export
   carries each incident, classification run, draft and second-person check
   as the database held it, and each incident's hash key. Every field is
   hashed again,
       HMAC-SHA-256(key, JCS({"format": "corvin-record/1", "type": ...,
                              "id": ..., "field": ..., "value": ...}))
   and compared with the record's newest `records.committed` event. A
   difference, a record the trail never saw, or a committed record that is
   missing names the record and the field.

5. The content kept out of the chain (exports from format 5 on): a format
   4 event about an incident stores no summary or payload, only
       content_mac = HMAC-SHA-256(incident hash key, JCS({"format": "corvin-audit-content/1",
                     "seq": ..., "incident_id": ..., "summary": ..., "payload": ...}))
   The export carries the content of each such event; it is hashed again
   with the incident's key and compared. An incident the trail records as
   erased has no key and no content left: its records and content are
   skipped, and its erasure record is shown.

6. Completeness (exports from format 6 on): the manifest states the scope,
   how many events the export holds, the highest sequence number among them,
   and where the chain ended, signed with the checkpoint key:
       Ed25519(key, JCS({"format": "corvin-export-manifest/1", "scope": ...,
                         "incident_id": ..., "events": ..., "last_seq": ...,
                         "chain_seq": ..., "chain_hash": ..., "hash_alg": ...,
                         "issued_at": ..., "key_id": ..., "sig_alg": ...}))
   Every event is checked to be in the chain, about that incident and listed
   once, so when their number is right, none was left out of the file.

7. The timeline of an incident's export, the part people read, says what
   the events say: nothing changed, missing or added.

8. Timestamps (--timestamp-ca): a checkpoint may carry the stamp of an
   outside timestamp authority (RFC 3161), a token over
       SHA-256(JCS(the checkpoint's signed fields and its signature))
   Each stamp must be for that checkpoint, lead to the certificate given,
   and agree within 5 minutes with the time the checkpoint says it was
   signed. The chain must have the checkpoint's hash there. That shows since
   when the events exist without trusting Corvin's clock or key; events first
   stamped more than a day after the time they carry are named. Whether the
   authority's certificate was revoked is not checked.

The file's own format line says which of these apply, and nothing signs that
line. So a file that calls itself older than what it holds fails: records
committed in the trail need format 4 or newer, format 4 events format 5, and a
manifest format 6. A record field the trail never recorded (a column added to
Corvin later, or by hand to the file) is named as not checked.

What it cannot check: that Corvin itself counted right. A signed manifest is
Corvin's statement of what it handed over; the full trail, checked by
scripts/daily_verify.py, is what shows an event Corvin kept back. An export
without a signed manifest passes with a note saying so.

Usage:
    python verify_audit_export.py EXPORT.json [--checkpoints FILE.jsonl] [--public-key BASE64 ...]
                                  [--timestamp-ca FILE.pem]

Exit code 0: verified. 1: a check failed (the first problem is printed).
2: the files could not be read.
"""

from __future__ import annotations

import argparse
import base64
import bisect
import hashlib
import hmac
import json
import math
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

GENESIS_HASH = "0" * 64
LINK_PREFIX = "corvin-audit-v2"
EXPORT_FORMATS = (
    "corvin-audit-export/2",
    "corvin-audit-export/3",
    "corvin-audit-export/4",
    "corvin-audit-export/5",
    "corvin-audit-export/6",
    "corvin-audit-export/7",
)
MANIFEST_FORMAT = "corvin-export-manifest/1"
MANIFEST_SIGNED_FIELDS = (
    "format",
    "scope",
    "incident_id",
    "events",
    "last_seq",
    "chain_seq",
    "chain_hash",
    "hash_alg",
    "issued_at",
    "key_id",
    "sig_alg",
)
CONTENT_FORMAT = "corvin-audit-content/1"
TRANSITION_FORMAT = "corvin-audit-transition/1"
TRANSITION_SIGNED_FIELDS = ("format", "from_format", "to_format", "previous_seq", "previous_hash")
RECORD_FORMAT = "corvin-record/1"
COMMIT_EVENT = "records.committed"
# What Corvin shows in place of an erased event's summary.
ERASED_SUMMARY = "(erased with the incident)"
RECORD_LABELS = {
    "incident": "incident",
    "classification_run": "classification run",
    "draft": "draft",
    "approval": "second-person check",
}
HASH_ALGS = ("sha-256",)
CHECKPOINT_SIGNED_FIELDS = {
    "corvin-audit-checkpoint/1": ("format", "seq", "hash", "events", "issued_at", "key_id"),
    "corvin-audit-checkpoint/2": (
        "format",
        "seq",
        "hash",
        "events",
        "issued_at",
        "key_id",
        "sig_alg",
        "hash_alg",
    ),
}
STAMP_FORMAT = "corvin-checkpoint-timestamp/1"
# How far a stamp may be from the time its checkpoint says it was signed.
STAMP_TOLERANCE = timedelta(minutes=5)
# An event first stamped longer than this after the time it carries is named.
LATE_STAMP = timedelta(days=1)
MAX_SAFE_INTEGER = 2**53 - 1


class Failure(Exception):
    def __init__(self, message: str, seq: int | None = None) -> None:
        super().__init__(message)
        self.seq = seq


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(data: dict) -> str:
    """Formats 1 and 2, and checkpoint format 1."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def jcs(value) -> str:
    """RFC 8785 canonical JSON (format 3 and checkpoint format 2): keys
    sorted by UTF-16 code units, strings as UTF-8, numbers as ECMAScript
    writes them."""
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, str):
        value.encode("utf-8")  # a lone surrogate raises
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(f"{value} is beyond 2**53 - 1")
        return str(value)
    if isinstance(value, float):
        return jcs_number(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{jcs(k)}:{jcs(value[k])}" for k in keys) + "}"
    raise TypeError(f"{type(value).__name__} is not a JSON value")


def whole_number(digits: str) -> int | float:
    """An integer beyond 2**53 - 1 in an export is a double some program
    wrote without its exponent; Corvin records no such integer."""
    value = int(digits)
    return value if abs(value) <= MAX_SAFE_INTEGER else float(value)


def jcs_number(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"{value} cannot be written")
    if value == 0:
        return "0"
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    n = len(whole) + int(exponent or 0) - (len(whole + fraction) - len(digits))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        text = digits[0] + (f".{digits[1:]}" if k > 1 else "") + f"e{n - 1:+d}"
    return ("-" if value < 0 else "") + text


def moment_of(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def canonical_timestamp(value: str) -> str:
    return moment_of(value).isoformat()


def body_hash_v2(event: dict) -> str:
    return sha256(
        canonical_json(
            {
                "version": 2,
                "seq": event["seq"],
                "event_type": event["event_type"],
                "created_at": canonical_timestamp(event["created_at"]),
                "incident_id": event["incident_id"],
                "actor_id": event["actor_id"],
                "actor_label": event["actor_label"],
                "summary": event["summary"],
                "payload": event["payload"],
                "salt": event["salt"],
            }
        )
    )


def body_hash_v3(event: dict) -> str:
    return sha256(
        jcs(
            {
                "format": "corvin-audit/3",
                "hash_alg": event["hash_alg"],
                "seq": event["seq"],
                "event_type": event["event_type"],
                "created_at": canonical_timestamp(event["created_at"]),
                "incident_id": event["incident_id"],
                "actor_id": event["actor_id"],
                "actor_label": event["actor_label"],
                "summary": event["summary"],
                "payload": event["payload"],
                "salt": event["salt"],
            }
        )
    )


def body_hash_v4(event: dict) -> str:
    return sha256(
        jcs(
            {
                "format": "corvin-audit/4",
                "hash_alg": event["hash_alg"],
                "seq": event["seq"],
                "event_type": event["event_type"],
                "created_at": canonical_timestamp(event["created_at"]),
                "incident_id": event["incident_id"],
                "actor_id": event["actor_id"],
                "actor_label": event["actor_label"],
                "summary": event["summary"],
                "payload": event["payload"],
                "content_mac": event["content_mac"],
                "salt": event["salt"],
            }
        )
    )


def link_hash_v3(link: dict) -> str:
    return sha256(
        jcs(
            {
                "format": f"corvin-audit-link/{link['hash_version']}",
                "hash_alg": link["hash_alg"],
                "prev_hash": link["prev_hash"],
                "seq": link["seq"],
                "body_hash": link["body_hash"],
            }
        )
    )


def hash_v1(event: dict, prev_hash: str) -> str:
    return sha256(
        canonical_json(
            {
                "prev_hash": prev_hash,
                "event_type": event["event_type"],
                "created_at": canonical_timestamp(event["created_at"]),
                "incident_id": event["incident_id"],
                "actor_id": event["actor_id"],
                "summary": event["summary"],
                "payload": event["payload"],
            }
        )
    )


def link_hash_v2(prev_hash: str, seq: int, body_hash: str) -> str:
    return sha256(f"{LINK_PREFIX}|{prev_hash}|{seq}|{body_hash}")


def chain_of(export: dict) -> list[dict]:
    """The links: given in a single-incident export, derived from the events
    in a full one."""
    if export.get("chain") is not None:
        return export["chain"]
    keys = ("seq", "hash_version", "hash_alg", "prev_hash", "body_hash", "hash")
    return [{key: event.get(key) for key in keys} for event in export["events"]]


def check_chain(links: list[dict], events_by_seq: dict[int, dict]) -> int:
    """Walk the chain from event 1. Returns how many format 1 links could
    only be checked for linkage."""
    expected_prev, linkage_only, newest = GENESIS_HASH, 0, 1
    for position, link in enumerate(links, start=1):
        seq = link["seq"]
        if seq != position:
            raise Failure(
                f"the chain has event #{seq} where #{position} was expected: events are missing", seq
            )
        if link["prev_hash"] != expected_prev:
            raise Failure(f"event #{seq} does not link to the event before it", seq)
        version = link.get("hash_version", 1)
        if version in (1, 2, 3, 4):
            if version < newest:
                raise Failure(f"event #{seq} uses hash format {version} after a format {newest} event", seq)
            if version >= 4 > newest and seq > 1:
                check_transition(events_by_seq.get(seq), seq, links[seq - 2], newest)
            newest = version
        if version in (3, 4):
            if link.get("hash_alg") not in HASH_ALGS:
                raise Failure(f"event #{seq} names an unknown hash algorithm {link.get('hash_alg')!r}", seq)
            if link_hash_v3(link) != link["hash"]:
                raise Failure(f"the chain link of event #{seq} does not match its hash", seq)
        elif version == 2:
            if link_hash_v2(link["prev_hash"], seq, link["body_hash"] or "") != link["hash"]:
                raise Failure(f"the chain link of event #{seq} does not match its hash", seq)
        elif version == 1:
            event = events_by_seq.get(seq)
            if event is None:
                linkage_only += 1
            elif hash_v1(event, link["prev_hash"]) != link["hash"]:
                raise Failure(f"event #{seq} was changed after it was logged (format 1 hash differs)", seq)
        else:
            raise Failure(f"event #{seq} has an unknown hash format {version!r}", seq)
        expected_prev = link["hash"]
    return linkage_only


def check_transition(event: dict | None, seq: int, previous: dict, previous_version: int) -> None:
    """The first format 4 event after older ones is the transition record.
    A single-incident export does not include it (it belongs to no
    incident): its link was checked, and that is all."""
    if event is None:
        return
    if event["event_type"] != "audit.transition":
        raise Failure(f"event #{seq} starts format 4 without a transition record", seq)
    t = event.get("payload") or {}
    expected = {
        "format": TRANSITION_FORMAT,
        "from_format": previous_version,
        "to_format": 4,
        "previous_seq": previous["seq"],
        "previous_hash": previous["hash"],
    }
    if any(t.get(k) != v for k, v in expected.items()):
        raise Failure(f"the transition record #{seq} does not describe the events before it", seq)
    if "signature" not in t:
        return
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return  # signatures need the cryptography package; the summary says what was checked
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(t["public_key"]))
        key.verify(
            base64.b64decode(t["signature"]), jcs({f: t[f] for f in TRANSITION_SIGNED_FIELDS}).encode()
        )
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise Failure(f"the transition record #{seq} has an invalid signature", seq) from exc


def check_events(events: list[dict], links: list[dict], incident_id: str | None) -> None:
    previous = 0
    for event in events:
        seq = event["seq"]
        if seq <= previous:
            raise Failure(f"event #{seq} is listed out of order or twice", seq)
        previous = seq
        if not 1 <= seq <= len(links):
            raise Failure(f"event #{seq} is not in the chain", seq)
        link = links[seq - 1]
        for key in ("hash_version", "hash_alg", "prev_hash", "hash"):
            if event.get(key) != link.get(key):
                raise Failure(f"event #{seq} does not match its chain link ({key})", seq)
        if incident_id is not None and event["incident_id"] != incident_id:
            raise Failure(f"event #{seq} belongs to another incident", seq)
        body_hash = {2: body_hash_v2, 3: body_hash_v3, 4: body_hash_v4}.get(link["hash_version"])
        try:
            changed = body_hash is not None and body_hash(event) != link["body_hash"]
        except (TypeError, ValueError):
            changed = True
        if changed:
            raise Failure(
                f"event #{seq} was changed after it was logged (its content no longer matches)", seq
            )


def record_mac(key: bytes, record_type: str, record_id: str, field: str, value) -> str:
    message = jcs(
        {"format": RECORD_FORMAT, "type": record_type, "id": record_id, "field": field, "value": value}
    )
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def erased_incidents(events: list[dict]) -> dict[str, int]:
    """Incident id -> the event recording its erasure."""
    return {e["incident_id"]: e["seq"] for e in events if e["event_type"] == "incident.erased"}


def content_mac(key: bytes, seq: int, incident_id: str, content: dict) -> str:
    message = jcs(
        {
            "format": CONTENT_FORMAT,
            "seq": seq,
            "incident_id": incident_id,
            "summary": content["summary"],
            "payload": content["payload"],
        }
    )
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def check_content(export: dict, events: list[dict]) -> int:
    """Hash the content of every format 4 incident event again and compare it
    with the keyed hash in the chain; return how many were checked."""
    keys = {incident: bytes.fromhex(key) for incident, key in export["record_keys"].items()}
    erased = erased_incidents(events)
    checked = 0
    for event in events:
        mac, seq, incident = event.get("content_mac"), event["seq"], event["incident_id"]
        if mac is None:
            continue
        if incident in erased:
            if event.get("content") is not None:
                raise Failure(f"event #{seq} has content, but it was erased with its incident", seq)
            continue
        if event.get("content") is None:
            raise Failure(f"the content of event #{seq} is not in the export: it cannot be read", seq)
        if incident not in keys:
            raise Failure(f"the export has no hash key for incident {incident}", seq)
        if not hmac.compare_digest(content_mac(keys[incident], seq, incident, event["content"]), mac):
            raise Failure(f"the content of event #{seq} differs from what the chain committed", seq)
        checked += 1
    return checked


def check_timeline(export: dict, events: list[dict]) -> None:
    """The timeline is what people read, and no hash covers it: work it out
    again from the events, whose hashes and content are checked by now."""
    expected = {}
    for event in events:
        if event["event_type"] == COMMIT_EVENT:  # keyed hashes, not for people
            continue
        summary = event["summary"]
        if event.get("content_mac") is not None:
            summary = event["content"]["summary"] if event.get("content") else ERASED_SUMMARY
        expected[event["seq"]] = {
            "seq": event["seq"],
            "timestamp": event["created_at"],
            "actor": event["actor_label"],
            "event_type": event["event_type"],
            "summary": summary,
        }
    timeline = export["timeline"]
    for entry in timeline:
        if entry != expected.get(entry["seq"]):
            raise Failure(f"the timeline's entry for event #{entry['seq']} is not what the event says")
    if [entry["seq"] for entry in timeline] != list(expected):
        raise Failure("the timeline does not list every event once, in order")


def check_format(export: dict, links: list[dict], events: list[dict]) -> int:
    """The export's format number, which decides the checks that follow. A
    Corvin that wrote a newer kind of event also wrote a newer export, so a
    file that calls itself older than that was edited to skip checks."""
    version = EXPORT_FORMATS.index(export["format"]) + 2
    needs = [
        (6, "a manifest", export.get("manifest") is not None),
        (5, "events", any(link.get("hash_version") == 4 for link in links)),
        (4, "events", any(event["event_type"] == COMMIT_EVENT for event in events)),
    ]
    for least, what, found in needs:
        if found and version < least:
            raise Failure(
                f"the file calls itself format {version}, but holds {what} that only format {least} or newer "
                "can have: the format was changed, which would skip checks"
            )
    return version


def check_records(export: dict, events: list[dict]) -> tuple[int, list[str]]:
    """Recompute every record's field hashes and compare them with its newest
    commitment in the trail; return how many records were checked, and the
    fields the trail never recorded. Records of an erased incident are
    skipped: erasing it changed them and destroyed their key."""
    erased = erased_incidents(events)
    latest = {}
    for event in events:
        if event["event_type"] == COMMIT_EVENT and event["incident_id"] not in erased:
            for entry in (event.get("payload") or {}).get("records", []):
                latest[(entry["type"], entry["id"])] = (event["seq"], entry, event["incident_id"])
    rows = {(r["type"], r["id"]): r["fields"] for r in export["records"] if r["incident_id"] not in erased}
    keys = {incident: bytes.fromhex(key) for incident, key in export["record_keys"].items()}
    unrecorded = set()
    for (name, record_id), values in rows.items():
        what = f"{RECORD_LABELS.get(name, name)} {record_id}"
        if (name, record_id) not in latest:
            raise Failure(f"{what} is not in the audit trail: it was written outside Corvin")
        seq, entry, incident = latest[(name, record_id)]
        if entry.get("deleted"):
            raise Failure(f"{what} exists, but event #{seq} recorded it as deleted", seq)
        if incident not in keys:
            raise Failure(f"{what}: the export has no hash key for incident {incident}", seq)
        differ = [
            field
            for field, mac in entry["fields"].items()
            if field not in values
            or not hmac.compare_digest(record_mac(keys[incident], name, record_id, field, values[field]), mac)
        ]
        if differ:
            verb = "differs" if len(differ) == 1 else "differ"
            raise Failure(f"{what}: {', '.join(differ)} {verb} from what event #{seq} committed", seq)
        unrecorded |= {
            f"{RECORD_LABELS.get(name, name)} {field}" for field in values.keys() - entry["fields"].keys()
        }
    for (name, record_id), (seq, entry, _) in latest.items():
        if (name, record_id) not in rows and not entry.get("deleted"):
            raise Failure(
                f"{RECORD_LABELS.get(name, name)} {record_id}, committed by event #{seq}, is missing: "
                "it was deleted outside Corvin",
                seq,
            )
    return len(rows), sorted(unrecorded)


def load_public_key(text: str):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise Failure(
            "checking signatures needs the cryptography package (pip install cryptography)"
        ) from exc
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(text))
    except ValueError as exc:
        raise Failure("the public key is not a base64 Ed25519 public key") from exc


def key_id_of(text: str) -> str:
    return hashlib.sha256(base64.b64decode(text)).hexdigest()[:16]


def load_public_keys(texts: list[str]) -> dict:
    """Each public key by its key ID."""
    return {key_id_of(text): load_public_key(text) for text in texts}


def check_checkpoint(checkpoint: dict, links: list[dict], keys: dict) -> None:
    from cryptography.exceptions import InvalidSignature

    fields = CHECKPOINT_SIGNED_FIELDS.get(str(checkpoint.get("format")))
    if fields is None:
        raise Failure(f"a checkpoint has an unknown format {checkpoint.get('format')!r}")
    public_key = keys.get(checkpoint.get("key_id"))
    if public_key is None:
        raise Failure(
            f"the checkpoint at event #{checkpoint.get('seq')} was signed by key {checkpoint.get('key_id')}, "
            "which is not among the public keys given, so its signature cannot be checked"
        )
    if checkpoint["format"].endswith("/2") and (
        checkpoint.get("sig_alg") != "ed25519" or checkpoint.get("hash_alg") not in HASH_ALGS
    ):
        raise Failure(f"the checkpoint at event #{checkpoint.get('seq')} names an unknown algorithm")
    try:
        signed = {field: checkpoint[field] for field in fields}
        message = (jcs(signed) if checkpoint["format"].endswith("/2") else canonical_json(signed)).encode(
            "utf-8"
        )
        public_key.verify(base64.b64decode(checkpoint["signature"]), message)
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise Failure(
            f"the checkpoint at event #{checkpoint.get('seq')} has an invalid signature for this public key"
        ) from exc
    seq, when = checkpoint["seq"], checkpoint["issued_at"]
    if checkpoint["events"] != seq:
        raise Failure(f"the checkpoint at event #{seq} counts {checkpoint['events']} events")
    if seq > len(links):
        raise Failure(
            f"a checkpoint signed at {when} covers event #{seq}, but the chain ends at #{len(links)}: "
            "the newest events were deleted",
            len(links) + 1,
        )
    if seq and links[seq - 1]["hash"] != checkpoint["hash"]:
        raise Failure(
            f"event #{seq} has a different hash from the checkpoint signed at {when}: "
            "the chain was rewritten",
            seq,
        )


@dataclass
class Stamps:
    """What the timestamps say about the events in the export."""

    count: int = 0
    authorities: list[str] = field(default_factory=list)
    # Every event up to `up_to` existed by `at`.
    up_to: int = 0
    at: datetime | None = None
    late: list[int] = field(default_factory=list)  # first stamped over LATE_STAMP after their own time
    ahead: list[int] = field(default_factory=list)  # they carry a time after their stamp
    waiting: list[dict] = field(default_factory=list)  # events no stamp covers yet


def stamped_checkpoints(export: dict, checkpoints: list[dict]) -> list[dict]:
    """Every checkpoint with a stamp: the ones given, those listed for an
    incident, and those logged in a full trail. Each stamp once, in order."""
    logged = [e.get("payload") for e in export["events"] if e["event_type"] == "audit.checkpoint"]
    found = [*checkpoints, *export.get("timestamps", []), *logged]
    stamped = [cp for cp in found if isinstance(cp, dict) and cp.get("timestamp")]
    return sorted({cp["timestamp"]["token"]: cp for cp in stamped}.values(), key=lambda cp: cp["seq"])


def stamp_verifier(ca: bytes):
    try:
        from cryptography import x509
        from cryptography.x509.verification import Store
        from tsp_client import TSPVerifier
    except ImportError as exc:
        raise Failure("checking timestamps needs the tsp-client package (pip install tsp-client)") from exc
    try:
        return TSPVerifier(ca_store=Store(x509.load_pem_x509_certificates(ca)))
    except ValueError as exc:
        raise Failure("the --timestamp-ca file holds no PEM certificate") from exc


def check_stamp(checkpoint: dict, links: list[dict], verifier) -> tuple[datetime, str]:
    """When the checkpoint was stamped, and by whom."""
    from cryptography.x509.oid import NameOID
    from tsp_client import DigestMismatchError

    stamp, seq = checkpoint["timestamp"], checkpoint["seq"]
    if stamp.get("format") != STAMP_FORMAT:
        raise Failure(f"the timestamp at event #{seq} has an unknown format {stamp.get('format')!r}")
    fields = (*CHECKPOINT_SIGNED_FIELDS["corvin-audit-checkpoint/2"], "signature")
    message = jcs({name: checkpoint[name] for name in fields}).encode("utf-8")
    try:
        # The certificates are checked as of the stamp's own time, so a stamp
        # stays good after they expire.
        result = verifier.verify(
            base64.b64decode(stamp["token"]), message=message, verification_time="gen_time"
        )
    except DigestMismatchError as exc:
        raise Failure(f"the timestamp at event #{seq} is not for the checkpoint it is on") from exc
    except Exception as exc:  # a broken token raises whatever its parser raises
        raise Failure(f"the timestamp at event #{seq} does not check out: {exc}") from exc
    if not 0 <= seq <= len(links):
        raise Failure(
            f"a checkpoint timestamped at {result.gen_time:%Y-%m-%d %H:%M} UTC covers event #{seq}, but the "
            f"chain ends at #{len(links)}: the newest events were deleted",
            len(links) + 1,
        )
    if seq and links[seq - 1]["hash"] != checkpoint["hash"]:
        raise Failure(
            f"event #{seq} has a different hash from the checkpoint timestamped at "
            f"{result.gen_time:%Y-%m-%d %H:%M} UTC: the chain was rewritten",
            seq,
        )
    if abs(result.gen_time - moment_of(checkpoint["issued_at"])) > STAMP_TOLERANCE:
        raise Failure(
            f"the checkpoint at event #{seq} says it was signed at {checkpoint['issued_at']}, but the "
            f"timestamp authority's clock said {result.gen_time.isoformat()}: it was dated back or forward"
        )
    subject = result.signing_certificate.subject
    names = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    authority = str(names[0].value) if names else subject.rfc4514_string()
    if (moment_of(stamp["time"]), stamp["authority"]) != (result.gen_time, authority):
        raise Failure(f"the timestamp at event #{seq} says something else than its token")
    return result.gen_time, authority


def check_stamps(stamped: list[dict], links: list[dict], events: list[dict], ca: bytes) -> Stamps:
    """Check every stamp, then find the first one to cover each event.
    Checkpoints' own log entries are left out: on an idle system the last
    one waits for the next activity."""
    verifier, done = stamp_verifier(ca), Stamps(count=len(stamped))
    first = {}  # by event number: the earliest time of the stamps from there on
    earliest = None
    for checkpoint in reversed(stamped):
        at, authority = check_stamp(checkpoint, links, verifier)
        if earliest is None:
            done.up_to = checkpoint["seq"]
        earliest = at if earliest is None else min(earliest, at)
        first[checkpoint["seq"]] = earliest
        if authority not in done.authorities:
            done.authorities.insert(0, authority)
    done.at = first.get(done.up_to)
    covered = sorted(first)
    for event in events:
        if event["event_type"] == "audit.checkpoint":
            continue
        position = bisect.bisect_left(covered, event["seq"])
        if position == len(covered):
            done.waiting.append(event)
            continue
        wait = first[covered[position]] - moment_of(event["created_at"])
        if wait > LATE_STAMP:
            done.late.append(event["seq"])
        elif wait < -STAMP_TOLERANCE:
            done.ahead.append(event["seq"])
    return done


def span(seqs: list[int]) -> str:
    return f"#{seqs[0]}" if len(seqs) == 1 else f"{len(seqs)} events between #{seqs[0]} and #{seqs[-1]}"


def stamp_notes(stamps: Stamps) -> list[str]:
    if not stamps.count:
        return [
            "no checkpoint here carries a timestamp, so when these events were recorded rests on Corvin's "
            "own clock and key"
        ]
    notes = []
    if stamps.late:
        notes.append(
            f"first timestamped more than a day after the time they carry: {span(stamps.late)}. Either they "
            "are from before timestamps were turned on or while there were none, or they were added later "
            "with an older date; this file cannot tell which"
        )
    if stamps.ahead:
        notes.append(
            f"dated after the timestamp that shows they were already there: {span(stamps.ahead)}. Corvin's "
            "clock was wrong then"
        )
    if stamps.waiting:
        since = moment_of(stamps.waiting[0]["created_at"])
        notes.append(
            f"newer than the last timestamp, so not covered by one yet: "
            f"{span([e['seq'] for e in stamps.waiting])}, from {since:%Y-%m-%d %H:%M} UTC on"
        )
    return notes


def check_manifest(export: dict, links: list[dict], keys: dict | None) -> bool:
    """Compare the export with what its manifest says it holds. Returns
    whether the manifest is signed; `keys` is None when there are none."""
    manifest = export.get("manifest")
    if not isinstance(manifest, dict):
        raise Failure("the export has no manifest, so events may have been left out")
    if manifest.get("format") != MANIFEST_FORMAT:
        raise Failure(f"the manifest has an unknown format {manifest.get('format')!r}")
    signed = manifest.get("signature") is not None
    if signed:
        check_manifest_signature(manifest, keys or {})
    events, end = export["events"], links[-1] if links else {"seq": 0, "hash": GENESIS_HASH}
    if (manifest["scope"], manifest["incident_id"]) != (export.get("scope"), export.get("incident_id")):
        raise Failure("the manifest is that of another export")
    if manifest["events"] != len(events):
        what = "events were left out" if len(events) < manifest["events"] else "events were added"
        raise Failure(
            f"the manifest counts {manifest['events']} event(s), but the export holds {len(events)}: {what}"
        )
    if manifest["last_seq"] != (events[-1]["seq"] if events else 0):
        raise Failure(f"the manifest says the last event is #{manifest['last_seq']}, and the export's is not")
    if (manifest["chain_seq"], manifest["chain_hash"]) != (end["seq"], end["hash"]):
        raise Failure(
            f"the manifest says the chain ended at #{manifest['chain_seq']}, and the export's does not"
        )
    return signed


def check_manifest_signature(manifest: dict, keys: dict) -> None:
    from cryptography.exceptions import InvalidSignature

    public_key = keys.get(manifest.get("key_id"))
    if public_key is None:
        raise Failure(
            f"the manifest was signed by key {manifest.get('key_id')}, which is not among the public keys "
            "given, so its signature cannot be checked"
        )
    if manifest.get("sig_alg") != "ed25519" or manifest.get("hash_alg") not in HASH_ALGS:
        raise Failure("the manifest names an unknown algorithm")
    try:
        message = jcs({field: manifest[field] for field in MANIFEST_SIGNED_FIELDS}).encode("utf-8")
        public_key.verify(base64.b64decode(manifest["signature"]), message)
    except (InvalidSignature, KeyError, TypeError, ValueError) as exc:
        raise Failure("the manifest has an invalid signature: it was changed after it was signed") from exc


def read_checkpoints(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


@dataclass
class Checked:
    """What was verified, for the summary here and the report of
    scripts/daily_verify.py."""

    links: list[dict]
    scope: str
    events_in_full: int
    checkpoints: int
    records: int | None  # None: the export is older than this check
    unrecorded: list[str]  # record fields the trail never recorded, so not checked
    contents: int | None
    erased: dict[str, int]
    linkage_only: int
    complete_as_of: str | None = None  # when the signed manifest was made
    stamps: Stamps | None = None  # None: not checked, for want of --timestamp-ca
    notes: list[str] = field(default_factory=list)


def check(
    export: dict,
    checkpoints: list[dict],
    public_key_texts: list[str] | str | None,
    timestamp_ca: bytes | None = None,
) -> Checked:
    """Every check above; Failure at the first problem."""
    if export.get("format") not in EXPORT_FORMATS:
        raise Failure(f"not a Corvin audit export (format {export.get('format')!r})")
    events = export["events"]
    incident_id = export.get("incident_id") if export.get("scope") == "incident" else None
    links = chain_of(export)
    linkage_only = check_chain(links, {e["seq"]: e for e in events})
    check_events(events, links, incident_id)
    if not incident_id and len(events) != len(links):
        raise Failure(
            f"this is said to be the full trail, but it holds {len(events)} of the chain's {len(links)} "
            "events: events were left out"
        )
    version = check_format(export, links, events)

    if export.get("checkpoint"):
        checkpoints = [export["checkpoint"], *checkpoints]
    stamped = stamped_checkpoints(export, checkpoints)
    # The export's own checkpoint is usually in the stored file too: count each
    # once. A separate signer's log has them without their timestamps.
    checkpoints = [{k: v for k, v in cp.items() if k != "timestamp"} for cp in checkpoints]
    checkpoints = list({json.dumps(cp, sort_keys=True): cp for cp in checkpoints}.values())
    notes, keys = [], None
    manifest = export["manifest"] if isinstance(export.get("manifest"), dict) else {}
    if checkpoints or manifest.get("signature") is not None:
        given = [public_key_texts] if isinstance(public_key_texts, str) else list(public_key_texts or [])
        own = export.get("public_keys") or ([export["public_key"]] if export.get("public_key") else [])
        if not (given or own):
            raise Failure("checking signatures needs a public key: pass --public-key")
        if not given:
            notes.append(
                "the public key was taken from the export itself; pass --public-key with a copy you "
                "hold separately for a stronger check"
            )
        keys = load_public_keys(given or own)
        for checkpoint in checkpoints:
            check_checkpoint(checkpoint, links, keys)
    if not checkpoints:
        notes.append(
            "no checkpoints were checked; without them, deleting the newest events cannot be detected"
        )

    stamps = None
    if timestamp_ca is not None:
        stamps = check_stamps(stamped, links, events, timestamp_ca)
        notes += stamp_notes(stamps)
    elif stamped:
        notes.append(
            f"{len(stamped)} timestamp(s) by an outside authority were not checked; pass --timestamp-ca with "
            "that authority's certificate"
        )

    # After the chain, and before the records: with an event missing, the
    # first thing to say is that it is missing.
    complete_as_of = None
    if version >= 6 and check_manifest(export, links, keys):
        complete_as_of = manifest["issued_at"]
    elif incident_id and version >= 6:
        notes.append(
            f"the manifest is not signed ({manifest.get('unsigned_because') or 'no reason given'}), so an "
            "event taken out of this file on purpose may not show"
        )
    elif incident_id:  # in a full export, the chain itself shows a gap
        notes.append(
            "this export has no manifest, so an event taken out of this file may not show; Corvin writes "
            "one in every export from format 6 on"
        )
    records: int | None = None
    unrecorded: list[str] = []
    if version >= 4:
        records, unrecorded = check_records(export, events)
        if unrecorded:
            notes.append(f"not recorded in the trail, so not checked: {', '.join(unrecorded)}")
    else:
        notes.append(
            "the incidents, decisions, drafts and approvals are not in this file, so only the events were "
            "checked; Corvin includes them from format 4 on"
        )
    contents = check_content(export, events) if version >= 5 else None
    if incident_id:
        check_timeline(export, events)

    return Checked(
        links=links,
        scope=f"incident {incident_id}" if incident_id else "the full trail",
        events_in_full=len(events),
        checkpoints=len(checkpoints),
        records=records,
        unrecorded=unrecorded,
        contents=contents,
        erased=erased_incidents(events),
        linkage_only=linkage_only,
        complete_as_of=complete_as_of,
        stamps=stamps,
        notes=notes,
    )


def verify(
    export: dict,
    checkpoints: list[dict],
    public_key_texts: list[str] | str | None,
    timestamp_ca: bytes | None = None,
) -> str:
    done = check(export, checkpoints, public_key_texts, timestamp_ca)
    summary = (
        f"PASS: chain of {len(done.links)} events verified; {done.events_in_full} event(s) of {done.scope} "
        f"checked in full; {done.checkpoints} checkpoint(s) verified."
    )
    if done.complete_as_of is not None:
        summary += (
            f" The signed manifest shows that nothing was taken out of this file since Corvin made it at "
            f"{done.complete_as_of}."
        )
    if done.stamps is not None and done.stamps.count:
        summary += (
            f" {done.stamps.count} timestamp(s) by {', '.join(done.stamps.authorities)} verified: every "
            f"event up to #{done.stamps.up_to} existed by {done.stamps.at:%Y-%m-%d %H:%M:%S} UTC."
        )
    if done.records is not None:
        summary += f" {done.records} record(s) match what the trail committed."
    if done.contents is not None:
        summary += f" The content of {done.contents} event(s) matches its keyed hash."
    for incident, seq in sorted(done.erased.items(), key=lambda item: item[1]):
        summary += (
            f" Incident {incident} was erased (event #{seq}): its content and records were not checked."
        )
    if done.linkage_only:
        summary += (
            f" {done.linkage_only} older (format 1) event(s) of other incidents checked by linkage only."
        )
    return "\n".join([summary, *(f"Note: {note}." for note in done.notes)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Corvin audit export on its own.")
    parser.add_argument("export", help="the JSON file downloaded from Corvin")
    parser.add_argument("--checkpoints", help="a file of signed checkpoints, one JSON object per line")
    parser.add_argument(
        "--public-key",
        action="append",
        help="an Ed25519 public key (base64) that signs checkpoints; repeat it for each key after a rotation",
    )
    parser.add_argument(
        "--timestamp-ca",
        help="the timestamp authority's certificate (PEM), to check the timestamps on checkpoints",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.export, encoding="utf-8") as handle:
            export = json.load(handle, parse_int=whole_number)
        checkpoints = read_checkpoints(args.checkpoints) if args.checkpoints else []
        timestamp_ca = None
        if args.timestamp_ca:
            with open(args.timestamp_ca, "rb") as handle:
                timestamp_ca = handle.read()
    except (OSError, ValueError) as exc:
        print(f"ERROR: could not read the files: {exc}", file=sys.stderr)
        return 2

    try:
        print(verify(export, checkpoints, args.public_key, timestamp_ca))
    except Failure as failure:
        where = f" at event #{failure.seq}" if failure.seq is not None else ""
        print(f"FAIL{where}: {failure}")
        return 1
    except (KeyError, TypeError) as exc:
        print(f"FAIL: the export is missing data ({exc!r})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
