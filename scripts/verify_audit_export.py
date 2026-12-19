#!/usr/bin/env python3
"""Verify a Corvin audit export on its own, without Corvin.

Works on both exports: one incident's (Incident page, "Download
machine-verifiable JSON export") and the full trail (Audit page). Uses only
the Python standard library, except for checking signed checkpoints, which
needs the `cryptography` package.

What it checks:

1. The chain, from event 1 to the last one. For format 3 links (RFC 8785):
       hash = SHA-256(JCS({"format": "corvin-audit-link/3", "hash_alg": "sha-256",
                           "prev_hash": ..., "seq": ..., "body_hash": ...}))
   For format 2 links:
       hash = SHA-256("corvin-audit-v2|" + prev_hash + "|" + seq + "|" + body_hash)
   Format 1 links (events written before format 2) are recomputed from their
   content when the export includes it; in a single-incident export, other
   incidents' format 1 links can only be checked for linkage. Formats never
   go down along the chain.
2. Every event included in full: its body hash recomputed from its content
   and salt, and its place in the chain.
3. Signed checkpoints (--checkpoints, plus the one inside the export): each
   signature, and that the chain still reaches the checkpoint with the same
   hash there. A chain that ends before a checkpoint means the newest events
   were deleted; a different hash means history was rewritten.

4. The records behind the decisions (exports from format 4 on): the export
   carries each incident, classification run, draft and second-person check
   as the database held it, and each incident's hash key. Every field is
   hashed again,
       HMAC-SHA-256(key, JCS({"format": "corvin-record/1", "type": ...,
                              "id": ..., "field": ..., "value": ...}))
   and compared with the record's newest `records.committed` event. A
   difference, a record the trail never saw, or a committed record that is
   missing names the record and the field.

What it cannot check: that a single-incident export includes every event of
that incident. The chain shows how many events exist, not which incident
each belongs to.

Usage:
    python verify_audit_export.py EXPORT.json [--checkpoints FILE.jsonl] [--public-key BASE64]

Exit code 0: verified. 1: a check failed (the first problem is printed).
2: the files could not be read.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import sys
from datetime import UTC, datetime

GENESIS_HASH = "0" * 64
LINK_PREFIX = "corvin-audit-v2"
EXPORT_FORMATS = ("corvin-audit-export/2", "corvin-audit-export/3", "corvin-audit-export/4")
RECORD_FORMAT = "corvin-record/1"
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


def canonical_timestamp(value: str) -> str:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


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


def link_hash_v3(link: dict) -> str:
    return sha256(
        jcs(
            {
                "format": "corvin-audit-link/3",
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
        if version in (1, 2, 3):
            if version < newest:
                raise Failure(f"event #{seq} uses hash format {version} after a format {newest} event", seq)
            newest = version
        if version == 3:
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
        body_hash = {2: body_hash_v2, 3: body_hash_v3}.get(link["hash_version"])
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


def check_records(export: dict, events: list[dict]) -> int:
    """Recompute every record's field hashes and compare them with its newest
    commitment in the trail; return how many records were checked."""
    latest = {}
    for event in events:
        if event["event_type"] == "records.committed":
            for entry in (event.get("payload") or {}).get("records", []):
                latest[(entry["type"], entry["id"])] = (event["seq"], entry, event["incident_id"])
    rows = {(r["type"], r["id"]): r["fields"] for r in export["records"]}
    keys = {incident: bytes.fromhex(key) for incident, key in export["record_keys"].items()}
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
            raise Failure(f"{what}: {', '.join(differ)} differ from what event #{seq} committed", seq)
    for (name, record_id), (seq, entry, _) in latest.items():
        if (name, record_id) not in rows and not entry.get("deleted"):
            raise Failure(
                f"{RECORD_LABELS.get(name, name)} {record_id}, committed by event #{seq}, is missing: "
                "it was deleted outside Corvin",
                seq,
            )
    return len(rows)


def load_public_key(text: str):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise Failure(
            "checking checkpoint signatures needs the cryptography package (pip install cryptography)"
        ) from exc
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(text))
    except ValueError as exc:
        raise Failure("the public key is not a base64 Ed25519 public key") from exc


def check_checkpoint(checkpoint: dict, links: list[dict], public_key) -> None:
    from cryptography.exceptions import InvalidSignature

    fields = CHECKPOINT_SIGNED_FIELDS.get(checkpoint.get("format"))
    if fields is None:
        raise Failure(f"a checkpoint has an unknown format {checkpoint.get('format')!r}")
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


def read_checkpoints(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def verify(export: dict, checkpoints: list[dict], public_key_text: str | None) -> str:
    if export.get("format") not in EXPORT_FORMATS:
        raise Failure(f"not a Corvin audit export (format {export.get('format')!r})")
    events = export["events"]
    incident_id = export.get("incident_id") if export.get("scope") == "incident" else None
    links = chain_of(export)
    linkage_only = check_chain(links, {e["seq"]: e for e in events})
    check_events(events, links, incident_id)
    records = check_records(export, events) if export["format"] == "corvin-audit-export/4" else None

    if export.get("checkpoint"):
        checkpoints = [export["checkpoint"], *checkpoints]
    # The export's own checkpoint is usually in the stored file too: count each once.
    checkpoints = list({json.dumps(cp, sort_keys=True): cp for cp in checkpoints}.values())
    notes = []
    if checkpoints:
        key_text = public_key_text or export.get("public_key")
        if not key_text:
            raise Failure("checkpoints need a public key: pass --public-key")
        if not public_key_text:
            notes.append(
                "the public key was taken from the export itself; pass --public-key with a copy you "
                "hold separately for a stronger check"
            )
        public_key = load_public_key(key_text)
        for checkpoint in checkpoints:
            check_checkpoint(checkpoint, links, public_key)
    else:
        notes.append(
            "no checkpoints were checked; without them, deleting the newest events cannot be detected"
        )

    scope = f"incident {incident_id}" if incident_id else "the full trail"
    summary = (
        f"PASS: chain of {len(links)} events verified; {len(events)} event(s) of {scope} checked in full; "
        f"{len(checkpoints)} checkpoint(s) verified."
    )
    if records is not None:
        summary += f" {records} record(s) match what the trail committed."
    if linkage_only:
        summary += f" {linkage_only} older (format 1) event(s) of other incidents checked by linkage only."
    return "\n".join([summary, *(f"Note: {note}." for note in notes)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Corvin audit export on its own.")
    parser.add_argument("export", help="the JSON file downloaded from Corvin")
    parser.add_argument("--checkpoints", help="a file of signed checkpoints, one JSON object per line")
    parser.add_argument("--public-key", help="the Ed25519 public key (base64) that signs checkpoints")
    args = parser.parse_args(argv)

    try:
        with open(args.export, encoding="utf-8") as handle:
            export = json.load(handle)
        checkpoints = read_checkpoints(args.checkpoints) if args.checkpoints else []
    except (OSError, ValueError) as exc:
        print(f"ERROR: could not read the files: {exc}", file=sys.stderr)
        return 2

    try:
        print(verify(export, checkpoints, args.public_key))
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
