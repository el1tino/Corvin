"""The manifest of an audit export (brief item M5): what the file must hold.

One incident's export carries the whole chain, but a chain link does not say
which incident its event is about, so an event left out of the file did not
show. The manifest states how many events the export holds, the highest
sequence number among them, and where the chain ended, and is signed with the
checkpoint key. Every event in the file is separately tied to the chain and
to its incident, so the right number of them means all of them.

The signature says "Corvin handed over this many". It stops anyone else from
taking events out unnoticed. It does not prove that Corvin itself counted
them all; the full trail and the daily check of it do that.

Pure functions, like checkpoint.py; scripts/verify_audit_export.py checks
manifests with the same message layout. `format` is part of the signed
message, so a manifest can never pass for a checkpoint or the reverse.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .checkpoint import SIG_ALG, key_id, public_key_text
from .hashing import GENESIS_HASH, HASH_ALG, HASH_ALGS, canonical_timestamp
from .jcs import canonicalize

MANIFEST_FORMAT = "corvin-export-manifest/1"
# What the export says about itself; the signer adds the rest.
CLAIM_FIELDS = ("scope", "incident_id", "events", "last_seq", "chain_seq", "chain_hash", "hash_alg")
SIGNED_FIELDS = ("format", *CLAIM_FIELDS, "issued_at", "key_id", "sig_alg")


def claims_of(export: dict[str, Any]) -> dict[str, Any]:
    """What `export` holds, counted from its contents."""
    events = export["events"]
    chain = export.get("chain", events)  # a full export's events are the chain
    end = chain[-1] if chain else {"seq": 0, "hash": GENESIS_HASH}
    return {
        "scope": export["scope"],
        "incident_id": export.get("incident_id"),
        "events": len(events),
        "last_seq": events[-1]["seq"] if events else 0,
        "chain_seq": end["seq"],
        "chain_hash": end["hash"],
        "hash_alg": HASH_ALG,
    }


def signed_message(manifest: dict[str, Any]) -> bytes:
    if manifest["format"] != MANIFEST_FORMAT:
        raise ValueError(f"unknown manifest format {manifest['format']!r}")
    if manifest["sig_alg"] != SIG_ALG or manifest["hash_alg"] not in HASH_ALGS:
        raise ValueError("unknown manifest algorithm")
    return canonicalize({field: manifest[field] for field in SIGNED_FIELDS})


def sign_manifest(key: Ed25519PrivateKey, claims: dict[str, Any], *, issued_at: datetime) -> dict[str, Any]:
    manifest = {
        "format": MANIFEST_FORMAT,
        **{field: claims[field] for field in CLAIM_FIELDS},
        "issued_at": canonical_timestamp(issued_at),
        "key_id": key_id(public_key_text(key)),
        "sig_alg": SIG_ALG,
    }
    manifest["signature"] = base64.b64encode(key.sign(signed_message(manifest))).decode()
    return manifest


def unsigned_manifest(claims: dict[str, Any], *, issued_at: datetime, why: str) -> dict[str, Any]:
    """The same statement without a signature: it shows a file that lost
    events by accident, not one that somebody edited."""
    return {
        "format": MANIFEST_FORMAT,
        **claims,
        "issued_at": canonical_timestamp(issued_at),
        "signature": None,
        "unsigned_because": why,
    }


def manifest_signature_valid(manifest: dict[str, Any], public_key: str) -> bool:
    try:
        verifier = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key))
        verifier.verify(base64.b64decode(manifest["signature"]), signed_message(manifest))
    except (InvalidSignature, KeyError, TypeError, ValueError, binascii.Error):
        return False
    return True
