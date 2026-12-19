"""Signed checkpoints of the audit chain (Ed25519).

A checkpoint states "the chain had N events and event N's hash was H", signed
with a private key that is not stored in the database. Kept outside the
database (a file shipped to write-once storage, or a system that pulls them),
checkpoints catch what a self-consistent chain cannot show: deleting the
newest events (the chain ends before a checkpoint) and rewriting history
with every hash recomputed (the hash at a checkpoint changes).

Anyone with the public key can check a checkpoint; only the key holder can
make one. Pure functions; the service layer decides when to issue them.
scripts/verify_audit_export.py checks them with the same message layout.

Format 2 (every new checkpoint, brief item M1) names its algorithms,
`sig_alg` "ed25519" and `hash_alg` (that of the chain), and signs the RFC
8785 form of its signed fields. Format 1 checkpoints, signed over sorted-key
JSON without the algorithm names, still verify.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .hashing import HASH_ALG, HASH_ALGS, canonical_json, canonical_timestamp
from .jcs import canonicalize

CHECKPOINT_FORMAT = "corvin-audit-checkpoint/2"
CHECKPOINT_FORMAT_V1 = "corvin-audit-checkpoint/1"
SIG_ALG = "ed25519"
# The fields each format's signature covers.
SIGNED_FIELDS = ("format", "seq", "hash", "events", "issued_at", "key_id", "sig_alg", "hash_alg")
SIGNED_FIELDS_V1 = ("format", "seq", "hash", "events", "issued_at", "key_id")


class SigningKeyError(ValueError):
    """AUDIT_SIGNING_KEY is set but is not a usable Ed25519 private key."""


def load_signing_key(text: str) -> Ed25519PrivateKey:
    """AUDIT_SIGNING_KEY: the 32-byte Ed25519 private key, base64-encoded."""
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SigningKeyError("AUDIT_SIGNING_KEY is not valid base64") from exc
    if len(raw) != 32:
        raise SigningKeyError(
            "AUDIT_SIGNING_KEY must be a 32-byte Ed25519 private key, base64-encoded "
            "(make one with: python -m scripts.audit_checkpoint --generate-key)"
        )
    return Ed25519PrivateKey.from_private_bytes(raw)


def generate_signing_key() -> str:
    raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return base64.b64encode(raw).decode()


def public_key_text(key: Ed25519PrivateKey) -> str:
    """The public key, base64 of its 32 raw bytes: safe to publish."""
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def key_id(public_key: str) -> str:
    """A short name for a public key, so a checkpoint says which key signed it."""
    return hashlib.sha256(base64.b64decode(public_key)).hexdigest()[:16]


def signed_message(checkpoint: dict[str, Any]) -> bytes:
    """The bytes the signature covers: RFC 8785 for format 2, sorted-key JSON
    for format 1. KeyError or ValueError for anything else."""
    if checkpoint["format"] == CHECKPOINT_FORMAT_V1:
        return canonical_json({field: checkpoint[field] for field in SIGNED_FIELDS_V1}).encode("utf-8")
    if checkpoint["format"] != CHECKPOINT_FORMAT:
        raise ValueError(f"unknown checkpoint format {checkpoint['format']!r}")
    if checkpoint["sig_alg"] != SIG_ALG or checkpoint["hash_alg"] not in HASH_ALGS:
        raise ValueError("unknown checkpoint algorithm")
    return canonicalize({field: checkpoint[field] for field in SIGNED_FIELDS})


def sign_checkpoint(
    key: Ed25519PrivateKey, *, seq: int, hash: str, events: int, issued_at: datetime
) -> dict[str, Any]:
    checkpoint: dict[str, Any] = {
        "format": CHECKPOINT_FORMAT,
        "seq": seq,
        "hash": hash,
        "events": events,
        "issued_at": canonical_timestamp(issued_at),
        "key_id": key_id(public_key_text(key)),
        "sig_alg": SIG_ALG,
        "hash_alg": HASH_ALG,
    }
    checkpoint["signature"] = base64.b64encode(key.sign(signed_message(checkpoint))).decode()
    return checkpoint


def checkpoint_signature_valid(checkpoint: dict[str, Any], public_key: str) -> bool:
    try:
        verifier = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key))
        verifier.verify(base64.b64decode(checkpoint["signature"]), signed_message(checkpoint))
    except (InvalidSignature, KeyError, ValueError, binascii.Error):
        return False
    return True
