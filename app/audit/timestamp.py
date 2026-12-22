"""Independent time for audit checkpoints (brief item M3).

A checkpoint carries Corvin's own clock and Corvin's own signature, so
whoever holds the database, the signing key and the clock could make up a
history later, date it back and sign it again. With AUDIT_TIMESTAMP_URL set,
a timestamp authority (RFC 3161) signs the hash of each checkpoint together
with the time on its own clock. It sees only that hash.

The stamp covers the RFC 8785 form of the checkpoint's signed fields and its
signature. It is stored next to them, under `timestamp`, so the checkpoint
formats do not change:

    {"format": "corvin-checkpoint-timestamp/1",
     "time": the authority's time, "authority": who signed it,
     "token": the RFC 3161 timestamp token, base64}

`time` and `authority` repeat what the token says, for people to read.
Every stamp is checked before it is kept: it covers this checkpoint, answers
this request, leads to the pinned certificate (AUDIT_TIMESTAMP_CA_FILE), and
its time agrees with the checkpoint's. scripts/verify_audit_export.py checks
all but the second again. Neither asks whether the authority's certificate
was revoked.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import Store
from tsp_client import DigestAlgorithm, SigningSettings, TSPSigner, TSPVerifier

from ..config import Settings
from .checkpoint import SIGNED_FIELDS
from .delivery import DeliveryError, DestinationError, check_url, post
from .hashing import canonical_timestamp
from .jcs import canonicalize

STAMP_FORMAT = "corvin-checkpoint-timestamp/1"
# How far the authority's clock may be from Corvin's and from the signer's.
CLOCK_TOLERANCE = timedelta(minutes=5)
# Authorities ask automated clients to leave time between requests
# (Sectigo: 15 seconds or more).
SECONDS_BETWEEN_STAMPS = 15


class TimestampConfigError(ValueError):
    """The timestamp settings cannot work; raised at startup."""


class TimestampError(Exception):
    """No stamp: the authority did not answer, or its answer does not check out."""


class _Client(TSPSigner):
    max_clock_drift = CLOCK_TOLERANCE


def stamped_message(checkpoint: dict[str, Any]) -> bytes:
    """The bytes whose SHA-256 the authority signs."""
    return canonicalize({field: checkpoint[field] for field in (*SIGNED_FIELDS, "signature")})


@dataclass(frozen=True)
class TimestampAuthority:
    url: str
    anchors: tuple[x509.Certificate, ...]
    timeout: float = 10.0

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or self.url

    def stamp(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        """The authority's stamp on a signed checkpoint, once it checks out."""
        try:
            token, result = _Client().sign_with_result(
                stamped_message(checkpoint),
                signing_settings=SigningSettings(
                    tsp_server=self.url,
                    digest_algorithm=DigestAlgorithm.SHA256,
                    transport=self._send,
                    verifier=TSPVerifier(ca_store=Store(list(self.anchors))),
                ),
            )
        except DeliveryError as exc:
            raise TimestampError(f"{self.host} {exc}") from exc
        except Exception as exc:
            # Not only TSPClientError: a broken certificate in the answer raises
            # what the parser raises, and no answer may cost us the checkpoint.
            # Part of the text can be the authority's own, so it is cut short.
            raise TimestampError(f"the answer from {self.host} was refused: {str(exc)[:300]}") from exc
        if abs(result.gen_time - datetime.fromisoformat(checkpoint["issued_at"])) > CLOCK_TOLERANCE:
            raise TimestampError(
                f"{self.host} says it is {canonical_timestamp(result.gen_time)}, but the checkpoint says it "
                f"was signed at {checkpoint['issued_at']}: check the signer's clock"
            )
        return {
            "format": STAMP_FORMAT,
            "time": canonical_timestamp(result.gen_time),
            "authority": _name(result.signing_certificate),
            "token": base64.b64encode(token).decode(),
        }

    def _send(self, url: str, *, headers: dict[str, str], data: bytes) -> Any:
        """tsp-client's HTTP call, under the rules for all audit evidence
        (app/audit/delivery.py)."""
        status, body = post(url, data, headers=headers, timeout=self.timeout)
        if status != 200:
            raise DeliveryError(f"answered HTTP {status}")
        return SimpleNamespace(content=body, raise_for_status=lambda: None)


def _name(certificate: x509.Certificate) -> str:
    names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else certificate.subject.rfc4514_string()


def authority_for(settings: Settings) -> TimestampAuthority | None:
    """The configured authority, or None when checkpoints are not stamped."""
    if not settings.audit_timestamp_url and not settings.audit_timestamp_ca_file:
        return None
    if not settings.audit_timestamp_url:
        raise TimestampConfigError("AUDIT_TIMESTAMP_CA_FILE is set but AUDIT_TIMESTAMP_URL is not")
    if not settings.audit_timestamp_ca_file:
        raise TimestampConfigError(
            "AUDIT_TIMESTAMP_URL is set but AUDIT_TIMESTAMP_CA_FILE is not: the authority's certificate has "
            "to be known beforehand (docs/timestamps.md shows how to get it)"
        )
    try:
        url = check_url(settings.audit_timestamp_url, "AUDIT_TIMESTAMP_URL")
        anchors = x509.load_pem_x509_certificates(Path(settings.audit_timestamp_ca_file).read_bytes())
    except DestinationError as exc:
        raise TimestampConfigError(str(exc)) from exc
    except OSError as exc:
        raise TimestampConfigError(
            f"AUDIT_TIMESTAMP_CA_FILE {settings.audit_timestamp_ca_file!r} cannot be read: {exc.strerror}"
        ) from exc
    except ValueError as exc:
        raise TimestampConfigError(
            f"AUDIT_TIMESTAMP_CA_FILE {settings.audit_timestamp_ca_file!r} holds no PEM certificate"
        ) from exc
    return TimestampAuthority(url, tuple(anchors))
