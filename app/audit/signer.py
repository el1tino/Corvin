"""Who signs audit checkpoints (brief item M2) and export manifests (M5).

Either a key in this app's environment (AUDIT_SIGNING_KEY), or a separate
signer service on another host (AUDIT_SIGNER_URL, scripts/audit_signer.py)
that holds the key, keeps its own log of what it signed and refuses to sign
a chain that moved back or whose signed history changed. The app pins the
signer's public key (AUDIT_SIGNER_PUBLIC_KEY) and checks every answer
against it, so a swapped signer is noticed.

AUDIT_PREVIOUS_PUBLIC_KEYS lists the public keys used before a rotation,
newest first, so exports carry every key their checkpoints need.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..config import Settings
from .checkpoint import checkpoint_signature_valid, key_id, load_signing_key, public_key_text, sign_checkpoint
from .delivery import DeliveryError, DestinationError, check_url, post_json
from .hashing import HASH_ALG
from .manifest import manifest_signature_valid, sign_manifest


class SignerConfigError(ValueError):
    """The signing settings cannot work; raised at startup."""


class SignerError(Exception):
    """Nothing was signed: the signer refused, could not be reached, or gave
    an answer that does not check out."""


class Signer(Protocol):
    @property
    def public_key(self) -> str: ...

    @property
    def description(self) -> str: ...

    def sign(self, *, seq: int, hash: str, events: int) -> dict[str, Any]: ...

    def sign_manifest(self, claims: dict[str, Any]) -> dict[str, Any]: ...


@dataclass
class LocalSigner:
    key: Ed25519PrivateKey
    description: str = "a key in this app's environment (AUDIT_SIGNING_KEY)"

    @property
    def public_key(self) -> str:
        return public_key_text(self.key)

    def sign(self, *, seq: int, hash: str, events: int) -> dict[str, Any]:
        return sign_checkpoint(self.key, seq=seq, hash=hash, events=events, issued_at=datetime.now(UTC))

    def sign_manifest(self, claims: dict[str, Any]) -> dict[str, Any]:
        return sign_manifest(self.key, claims, issued_at=datetime.now(UTC))


@dataclass
class RemoteSigner:
    url: str
    token: str
    public_key: str
    timeout: float = 10.0

    @property
    def description(self) -> str:
        return f"the signer at {self.url}"

    def sign(self, *, seq: int, hash: str, events: int) -> dict[str, Any]:
        asked = {"seq": seq, "hash": hash, "events": events, "hash_alg": HASH_ALG}
        return self._ask("/sign", asked, checkpoint_signature_valid)

    def sign_manifest(self, claims: dict[str, Any]) -> dict[str, Any]:
        return self._ask("/sign-manifest", claims, manifest_signature_valid)

    def _ask(
        self, path: str, asked: dict[str, Any], valid: Callable[[dict[str, Any], str], bool]
    ) -> dict[str, Any]:
        """The signer's answer, once it says what was asked and carries the
        pinned key's signature."""
        try:
            status, body = post_json(
                f"{self.url.rstrip('/')}{path}",
                asked,
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=self.timeout,
            )
        except DeliveryError as exc:
            raise SignerError(f"the signer {exc}") from exc
        try:
            answer = json.loads(body)
        except ValueError:
            raise SignerError(f"the signer answered HTTP {status} with something other than JSON") from None
        if status != 200:
            detail = answer.get("error", "") if isinstance(answer, dict) else ""
            raise SignerError(f"the signer refused (HTTP {status}): {detail}")
        if not isinstance(answer, dict) or any(answer.get(name) != value for name, value in asked.items()):
            raise SignerError("the signer signed something other than what was asked")
        if answer.get("key_id") != key_id(self.public_key) or not valid(answer, self.public_key):
            raise SignerError("the signer's answer is not signed by the pinned key (AUDIT_SIGNER_PUBLIC_KEY)")
        return answer


def _public_key(text: str, name: str) -> str:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32:
        raise SignerConfigError(f"{name} must hold Ed25519 public keys, base64-encoded (32 bytes each)")
    return text.strip()


def previous_public_keys(settings: Settings) -> list[str]:
    return [
        _public_key(text, "AUDIT_PREVIOUS_PUBLIC_KEYS")
        for text in settings.audit_previous_public_keys.split(",")
        if text.strip()
    ]


def signer_for(settings: Settings) -> Signer | None:
    """The configured signer, or None when checkpoints are off. Raises
    SignerConfigError (or SigningKeyError for a bad local key)."""
    previous_public_keys(settings)
    if settings.audit_signer_url and settings.audit_signing_key:
        raise SignerConfigError("set AUDIT_SIGNING_KEY or AUDIT_SIGNER_URL, not both")
    if settings.audit_signing_key:
        return LocalSigner(load_signing_key(settings.audit_signing_key))
    if not settings.audit_signer_url:
        return None
    try:
        url = check_url(settings.audit_signer_url, "AUDIT_SIGNER_URL")
    except DestinationError as exc:
        raise SignerConfigError(str(exc)) from exc
    if not settings.audit_signer_token:
        raise SignerConfigError("AUDIT_SIGNER_URL is set but AUDIT_SIGNER_TOKEN is not")
    if not settings.audit_signer_public_key:
        raise SignerConfigError(
            "AUDIT_SIGNER_URL is set but AUDIT_SIGNER_PUBLIC_KEY is not (the signer prints it when it starts)"
        )
    public = _public_key(settings.audit_signer_public_key, "AUDIT_SIGNER_PUBLIC_KEY")
    return RemoteSigner(url, settings.audit_signer_token, public)


def public_keys(settings: Settings) -> list[str]:
    """The current public key, then the earlier ones, for exports."""
    signer = signer_for(settings)
    current = [signer.public_key] if signer else []
    return current + [key for key in previous_public_keys(settings) if key not in current]
