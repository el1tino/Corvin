"""A small signing service for Corvin's audit checkpoints (brief item M2).

Run it on a host the Corvin database host cannot reach into, so the
checkpoint key is not on the machine whose data it vouches for. Corvin
sends it the end of the chain (sequence number and hash); it signs a
checkpoint with its own clock, appends it to its own log, and returns it.

It refuses, with HTTP 409, to sign a chain that moved back (events were
deleted) or a hash that differs from one it already signed at the same
position (history was rewritten), so whoever controls the app and its
database cannot get a checkpoint for a changed past. Its log is a copy of
every checkpoint outside the database, ready for the standalone verifier:
    python scripts/verify_audit_export.py EXPORT.json --checkpoints SIGNER_LOG --public-key KEY

Settings (environment):
    SIGNER_KEY        Ed25519 private key, base64 (python -m scripts.audit_checkpoint --generate-key)
    SIGNER_TOKEN      shared secret Corvin sends as a bearer token (AUDIT_SIGNER_TOKEN), 32+ bytes
    SIGNER_LOG        file the signed checkpoints are appended to, one JSON object per line
    SIGNER_HOST       address to listen on (default 127.0.0.1)
    SIGNER_PORT       port (default 8765)
    SIGNER_TLS_CERT,  certificate and key to serve https; needed to listen on anything but this
    SIGNER_TLS_KEY    machine (or listen on 127.0.0.1 behind a TLS reverse proxy)

Endpoints: POST /sign, GET /public-key, GET /healthz. Run with
    python -m scripts.audit_signer
docs/audit-signer.md has the setup and the key rotation procedure.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import ssl
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from app.audit.checkpoint import key_id, load_signing_key, public_key_text, sign_checkpoint
from app.audit.hashing import HASH_ALG

MIN_TOKEN_BYTES = 32
MAX_BODY_BYTES = 4096
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class SignerRefusal(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class SignerState:
    """The key, the log, and the newest checkpoint signed, behind one lock so
    two requests can never both extend the log from the same point."""

    def __init__(self, key: str, log: Path) -> None:
        self.key = load_signing_key(key)
        self.public_key = public_key_text(self.key)
        self.log = log
        self.lock = threading.Lock()
        self.last = self._read_last()

    def _read_last(self) -> dict[str, Any] | None:
        if not self.log.exists():
            return None
        last = None
        with self.log.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = json.loads(line)
        return last

    def sign(self, seq: int, digest: str, events: int) -> dict[str, Any]:
        with self.lock:
            last = self.last
            if last is not None:
                if seq < last["seq"]:
                    raise SignerRefusal(
                        409,
                        f"the chain moved back from event #{last['seq']} to #{seq}: events were deleted",
                    )
                if seq == last["seq"]:
                    if digest != last["hash"]:
                        raise SignerRefusal(
                            409,
                            f"event #{seq} has a different hash from the one signed: history was rewritten",
                        )
                    return last
            checkpoint = sign_checkpoint(
                self.key, seq=seq, hash=digest, events=events, issued_at=datetime.now(UTC)
            )
            with self.log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(checkpoint, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self.last = checkpoint
            return checkpoint


def _request(body: Any) -> tuple[int, str, int]:
    if not isinstance(body, dict):
        raise SignerRefusal(400, "send a JSON object")
    seq, digest, events = body.get("seq"), body.get("hash"), body.get("events")
    for name, value in (("seq", seq), ("events", events)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise SignerRefusal(400, f"{name} must be a whole number")
    if events != seq:
        raise SignerRefusal(400, "events must equal seq")
    if not isinstance(digest, str) or not HASH_PATTERN.match(digest):
        raise SignerRefusal(400, "hash must be 64 lowercase hex digits")
    if body.get("hash_alg") != HASH_ALG:
        raise SignerRefusal(400, f"hash_alg must be {HASH_ALG}")
    return seq, digest, events


def make_handler(state: SignerState, token: str) -> type[BaseHTTPRequestHandler]:
    expected = f"Bearer {token}".encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "corvin-audit-signer"

        def _answer(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/public-key":
                self._answer(200, {"public_key": state.public_key, "key_id": key_id(state.public_key)})
            elif self.path == "/healthz":
                self._answer(200, {"ok": True, "last_seq": state.last["seq"] if state.last else None})
            else:
                self._answer(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                if self.path != "/sign":
                    raise SignerRefusal(404, "not found")
                given = (self.headers.get("Authorization") or "").encode()
                if not hmac.compare_digest(given, expected):
                    raise SignerRefusal(401, "a valid bearer token is required")
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= MAX_BODY_BYTES:
                    raise SignerRefusal(400, f"send a JSON body of at most {MAX_BODY_BYTES} bytes")
                try:
                    body = json.loads(self.rfile.read(length))
                except ValueError:
                    raise SignerRefusal(400, "the body is not JSON") from None
                self._answer(200, state.sign(*_request(body)))
            except SignerRefusal as refusal:
                self._answer(refusal.status, {"error": str(refusal)})
            except OSError as exc:
                self._answer(500, {"error": f"the signer could not write its log: {exc.strerror}"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"audit-signer: {self.address_string()} {format % args}\n")

    return Handler


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_server(
    *,
    key: str,
    token: str,
    log: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> ThreadingHTTPServer:
    """A ready server; call serve_forever(). ValueError for settings that
    cannot work."""
    if len(token.encode()) < MIN_TOKEN_BYTES:
        raise ValueError(f"SIGNER_TOKEN must be at least {MIN_TOKEN_BYTES} bytes")
    if not (tls_cert and tls_key) and not _loopback(host):
        raise ValueError(
            "plain http only on this machine: set SIGNER_TLS_CERT and SIGNER_TLS_KEY, "
            "or listen on 127.0.0.1 behind a TLS reverse proxy"
        )
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a", encoding="utf-8"):
        pass
    state = SignerState(key, log)
    server = ThreadingHTTPServer((host, port), make_handler(state, token))
    if tls_cert and tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls_cert, tls_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.public_key = state.public_key  # type: ignore[attr-defined]
    return server


def main() -> int:
    env = os.environ
    missing = [name for name in ("SIGNER_KEY", "SIGNER_TOKEN", "SIGNER_LOG") if not env.get(name)]
    if missing:
        print(f"Set {', '.join(missing)} (see the top of scripts/audit_signer.py).", file=sys.stderr)
        return 2
    try:
        server = make_server(
            key=env["SIGNER_KEY"],
            token=env["SIGNER_TOKEN"],
            log=Path(env["SIGNER_LOG"]),
            host=env.get("SIGNER_HOST", "127.0.0.1"),
            port=int(env.get("SIGNER_PORT", "8765")),
            tls_cert=env.get("SIGNER_TLS_CERT") or None,
            tls_key=env.get("SIGNER_TLS_KEY") or None,
        )
    except (ValueError, OSError) as exc:
        print(f"Refusing to start: {exc}", file=sys.stderr)
        return 2
    host, port = server.server_address[:2]
    public = server.public_key  # type: ignore[attr-defined]
    print(f"Corvin audit signer on {host}:{port}; key id {key_id(public)}", file=sys.stderr)
    print(f"Public key (AUDIT_SIGNER_PUBLIC_KEY, and for auditors): {public}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
