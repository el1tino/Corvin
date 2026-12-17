"""Issue a signed audit checkpoint and store it outside the database.

Each run checks the whole chain, signs its current end with AUDIT_SIGNING_KEY
(Ed25519), logs that in the trail, and appends the checkpoint as one JSON
line to --out (or prints it). Ship that file to write-once storage, e.g.
from cron every 15 minutes:

    */15 * * * *  cd /app && python -m scripts.audit_checkpoint --out /checkpoints/corvin.jsonl

An auditor then checks an export against it with
scripts/verify_audit_export.py --checkpoints corvin.jsonl --public-key <key>.

Make a key pair once with --generate-key. Keep the private key out of the
database and its backups; publish the public key.
"""

from __future__ import annotations

import argparse
import json
import sys

from app.audit.checkpoint import generate_signing_key, load_signing_key, public_key_text
from app.config import get_settings
from app.database import get_session_factory
from app.services.audit_log_service import CheckpointRefused, issue_checkpoint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Issue a signed audit checkpoint.")
    parser.add_argument("--out", help="append the checkpoint to this file (one JSON object per line)")
    parser.add_argument("--generate-key", action="store_true", help="print a new key pair and exit")
    args = parser.parse_args(argv)

    if args.generate_key:
        private = generate_signing_key()
        print(f"AUDIT_SIGNING_KEY={private}")
        print(f"Public key (give this to auditors): {public_key_text(load_signing_key(private))}")
        print("Set AUDIT_SIGNING_KEY in the server environment only; never store it in the database.")
        return 0

    db = get_session_factory()()
    try:
        checkpoint = issue_checkpoint(db, get_settings(), actor_label="checkpoint command")
    except CheckpointRefused as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        db.close()

    line = json.dumps(checkpoint, sort_keys=True)
    if args.out:
        with open(args.out, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        print(f"Checkpoint at event #{checkpoint['seq']} appended to {args.out}.")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
