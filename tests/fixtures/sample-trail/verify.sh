#!/bin/sh
# Verify the sample trail the way an auditor would: the script, the file, the keys. Nothing of Corvin runs.
set -e
cd "$(dirname "$0")"
exec python3 ../../../scripts/verify_audit_export.py trail.json --checkpoints checkpoints.jsonl \
  --public-key "$(sed -n 1p public-keys.txt)" --public-key "$(sed -n 2p public-keys.txt)" \
  --timestamp-ca timestamp-ca.pem
