# A sample audit trail, frozen

An export of a trail with invented content, made once and never regenerated. CI verifies it on every
change with nothing but `scripts/verify_audit_export.py`, so a change to the verifier that would stop old
trails from verifying fails.

It holds:

- events in every format Corvin has written (1, 2, 3 and 4) and the transition record between them;
- an incident with its classification, a sent draft and a second-person check;
- an incident that was erased;
- two signed and timestamped checkpoints, with a change of signing key between them;
- a signed manifest.

The keys and the timestamp authority were made for this file and are used nowhere else. The authority's
certificate expires in January 2027; stamps are checked as of the time they were made, so they stay good.

A new event format gets its own sample next to this one. This one stays as it is.

```bash
sh tests/fixtures/sample-trail/verify.sh
```
