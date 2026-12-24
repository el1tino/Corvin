# The audit signer and key rotation

Corvin signs checkpoints of its audit chain with an Ed25519 key. A checkpoint
stored outside the database shows later whether the newest events were
deleted or history was rewritten. The key can sit in two places:

| Where the key is | Setting | Good for |
|---|---|---|
| The app's environment | `AUDIT_SIGNING_KEY` | Demos and a first install. Whoever controls the app host holds the key too. |
| A separate signer on another host | `AUDIT_SIGNER_URL`, `AUDIT_SIGNER_TOKEN`, `AUDIT_SIGNER_PUBLIC_KEY` | Production. The app host never sees the key. |

Set one or the other, not both. Corvin refuses to start with both.

## What the signer does

`scripts/audit_signer.py` is a small service built only on Python's standard
library. Corvin sends it the end of the chain (sequence number and hash) with
a bearer token. The signer then does three things:

- It signs a checkpoint with its own clock.
- It appends the checkpoint to its own log file, a copy outside Corvin's
  database.
- It returns the checkpoint, and Corvin checks it against the pinned
  `AUDIT_SIGNER_PUBLIC_KEY` before storing it.

It answers HTTP 409 and signs nothing when:

- the chain moved back: a lower sequence number than one it already signed,
  meaning events were deleted;
- an event it already signed now has a different hash, meaning history was
  rewritten.

The signer sees only the end of the chain. Someone who controls the app and
its database can therefore rewrite history, let the trail grow by one event
and have that new end signed. What they cannot do is hide it: the signer's log
still holds the earlier checkpoints, and a rewritten chain no longer fits
them. That shows only when someone compares the two, so give the
[daily check](routine-verification.md) the signer's log
(`VERIFIER_CHECKPOINTS`).

The signer sees sequence numbers, hashes and incident IDs, never incident
content.

It also signs the manifest in each audit export: the scope, how many events the
file holds, the highest sequence number among them and where the chain ended.
The two refusals above apply here too. The signer cannot count an incident's
events itself, so a signed manifest is Corvin's statement, not the signer's
finding. Manifests are not written to the signer's log; Corvin's trail records
every export.

Update the signer host together with Corvin. A signer from before manifests
answers 404, and exports then go out with an unsigned manifest.

## Setting it up

The signer host needs a checkout of the Corvin repository and its Python
requirements, because the signer uses the same checkpoint code as the app.

1. On the signer host, make a key and a token:

   ```bash
   python -m scripts.audit_checkpoint --generate-key   # prints the private and the public key
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. Start the signer with those values. Keep them in the signer host's
   environment, not in a file in the repository.

   ```bash
   SIGNER_KEY=<private key> SIGNER_TOKEN=<token> SIGNER_LOG=/var/lib/corvin-signer/checkpoints.jsonl \
   SIGNER_HOST=0.0.0.0 SIGNER_PORT=8765 \
   SIGNER_TLS_CERT=/etc/corvin-signer/cert.pem SIGNER_TLS_KEY=/etc/corvin-signer/key.pem \
   python -m scripts.audit_signer
   ```

   It prints its key ID and public key. To listen on anything other than
   this machine it needs TLS, either its own certificate (as above) or
   `SIGNER_HOST=127.0.0.1` behind a TLS reverse proxy. It refuses to start
   otherwise, and it refuses a token shorter than 32 bytes.

3. Let only the Corvin app host reach the signer's port (firewall or
   security group). A connection that stays silent is closed after 10 seconds
   and holds up nobody else.

4. On the Corvin host, set the following and remove `AUDIT_SIGNING_KEY`:

   ```bash
   AUDIT_SIGNER_URL=https://signer.internal.example:8765
   AUDIT_SIGNER_TOKEN=<the same token>
   AUDIT_SIGNER_PUBLIC_KEY=<the public key the signer printed>
   ```

5. Restart Corvin. Open the Audit page: under *Signed checkpoints*, it should
   say *Signed by the signer at https://...*. Press *Sign and download a
   checkpoint* to try it.

6. Back up the signer's log and its key separately from Corvin's database
   backups. The log is a ready `--checkpoints` file for the verifier:

   ```bash
   python scripts/verify_audit_export.py export.json --checkpoints checkpoints.jsonl --public-key <public key>
   ```

The [daily check](routine-verification.md) runs that verifier for you, and this
host is a good place for it.

`GET /healthz` reports the last sequence number signed, and
`GET /public-key` shows the public key and key ID. Neither needs the token.

### When the signer is down

Incident work goes on. The scheduled checkpoint pass fails, logs an error,
and tries again at the next pass. A checkpoint asked for after a
confirmation, submission or closure fails the same way. The trail stays
verifiable, and the gap between checkpoints is visible in their times.
Exports still download, with a manifest that is unsigned and says so.

### Where checkpoints may be sent

The signer URL and `AUDIT_CHECKPOINT_WEBHOOK_URL` are checked when Corvin
starts and again before each send:

- **https only.** Plain http is allowed only to this machine (localhost,
  127.0.0.0/8, ::1).
- **Never to:**
  - link-local addresses, where cloud metadata services answer;
  - multicast addresses;
  - the unspecified address;
  - reserved addresses.

  This also applies to a name that resolves to one of them.
- **No credentials in the URL:** no user name or password.
- **No redirects:** a redirect is a failed delivery and is not followed.

## Rotating the key

Every checkpoint names the key that signed it (`key_id`, the first 16 hex
digits of SHA-256 of the raw public key). The first checkpoint signed with a
new key records the change in the audit trail (`previous_key_id`), and
exports list every public key in `AUDIT_PREVIOUS_PUBLIC_KEYS` as well as the
current one.

### With a separate signer

1. On the signer host, make a new key with
   `python -m scripts.audit_checkpoint --generate-key`.
2. On the Corvin host, set two values:
   - add the current `AUDIT_SIGNER_PUBLIC_KEY` to
     `AUDIT_PREVIOUS_PUBLIC_KEYS` (comma separated, keeping any already
     there);
   - set `AUDIT_SIGNER_PUBLIC_KEY` to the new public key.
3. Restart the signer with the new `SIGNER_KEY` and the same `SIGNER_LOG`,
   then restart Corvin. Between the two restarts Corvin refuses the
   signer's answers, because they are not signed by the pinned key, so do
   both in the same short window.
4. Sign a checkpoint at once from the Audit page. The trail now says *with
   a new signing key*.
5. Give auditors the new public key and tell them to keep the old one. They
   verify with both:

   ```bash
   python scripts/verify_audit_export.py export.json --checkpoints checkpoints.jsonl \
     --public-key <new public key> --public-key <old public key>
   ```

6. When that passes, destroy the old private key.

To change the token, change `SIGNER_TOKEN` and `AUDIT_SIGNER_TOKEN` together
and restart both.

### With a key in the app's environment

The same steps, without a signer:

1. Make a new key.
2. Add the old public key to `AUDIT_PREVIOUS_PUBLIC_KEYS`.
3. Set `AUDIT_SIGNING_KEY` to the new key and restart.
4. Sign a checkpoint at once.
5. Give auditors both public keys.
6. Destroy the old key.

### Moving from a key in the app's environment to a signer

There are two ways:

- **Move the key itself:** use the same key as `SIGNER_KEY`. The key ID does
  not change.
- **Start the signer with a new key:** follow the rotation steps above, with
  the old public key going into `AUDIT_PREVIOUS_PUBLIC_KEYS`.

Either way, remove `AUDIT_SIGNING_KEY` from the app host afterwards.

## What this does not cover

- **Control of everything.** Whoever controls the app, its database, the
  signer and every checkpoint store can still re-sign a changed history. Once
  an outside authority timestamps the checkpoints, they cannot date it back
  without that showing: [timestamps.md](timestamps.md).
- **The `audit.transition` record.** This record starts hash format 4 on a
  trail with older events. It is signed only by a key in the app's
  environment, not through the signer. If you upgrade an older trail, keep
  `AUDIT_SIGNING_KEY` set until the upgrade has written that record, then
  move to the signer.
