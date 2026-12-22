# The daily check from another host

Corvin can verify its own audit trail, but someone who controls Corvin's host
can make it say anything. So a small script checks the trail every day from
another machine. It writes a report anyone can read, and raises the alarm when
something is wrong.

## What it does

`python -m scripts.daily_verify` collects the full trail over https and then:

1. **Checks the trail** with
   [`scripts/verify_audit_export.py`](../scripts/verify_audit_export.py): the
   chain, every event, the records behind the decisions, and the signed
   checkpoints.
2. **Compares it with the last good check.** It remembers the last event it
   saw. That event must still be there, unchanged. This shows deleted or
   rewritten history even without signed checkpoints.
3. **Checks that the trail has grown.** Corvin records every collection, so a
   trail that has not grown is an old copy.
4. **Writes a report** as one HTML file. It holds no names, no incident titles
   and no other incident content. A failed check can name an incident or
   another record by its ID. The trail itself is not stored on this machine.

| Result | Exit code | What happens |
|---|---|---|
| Passed | 0 | The monitor at `VERIFIER_HEARTBEAT_URL` is told |
| Failed | 1 | An alert goes to `VERIFIER_ALERT_WEBHOOK_URL` and to stderr, every day until it is solved |
| Not checked (Corvin unreachable, wrong token, disk full) | 2 | The same alert: a check that did not happen is not a pass |

## Setting it up

Use a machine that the Corvin host and its database cannot reach into. The
[audit signer's](audit-signer.md) host is a good choice: it already has a
checkout of the repository, the Python requirements, and its own log of signed
checkpoints.

1. Make a token:

   ```sh
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. On the Corvin host, set `AUDIT_VERIFIER_TOKEN` to it and restart Corvin.
   The token opens one address, `GET /api/audit/verifier/export`, and nothing
   else. That export holds everything in the trail, including incident details
   and the keys that hash them, so treat the token as a secret.

3. On the other machine, make a folder and a settings file that only its own
   user can read, for example `/etc/corvin-verifier.env`:

   ```sh
   VERIFIER_CORVIN_URL=https://corvin.example.eu
   VERIFIER_TOKEN=<the same token>
   VERIFIER_DIR=/var/lib/corvin-verifier
   VERIFIER_CHECKPOINTS=/var/lib/corvin-signer/checkpoints.jsonl
   VERIFIER_PUBLIC_KEYS=<the signer's public key>
   VERIFIER_TIMESTAMP_CA=/etc/corvin-timestamp-ca.pem
   VERIFIER_ALERT_WEBHOOK_URL=<a Slack-compatible webhook>
   VERIFIER_HEARTBEAT_URL=<a healthchecks.io or Uptime Kuma push URL>
   ```

   Put a value in single quotes if it contains `&`, `$` or a space. The first
   three settings are required. The next two make the check stronger: the
   checkpoints and the key then come from outside Corvin. After a key
   rotation, list the old and the new key, separated by a comma.
   `VERIFIER_TIMESTAMP_CA` is for checkpoints with an outside timestamp
   ([timestamps.md](timestamps.md)); leave it out without them. If your
   certificates come from a private authority, set `SSL_CERT_FILE` to its
   certificate.

4. Run it once by hand and open the report:

   ```sh
   cd /opt/corvin && set -a && . /etc/corvin-verifier.env && set +a && python -m scripts.daily_verify
   ```

5. Run it every day from cron, as that same user:

   ```cron
   17 5 * * * cd /opt/corvin && set -a && . /etc/corvin-verifier.env && set +a && python -m scripts.daily_verify >/dev/null
   ```

   A pass prints to stdout only, so cron sends mail just for the rest.

**Set the heartbeat.** An alert can only be sent by a check that runs. If the
machine is switched off or the cron line is lost, nothing says so except a
monitor that expected a call and did not get one.

The Audit page shows when the trail was last collected. It does not show the
result: a page served by Corvin could not vouch for Corvin.

## When it fails

Treat it as a security incident until it is explained.

1. Keep the report and take a copy of the database before changing anything.
2. Read *What went wrong* in the report. The common ones are:

   | The report says | It means |
   |---|---|
   | A field "differs from what event #N committed" | That record was changed outside Corvin, directly in the database |
   | "The newest events were deleted" | The trail is shorter than it was: a restore from a backup, or a deletion |
   | "History was rewritten" | Other events now stand where the old ones were: a restore that was used since, or tampering |
   | "This is an old copy" | Something between the check and Corvin, or Corvin itself, answered with a stored trail |

3. If Corvin was restored from a backup, follow
   [After a real restore](backup-and-restore.md#after-a-real-restore). Then
   start the check afresh: archive `last-good.json` with the old checkpoints,
   and point `VERIFIER_CHECKPOINTS` at the combined file from that section.
4. Do not remove `last-good.json` for any other reason. Without it, the next
   run is a first check and has nothing to compare with.

## Who exported what, and when

Every copy of the audit trail that leaves Corvin is recorded: the full trail,
one incident's trail, and each collection by the daily check. The event
(`audit.exported`) says who took it, how many events it holds, where the chain
ended, and the SHA-256 of the file, so a copy found later can be matched to its
export. It stays readable after the incident is erased. Exported notification
drafts were recorded already. On the Audit page, the **Exports** tab lists them
all.
