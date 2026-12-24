# Backup and restore

Corvin keeps everything in one Postgres database: incidents, drafts, users,
settings and the audit trail. This guide covers what to back up, how to
restore, and how to prove a restored copy is complete and unaltered.

The commands are written for the shipped `docker-compose.yml`, where the
database service is `db`, and the database and the role that owns its tables
are both `corvin`. The `pg_dump`, `pg_restore`, database rename, migrate and
verification steps were tested directly against Postgres 16 with Corvin's
migrations applied, including the audit table's triggers; the
`docker compose` wrappers around them were not run.

## What to back up, and where

| What | Why | Keep it |
|---|---|---|
| The database | All of Corvin's data | Encrypted (it holds personal data), off the database host |
| The checkpoints (`AUDIT_CHECKPOINT_FILE`, or whatever receives `AUDIT_CHECKPOINT_WEBHOOK_URL`) | The only way to prove a live or restored trail has lost or changed nothing | Where the database's administrators cannot change it: write-once storage or another account |
| The checkpoint public key(s) | Needed to check the checkpoints | With the checkpoints; it is not secret |
| Secrets from `.env` (`JWT_SECRET_KEY`, the two database passwords, the secrets in `WEBHOOK_SOURCES`, `AUDIT_SIGNING_KEY` or `AUDIT_SIGNER_TOKEN`, `AUDIT_VERIFIER_TOKEN`, SMTP, the reminder and contact webhook URLs and the heartbeat URL) | Needed to run Corvin again | A secrets manager, never with the database dumps |

Never store `AUDIT_SIGNING_KEY` with the database or its dumps: anyone
holding both could rewrite history and sign it again. Losing
`JWT_SECRET_KEY` only signs everyone out. Losing `AUDIT_SIGNING_KEY` means
making a new one: follow [the key rotation](audit-signer.md#rotating-the-key),
and keep the old public key. The verifier takes one `--public-key` per key, so
the checkpoints can stay in one file.

Keep backups and checkpoints for as long as your record-keeping obligations
require.

## Back up

```sh
docker compose exec -T db pg_dump -U corvin -Fc corvin > corvin-$(date -u +%Y%m%dT%H%MZ).dump
```

`-Fc` (custom format) is compressed and restores into an empty database with
`pg_restore`. Run it at least daily from cron, then encrypt the file and copy
it off the host. `-T` stops Docker allocating a terminal, which would corrupt
the binary output.

## Restore

Always restore into an empty database. Loading the dump creates the audit
table, loads its rows and only then creates the triggers, so the restored
copy refuses `UPDATE`, `DELETE` and `TRUNCATE` on the audit table just like
the original.

Restore as the role that owns the tables, never as the app's role. A dump
does not contain roles, so `--no-acl` leaves out the app role's privileges
(they would fail on a server where that role does not exist yet), and
`python -m scripts.migrate` then sets them again and creates the role if it is
missing ([database-roles.md](database-roles.md)).

### Restore drill (a copy beside production)

```sh
docker compose exec -T db createdb -U corvin corvin_restored
docker compose exec -T db pg_restore -U corvin --exit-on-error --no-acl -d corvin_restored < corvin-20261217T0300Z.dump
docker compose run --rm \
  -e MIGRATION_DATABASE_URL=postgresql+psycopg://corvin:<owner password>@db:5432/corvin_restored \
  -e DATABASE_URL=postgresql+psycopg://corvin_app:<app password>@db:5432/corvin_restored \
  migrate
```

Start a second Corvin instance with `DATABASE_URL` pointing at
`corvin_restored`, and with every outward-facing setting turned off:
leave `AUDIT_CHECKPOINT_FILE`, `AUDIT_CHECKPOINT_WEBHOOK_URL`,
`REMINDER_WEBHOOK_URL`, `SMTP_HOST`, the `REMINDER_DEPUTY_*` and
`REMINDER_MANAGEMENT_*` contacts and `REMINDER_HEARTBEAT_URL` unset, and
run no reminder worker against it. Otherwise the copy writes checkpoints
into production's file, sends reminders for incidents that production
already handles, and pings production's heartbeat. Then check it as described below, and drop the
copy afterwards.

### Real restore (putting a backup back into service)

Keep the damaged database instead of dropping it; it may be evidence.

```sh
docker compose stop web worker
docker compose exec -T db psql -U corvin -d postgres -c 'ALTER DATABASE corvin RENAME TO corvin_damaged_20261217'
docker compose exec -T db createdb -U corvin corvin
docker compose exec -T db pg_restore -U corvin --exit-on-error --no-acl -d corvin < corvin-20261217T0300Z.dump
```

Before starting Corvin again, point `AUDIT_CHECKPOINT_FILE` at a new file, and
a separate signer's `SIGNER_LOG` too (see "After a real restore" below). Then run `docker compose up -d`: its `migrate`
service brings an older dump up to the current schema and sets the app role's
privileges before `web` starts. `/healthz` reports the migration revision.

## Check a restored copy

1. Download the full audit export from the restored instance: the Audit
   page's download button, or `GET /api/audit/export` with a compliance or
   admin token.
2. Check it against the checkpoints:

   ```sh
   python scripts/verify_audit_export.py export.json --checkpoints corvin.jsonl --public-key <public key>
   ```

3. A backup is older than the newest checkpoints, so this normally stops at
   the first checkpoint signed after the backup was taken:

   ```text
   FAIL at event #4: a checkpoint signed at 2026-12-17T21:20:28+00:00 covers event #5, but the chain ends at #3: the newest events were deleted
   ```

   For a restored backup that is expected: events #4 to #5 happened after the
   backup. Check that the time shown is after the backup was taken, then check
   the copy against the checkpoints up to its last event (#3 here):

   ```sh
   python3 -c 'import json, sys; end = int(sys.argv[1]); sys.stdout.writelines(l for l in open(sys.argv[2]) if json.loads(l)["seq"] <= end)' 3 corvin.jsonl > until-backup.jsonl
   python scripts/verify_audit_export.py export.json --checkpoints until-backup.jsonl --public-key <public key>
   ```

   `PASS` means the restored trail matches every checkpoint signed before the
   backup. Any other failure (a checkpoint time before the backup, a hash that
   differs, an invalid signature) means the backup or the trail was altered:
   treat it as a security incident.

## After a real restore

- **Record what was lost.** Events after the backup are gone. The first
  checkpoint past the restored end shows how far the trail had reached (event
  #5 in the example above) and when. Write down the restored end, that number
  and the time window, then re-enter the lost incident work from other records
  (emails, the authority's portal).
- **Start a new checkpoints file.** New events reuse the lost events' sequence
  numbers, so the old checkpoints that cover those numbers no longer match:

  ```text
  FAIL at event #5: event #5 has a different hash from the checkpoint signed at 2026-12-17T21:20:28+00:00: the chain was rewritten
  ```

  Archive the old file unchanged (it is the evidence of what was lost), set
  `AUDIT_CHECKPOINT_FILE` to a new file before starting the restored service,
  and from then on check with the old file's lines up to the restored end
  followed by the new file:

  ```sh
  cat until-backup.jsonl corvin-after-restore-20261217.jsonl > combined.jsonl
  python scripts/verify_audit_export.py export.json --checkpoints combined.jsonl --public-key <public key>
  ```

  The same applies to whatever receives `AUDIT_CHECKPOINT_WEBHOOK_URL`.
- **Start a new log on a separate signer.** It remembers how far the trail had
  reached and refuses a shorter one ("the chain moved back"), so without this
  step nothing is signed until the trail has outgrown the lost events. Stop
  the signer, archive its log unchanged, set `SIGNER_LOG` to a new file and
  start it again. The archived log takes the place of the old checkpoints
  file in the steps above.
- **Start the daily check afresh.** It fails after a restore, as it should.
  [routine-verification.md](routine-verification.md#when-it-fails) says how to
  go on.
