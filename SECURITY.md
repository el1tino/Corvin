# Security policy

Corvin holds details of live security incidents, so a weakness in it matters
more than in most projects. Thank you for reporting one.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability**. Do not open a public issue, pull
request or discussion for a vulnerability.

Please include:

- what an attacker can do, and what they need first (a role, network access,
  a webhook secret);
- the steps or a request that shows it;
- the commit you tested.

You can expect a first answer within a week. Please give a fix a reasonable
time before you publish details.

## Supported versions

Corvin has no releases yet. Only the latest commit on `main` gets fixes.

## Scope

In scope:

- the web app and its API;
- the webhook intake;
- the audit trail and the standalone verifier
  (`scripts/verify_audit_export.py`);
- the audit signer (`scripts/audit_signer.py`);
- the Docker image and the compose file.

Out of scope:

- **The demo accounts and their published password.** They exist only
  outside production; with `APP_ENV=production` the app refuses to create
  them.
- **Weak settings in your own deployment.** The app refuses known weak
  secrets in production.
- **Missing features already listed** under *Known limits* in the README,
  such as two-factor sign-in.

## What Corvin already does

The [threat model](docs/threat-model.md) explains each of these.

- **Signed webhooks.** Each sending system signs its calls with its own
  secret. Stale and replayed calls are refused, and invalid payloads are
  quarantined.
- **Sign-in protection.**
  - Passwords are stored with bcrypt.
  - An account is locked after repeated failed attempts, and attempts from
    one address are capped.
  - Sessions last 8 hours and end at logout, at a password reset and when
    an account is deactivated.
- **Browser protection.** The session cookie is HttpOnly and SameSite=Lax,
  with an origin check on form posts. A strict Content Security Policy and
  the usual security headers are set.
- **Tamper evidence.** The audit trail is hash-chained, with signed
  checkpoints, an optional separate signer and an offline verifier. On
  Postgres, triggers refuse changes to the audit tables, and the app signs
  in as a role that cannot switch them off.
- **Erasable personal data.** Incident content is encrypted with a key per
  incident, and erasure destroys the keys.
- **Safe production start.** With `APP_ENV=production` the app refuses to
  start on placeholder or short secrets, on SQLite, or with a database role
  that could switch off the audit protection. The container runs as an unprivileged
  user.

## Running it safely

- **Secrets.** Set `APP_ENV=production` and generate every secret
  `.env.example` lists.
- **The database.** Give the app its own role and keep the tables' owner for
  migrations ([docs/database-roles.md](docs/database-roles.md)). Docker
  Compose does this; set both passwords before real use.
- **TLS.** Put the app behind TLS. In production the session cookie is
  marked Secure.
- **The checkpoint key.** Keep it off the app host with the separate signer
  ([docs/audit-signer.md](docs/audit-signer.md)), and store checkpoints
  somewhere the database host cannot write. An outside timestamp authority
  ([docs/timestamps.md](docs/timestamps.md)) proves their dates.
- **Backups.** Test restores as [docs/backup-and-restore.md](docs/backup-and-restore.md)
  describes. Backups hold the incidents' content keys until they expire.
- **The AI provider.** Leave `ALLOW_NON_EU_LLM` off unless your data
  protection officer has agreed.
