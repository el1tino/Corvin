# Configuration

Every setting Corvin reads from its environment. [`.env.example`](../.env.example) lists them with comments; the [README](../README.md#configuration) has the few every deployment needs.

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | SQLAlchemy URL the app signs in with (Postgres in prod, SQLite for local use and tests only). Its role must not own the tables; production refuses to start if it could switch off the audit triggers ([`docs/database-roles.md`](database-roles.md)) | Postgres on `localhost`; Docker Compose sets it |
| `MIGRATION_DATABASE_URL` | The login of the role that owns the tables (a secret), for `python -m scripts.migrate` only. Production refuses to start when the app has it | unset; Docker Compose sets it for the `migrate` service only |
| `CORVIN_DB_OWNER_PASSWORD`, `CORVIN_DB_APP_PASSWORD` | Docker Compose only: the passwords of those two roles, from which it builds the URLs | published ones (the owner's is refused in production) |
| `JWT_SECRET_KEY` | Session signing (HS256, at least 32 bytes) | a placeholder (refused in production) |
| `WEBHOOK_SOURCES` | The systems allowed to post alerts, as JSON: `{"name": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}`, one or two secrets each (24 to 64 random bytes, base64). A malformed entry stops startup | the demo `phishing-scanner` source with a published secret (refused in production) |
| `WEBHOOK_MAX_BODY_BYTES` | Largest webhook body read | `262144` |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `ANTHROPIC_EFFORT` | Optional prose polish for drafts; a classifier refusal is retried server-side on a fallback model, and the draft records which model wrote it | unset (templates only) · `claude-opus-5-5` · `medium` |
| `LLM_PROVIDER`, `VERTEX_PROJECT_ID`, `VERTEX_REGION` | Which endpoint drafting calls: the Claude API, or Claude on Vertex AI (Google credentials). Only Vertex AI with `VERTEX_REGION=eu` counts as EU | `anthropic`, unset, unset |
| `ALLOW_NON_EU_LLM` | Data-residency gate for any endpoint without an EU guarantee (the environment key; an admin must also confirm in Settings) | `false` |
| `DEFAULT_TIMEZONE` | Display timezone (storage is always UTC) | `Europe/Brussels` |
| `APP_ENV` | `production` enables the secret check, the database check and secure cookies | `development` |
| `LOGIN_MAX_FAILURES_PER_ACCOUNT`, `LOGIN_MAX_FAILURES_PER_IP`, `LOGIN_LOCKOUT_MINUTES` | Sign-in brute-force limits within a sliding window | `5`, `50`, `15` |
| `TRUSTED_ORIGINS` | Extra origins whose form posts are accepted, only needed if a proxy rewrites the Host header | unset |
| `REMINDER_WEBHOOK_URL` | Slack-compatible incoming webhook for deadline reminders (a secret) | unset (off) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_STARTTLS`, `REMINDER_EMAIL_TO`, `REMINDER_EMAIL_FROM` | Email reminders; on when `SMTP_HOST` and `REMINDER_EMAIL_TO` are set | unset (off) · `587` · STARTTLS on |
| `REMINDER_STAGES` | When a statutory deadline is reminded about: `half` (halfway through its time limit), a time before it (`2h`, `30m`) and `overdue`, which is required. Only the latest stage reached is sent. Replaces `REMINDER_LEAD_MINUTES`, which now stops startup | `half,2h,30m,overdue` |
| `REMINDER_INTERVAL_SECONDS` | How often the app checks (`0`: no in-app loop; run the worker, `python -m scripts.send_reminders --loop`, or the script from cron). The worker uses it too | `60` |
| `REMINDER_MAX_ATTEMPTS` | Tries per channel, 1, 2, 4... minutes apart (at most 30), before the channel counts as failed for good and the other channels and contacts are told | `6` |
| `REMINDER_ESCALATE_AFTER_MINUTES`, `REMINDER_DEPUTY_EMAIL`, `REMINDER_DEPUTY_WEBHOOK_URL`, `REMINDER_MANAGEMENT_EMAIL`, `REMINDER_MANAGEMENT_WEBHOOK_URL` | Nobody acknowledged a reminder in this many minutes: it goes to the deputy, after twice as long to management. Email goes through `SMTP_HOST` (a contact's email without it stops startup); a contact with no channel is skipped | `15`, unset |
| `REMINDER_HEARTBEAT_URL` | Called (GET) after every completed reminder run, e.g. a healthchecks.io or Uptime Kuma push URL, so that service alerts you when runs stop (a secret if it carries a token) | unset |
| `REMINDER_SIGNOFF_LEAD_MINUTES` | While a classification is not confirmed: how long before the earliest provisional deadline (normally 24 hours after awareness) to send "classification not confirmed". It also goes out 12 hours before and when the deadline passes | `240` |
| `REVIEW_WINDOW_MINUTES` | After a material change to a confirmed incident's facts: how long until the classification review is reported overdue | `240` |
| `REMINDER_INCLUDE_TITLE`, `APP_BASE_URL` | Put the incident title in reminders; base for the link in each reminder | `false`, unset |
| `AUDIT_SIGNING_KEY` | Base64 Ed25519 private key that signs audit checkpoints; make one with `python -m scripts.audit_checkpoint --generate-key`. A malformed key stops startup | unset (checkpoints off) |
| `AUDIT_CHECKPOINT_FILE`, `AUDIT_CHECKPOINT_WEBHOOK_URL` | Where scheduled checkpoints go: a file appended one JSON line per checkpoint (the format `verify_audit_export.py --checkpoints` reads), and/or a URL each one is POSTed to as JSON (a secret if it carries a token). Either turns the schedule on and needs `AUDIT_SIGNING_KEY`; a file that cannot be opened stops startup | unset (no schedule) |
| `AUDIT_SIGNER_URL`, `AUDIT_SIGNER_TOKEN`, `AUDIT_SIGNER_PUBLIC_KEY` | A separate signer instead of `AUDIT_SIGNING_KEY` ([`docs/audit-signer.md`](audit-signer.md)): its https URL, the bearer token it expects (32 bytes or more; a secret) and its public key, which every answer is checked against. All three or none, and not with `AUDIT_SIGNING_KEY` | unset |
| `AUDIT_PREVIOUS_PUBLIC_KEYS` | Earlier public keys after a rotation, comma separated; exports list them with the current one | unset |
| `AUDIT_TIMESTAMP_URL`, `AUDIT_TIMESTAMP_CA_FILE` | An RFC 3161 timestamp authority that stamps every checkpoint ([`docs/timestamps.md`](timestamps.md)): its https URL, and a PEM file with the certificate its stamps must lead to. Both or neither, and only with signed checkpoints | unset (off) |
| `AUDIT_VERIFIER_TOKEN` | The token of the daily check on another host ([`docs/routine-verification.md`](routine-verification.md)), 32 bytes or more (a secret). It opens the full audit export and nothing else. The `VERIFIER_*` settings belong on that host, not here | unset (off) |
| `AUDIT_CHECKPOINT_INTERVAL_SECONDS` | How often the app signs a checkpoint (`0`: no in-app loop, run `python -m scripts.audit_checkpoint` from cron) | `900` |
| `FORWARDED_ALLOW_IPS` | Read by uvicorn: behind a reverse proxy, set it to the proxy's address so the per-IP limit sees real client IPs | `127.0.0.1` |
