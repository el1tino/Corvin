# Threat model

This page covers what Corvin protects, from whom, how, and what it leaves
open. Updated 22 December 2026.

## What Corvin holds

- **Details of live incidents.** This includes weaknesses that may not be
  fixed yet: the most useful thing an attacker could read.
- **Personal data about affected people.** It lives inside incident
  descriptions, facts and drafts. From hash format 4 it is encrypted with a
  key per incident.
- **Decisions and evidence.** Classifications, who confirmed them,
  deadlines, submitted notifications and authority receipts. Their value
  depends on nobody being able to change them quietly.
- **Secrets.** The JWT key, webhook secrets and keys, the checkpoint signing key or
  signer token, and the daily check's token.

## Who might attack

| Who | What they want |
|---|---|
| An outside attacker on the network | Sign in, read incidents, or fake alerts |
| An alert source that was hijacked, or text an attacker put inside an alert | Run script in a user's browser, mislead whoever reads the draft, flood the intake |
| A user with a role (analyst, compliance, admin) | Hide a late decision, backdate a time, or mark an incident "not reportable" alone |
| Someone with database or host access | Rewrite or delete history, or read personal data |
| The attacker already inside the bank | Learn what the bank knows about them |

## Where the trust boundaries are

- **Into Corvin:**
  - alert sources post signed webhooks, or send a key if they can't sign;
  - browsers use a session cookie, and API clients use a bearer token.
- **Out of Corvin:**
  - the database;
  - email and Slack for reminders;
  - the checkpoint signer and checkpoint stores;
  - the daily check, which collects the whole trail with its own token.

## Threats and what answers them

| Threat | What Corvin does | What is still open |
|---|---|---|
| Forged, replayed or oversized alerts | A secret per source and a timestamped signature; replays are refused, and a duplicate alert returns the existing incident. The source comes from whichever secret verified, never from the payload. There is a size limit, invalid payloads are quarantined, and limits are set per source. | A source that can't sign (Elastic, Sentinel) sends a key with every call. Whoever gets that key can send alerts under its name until it is replaced; the Audit page marks these calls as not signed. |
| Hostile text inside an alert | It is plain text everywhere: pages escape it and a strict Content Security Policy blocks inline script, PDF and Word exports open no file or address named in it, Slack gets it without mentions or links, and in a draft it cannot start a section or fill in a field. Reportability is decided by rules, and no AI reads the text. | Spreadsheet formula escaping only matters if a CSV export is added. |
| Password guessing or a stolen password | bcrypt hashes. An account locks after repeated failures, and attempts from one address are capped. Sessions last 8 hours and end at logout, at a password reset and when an account is deactivated. | No two-factor sign-in yet. |
| Requests forged from another site | The cookie is SameSite=Lax, form posts get an origin check, and framing is blocked. | No CSRF tokens (the origin check covers form posts). |
| One user deciding alone, or changing a decision quietly | Every action is a hash-chained audit event. The records behind decisions are committed to the chain. A borderline "not reportable", a recorded submission, a clock override, an applicability exclusion and an erasure each need a second person. | |
| Someone taking events out of an exported trail before passing it on | A signed manifest in the file says how many events it holds, and the verifier fails when one is missing. | Whoever edits the file can also remove the signature. The verifier then says that completeness is not shown, so ask for a signed export. The manifest does not show an event that Corvin itself left out. |
| Someone with database access rewriting or deleting history | The verifier finds edits and broken links. Signed checkpoints kept elsewhere show deleted or rewritten events. A daily check from another host remembers where the trail ended, and raises the alarm ([routine-verification.md](routine-verification.md)). A separate signer keeps the key off the app host, refuses a chain that got shorter or whose signed end changed, and keeps its own log of what it signed. On Postgres, triggers refuse UPDATE, DELETE and TRUNCATE, and the app signs in as a role that cannot switch them off ([database-roles.md](database-roles.md)). | The tables' owner and the database's administrators still can. The signer sees only the end of the chain, so it signs a rewritten one that has grown; its log shows the change once it is compared, which the daily check does when it has that log. Whoever controls the signer and every checkpoint store could re-sign history. An outside timestamp authority ([timestamps.md](timestamps.md)) shows when it was done, but it is off until you set one. |
| Personal data kept too long | Content is encrypted per incident, and erasure with a second person destroys the keys. Records past their retention period are listed. | Backups keep the keys until they expire. Events written before format 4 keep their text (demo data only). |
| A deadline missed because a reminder failed silently | Reminders retry, and failures are shown on the dashboard and logged. The heartbeat to an outside monitor stops when runs stop or when a reminder has reached nobody. | The outside monitor has to be set up. |
| Corvin or an authority's portal down at a deadline | Blank forms and the authority contacts can be printed beforehand. Pages say what to do, and alert senders are told to try again. | Someone has to print them. |
| A deployment left on default secrets | In production the app refuses placeholder and short secrets, and never creates the demo accounts. | |

## If Corvin itself is breached

Corvin knows which weaknesses a bank has not fixed yet, so it is a target in
its own right.

**What an attacker with the app host and database could do**

- Read every open incident, including personal data, since the incidents'
  keys are in the same database.
- Add events.
- Delete the encrypted text of an incident's events, which verification then
  reports.

**What they could not do with the app's database login:** change or delete an
audit event, or switch off the triggers that refuse it. That takes the
owner's login, which the app never has.

**What they could not do without the signer:** remove or change the
checkpoints in its log. A changed or shortened past no longer fits those.

**What to do**

1. Treat the breach as an incident. It may itself be reportable under DORA
   and GDPR.
2. Rotate every secret: the JWT key, webhook secrets and keys, both database
   passwords, the signer token and
   key (see [audit-signer.md](audit-signer.md)).
3. Verify the trail against checkpoints held outside the breached hosts.
4. If you must restore, follow [backup-and-restore.md](backup-and-restore.md)
   and check the restored trail against the same checkpoints.

## Not covered here

Physical security and the security of the hosting platform. The planned work that closes the open
points above is in [roadmap.md](roadmap.md).
