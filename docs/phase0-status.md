# Phase 0 status: improvement brief of 18 December 2026

What is done, what comes next and what is postponed: [`roadmap.md`](roadmap.md).

Checked against `main` at 956a6d7 (the commit Review 3 used). Phase 0 changes no app behaviour: it adds
`tests/test_phase0_baseline.py` and this file.

The tests follow one rule. A problem that reproduces has a test marked `xfail(strict=True)`. The test
asserts what the brief asks for, so it fails today. When the fix lands the test passes, strict mode turns
that into a failure, and the marker comes off in the same change. Behaviour the brief says is already
right has a plain test.

Each expected failure was also run with the markers off (`--runxfail`) to check that it fails on its
final assertion, not on its setup.

Status words used below:
- **Confirmed**: the problem reproduces.
- **Already solved**: the code already does what the brief asks.
- **Partly solved**: some of the ask exists and the rest does not.
- **Not reproducible**: the problem could not be made to happen.
- **Not addressed**: nothing in the code yet. Used for asks rather than bugs.

Baseline runs (same code as `main` plus these tests):

| Check | Result |
|---|---|
| Full suite, SQLite | 487 passed, 8 skipped (Postgres-only), 28 expected failures, 0 warnings; coverage 97.70% |
| Full suite, Postgres 16 | 495 passed, 28 expected failures, 0 warnings |
| `scripts/verify_audit_export.py` on a sample chain (full and single-incident export, signed checkpoint) | PASS on both. A copy with one summary edited fails at event #3, exit 1 |

## Critical

| ID | Status | What the code does | Test |
|---|---|---|---|
| C1 (A) | **Fixed (Phase 1)** | The DORA clock runs from the first confirmed run that called the incident major; re-confirming keeps a run's first confirmation time. Each clock stores its anchor event and time, rule version, profile version and method, and the page shows them, with the time from awareness to the major call. Each change to a computed deadline is kept as a numbered version (`tests/test_deadline_anchors.py`). Phase 0 finding: `confirm_classification` stores `classification_confirmed_at` at the first confirmation, whatever it said, and the DORA clock runs from it. "Not reportable" at h3 then major at h30 shows due at h7, so overdue. The arithmetic itself is right: h2→h6, h23→h24 (cap), h30→h34 (late classification) all pass. No anchor event, rule version or method is stored per deadline. The incident page labels that first time "Classified as reportable" even when it was not. There is no "time to classification as major" metric. | `test_c1_*` |
| C2 (J) | **Fixed (Phase 1)** | The regulatory profile is frozen on the incident at the first confirmation (migration 0012 backfills confirmed incidents with today's settings, marked "backfilled"). Clocks, drafts and re-runs read the frozen profile; the GDPR high-risk flag comes from the confirmed run's facts. Compliance can correct the profile with a reason; the correction is versioned and re-computes the deadlines (`tests/test_deadline_anchors.py`). Phase 0 finding: The weekend rule reads today's settings (`clock_service` loads `CustomerConfig` live). Changing entity type, member state or the NIS2-identified flag moves a deadline from February. The GDPR high-risk flag is read from current facts, in clocks and in `draft_service._build_context`. Which regimes apply *is* frozen: each run stores its applicability snapshot. | `test_c2_*` |
| C3 (B, G) | **Fixed (Phase 1)** | A fact change after confirmation is compared with the confirmed decision (`app/services/review_service.py`): a different result, a criterion newly met or no longer met, or a change to the Member States affected, malicious access or GDPR high risk is material. It re-runs the rules, puts the incident back to awaiting sign-off with a 4-hour review clock (`REVIEW_WINDOW_MINUTES`), alerts the team naming the owner, and blocks closing; the confirmed decision governs until a run is confirmed again. Repeat alerts propose facts to accept or reject with a reason (`tests/test_review.py`). Special-category data has no fact yet. Phase 0 finding: After confirmation, a fact edit leaves the status "confirmed" and reminders treat the case as settled. A repeat alert with worse facts is only logged (it lists the differing fact names and a payload hash). Two things already exist to build on: the page banner "Facts have changed since this run", and the repeat log. A repeat with nothing new correctly changes nothing. | `test_c3_*` |
| C4 (C) | **Fixed (Phase 1)** | `close_incident` refuses while confirmed deadlines are open; compliance can close with a listed exception and a justification, which puts the incident on the "Closed with exceptions" register and keeps its reminders (`tests/test_closure.py`). Closing an undecided incident is still allowed (C8, question 9). Phase 0 finding: `close_incident` has no checks, through both the API and the dashboard. Closed incidents also drop out of reminders. Those are the only two close paths: there is no bulk close and no job that closes. Closing with no open obligation works and must keep working. | `test_c4_*` |
| C5 (E) | **Fixed (Phase 1)** | One policy in `app/services/permissions.py`, enforced by the services and declared by every route; `tests/test_permissions.py` walks every route for every role. CSRF tokens still wait on question 7. Phase 0 finding: Dashboard draft actions (generate, edit, accept or discard polish, correction, record as submitted, export) only check that someone is signed in. The API requires the compliance role for each. The other dashboard actions match the API. CSRF is **partly solved**: the session cookie is SameSite=Lax and `app/auth/origin.py` refuses cross-site posts by Origin or Referer. There are no tokens. | `test_c5_*` |
| C6 (K) | **Fixed (Phase 1)** | Done: a confirmed "not reportable" for a regime with a criterion met, or one that drops a regime the confirmed decision found reportable, needs a reason (20+ characters) and a second person's check (`app/services/approval_service.py`, migration 0014). The decision applies at once, so no clock waits; the regime keeps its provisional deadline and the incident can't be closed until the check is done. The checker needs the permission the decision needs and cannot be the person who decided or the incident's creator. Disagreeing (with a reason) reopens the decision as a C3 review, and reopens a closed incident. A newer decision lapses the check. Owner's emergency path: one person settles the check alone with a reason; it is flagged, alerted, no longer blocks closing, and waits for someone else's review (`tests/test_second_person.py`). Recorded submissions: the clocks that run from one start at once, but its milestone stays open until a second person (not the recorder, the incident's creator or whoever confirmed the classification) checks it reached the authority; a disputed one stops counting and a correction can be recorded. Clock overrides and applicability exclusions: a profile correction or a detection or awareness time edit on a confirmed incident that would make a deadline still to meet fall later or disappear, or stop a regime applying, and a Settings change that stops a regime applying once applicability is set up, need a reason and are held until a second person (with the permission the change needs; not the requester, creator or classifier) checks them. The earlier deadlines keep running meanwhile; earlier-only changes apply at once. The emergency path applies a held change at once, flagged; a later disagreement undoes it. Stale held changes lapse (`tests/test_held_changes.py`). Phase 0 finding: there was no approval concept anywhere; one analyst could run and confirm a "not reportable" while a DORA condition was met. | `test_c6_*` |
| C7 | **Fixed (Phase 1)** | Read Act 124/2025 on Finlex (consolidated text, 18 December 2026). Section 11(2): "Ensi-ilmoitus on tehtävä 24 tunnin kuluessa merkittävän poikkeaman havaitsemisesta ja jatkoilmoitus 72 tunnin kuluessa merkittävän poikkeaman havaitsemisesta", so both run from detection, as the brief said. Section 13: final report within a month of the follow-up notification submitted. Section 47: in force 8 April 2025. `app/clocks/nis2.py` now holds a rule per jurisdiction (anchor, limits, national report names, authority, legal source, effective date): Finland and the Directive text. Another country follows the Directive with a note on screen; no country set uses the earlier of detection and awareness and says so (`tests/test_nis2_jurisdiction.py`). Not tracked: Finland 11(5), the 24-hour follow-up for trust service providers. Phase 0 finding: `clocks/nis2.py` runs from awareness for every country, with no jurisdiction in the rule. A Finnish incident detected 10 hours before awareness gets deadlines 10 hours too late, if the brief's reading of Act 124/2025 s11 holds. I have not read the Act myself yet; see "Legal checks still to do". | `test_c7_*` |
| C8 | **Fixed (Phase 1)** | Until a person confirms a classification, the incident page, the dashboard and the API show provisional deadlines for every regime the settings say applies: DORA's initial notification 24 hours after awareness (its outer limit if classified in time; the basis cites Article 5(1)(a) and the late case in 5(2)), NIS2's early warning and notification by the country's rule (C7), GDPR's 72 hours. Detection stands in when awareness is missing. They read "provisional", never "overdue", show local time and UTC, and sort the dashboard without counting in the Overdue or Due tiles. An unconfirmed "not reportable" does not hide a regime. The page and API list the facts still missing for each regime that needs human input. Reminders escalate 12 hours before the earliest provisional 24-hour deadline, again `REMINDER_SIGNOFF_LEAD_MINUTES` before it (20 hours after awareness by default) and when it passes (`tests/test_provisional_deadlines.py`). Closing an undecided incident is still allowed: see question 9. Phase 0 finding: nothing showed a provisional deadline before sign-off and there was no 12-hour step. | `test_c8_*` |

## High

| ID | Status | What the code does | Test |
|---|---|---|---|
| H1 (F) | **Fixed (Phase 2)** | A draft goes drafted, approved, sent, then accepted or rejected by the authority (migration 0015). One compliance user approves the final text (question 10); a placeholder blocks approval and recording, and an edit withdraws the approval. Recording it as sent needs the SHA-256 of the exact file sent (by default the latest export of the approved text, or an uploaded file; only the hash is kept) and takes the time the authority shows, which cannot be in the future or before that export. The authority's reference or receipt is evidence. Without one, a time more than 15 minutes before the recording, or any time where Settings say the authority always gives a reference, is recorded as unverified; the reference is optional per authority in Settings. The follow-up clocks run from the authority's time, which is never later than the recording, so an unverified time cannot move a deadline later. The authority's answer: accepted, rejected (with what it said) or only a receipt; a reference or receipt verifies the record. A rejection opens the milestone again while the follow-up clocks keep running from it (question 14). The second person's check (C6) still follows the recording, and its summary says when the record is unverified (`tests/test_submission_evidence.py`). Phase 0 finding: placeholders could be recorded as sent, the click time was stamped, and there was no reference or receipt. | `test_h1_*` |
| H2 (H) | **Fixed (Phase 2)** | The shared `WEBHOOK_TOKEN` is gone (question 13). Each sending system in `WEBHOOK_SOURCES` has its own Standard Webhooks secret, two during a rotation, and signs the message ID, timestamp and body; a timestamp more than five minutes off is refused and a replayed message ID changes nothing. The source is the one whose secret verified; a payload naming another is refused. The sender's detection and awareness times are kept as claims next to the receipt time (migration 0016); the awareness time starts at receipt, and anyone who edits facts confirms it or moves it by name (question 12), a later time on a confirmed incident still going through the C6 check. Every call is logged in `webhook_deliveries` (accepted, duplicate, unauthorized, invalid, too large, rate limited) with source, time and body hash; an invalid payload from a known source is quarantined there, shown on the Audit page. Per-source limits count in that table, so they hold across restarts and workers. Bodies over 256 KiB are refused and the payload has `schema_version: 1`. The demo source and its published secret are the development default in the configuration, not the seeded database, since secrets stay out of the database and its backups; production refuses them (`tests/test_signed_webhooks.py`). Phase 0 finding: one shared token, the source and both times taken from the payload, refused calls untraced, one in-memory limit for all senders, no size limit or schema version. | `test_h2_*` |
| H3 (K) | **Fixed (Phase 2)** | A due reminder is written as an intent with its message and one delivery row per channel in one transaction (migration 0017). The state that makes it due (a confirmed decision, an open check, a review) is committed with the change that creates it and the reminder is derived from that state, so a committed change is never left without its reminder; a run that stops before sending loses nothing. Each channel is tried on its own: a failure is retried after 1, 2, 4... minutes up to `REMINDER_MAX_ATTEMPTS` (6), then it is a dead letter that tells every other channel and management, is recorded in the trail and shows on the dashboard; a failed channel never counts as sent. Stages come from `REMINDER_STAGES` (default halfway through the time limit, 2 hours, 30 minutes, overdue; only the latest reached is sent). Anyone signed in acknowledges reminders on the incident page (question 11); without that they go to the deputy contact after `REMINDER_ESCALATE_AFTER_MINUTES` (15) and to management after twice as long, by email or Slack webhook from the environment, and reminders about something already dealt with stop. A worker claims each delivery with a conditional update and a `job_leases` row lets one process run the reminder or checkpoint job at a time, so web processes and the separate worker (`python -m scripts.send_reminders --loop`, the `worker` service in docker-compose.yml) never double-send or race on a checkpoint. Each completed run calls `REMINDER_HEARTBEAT_URL` so an outside monitor alerts by its own channel when runs stop, and the dashboard warns when the last run is old (`tests/test_reliable_reminders.py`). Phase 0 finding: one working channel counted as sent for all, two stages, no acknowledgement, escalation, lease or heartbeat. | `test_h3_*` |
| H4 (D) | **Fixed (Phase 3)** | A session hook commits every insert, change or delete of an incident, a classification run, a draft or an incident's check to the chain in the same transaction, as an HMAC-SHA-256 per field under the incident's key (`app/audit/records.py`, `incident_keys`, migration 0019). Verification and the standalone script recompute them from the database or an export and name the record and field. Existing records are committed once at the first start. The brief's "append-only fact versions" are not built: the chain is the version log, as hashes. | `test_h4_*`, `test_record_commitments.py` |
| H5 (I) | **Fixed (Phase 3)** | Hash format 4: an incident's events keep their summary and payload encrypted (AES-256-GCM, a content key per incident) in `audit_content`, and the chain holds only `content_mac`, an HMAC under the incident's hash key (`app/audit/content.py`, migration 0020). The random per-event salt stays in the row; what makes the hash unguessable after erasure is the incident's key, which is destroyed. Erasure (owner answers 16 to 18) asks a compliance user for a legal basis and a note, needs a different person's agreement, clears the incident's records, deletes its keys and content, and appends `incident.erased`. Retention periods per record type are set in Settings and only list what is due (answer 15). Older events are untouched: an `audit.transition` record, signed when a checkpoint key is set, starts format 4 (answer 3: test data only). | `test_h5_*`, `test_audit_content.py`, `test_erasure.py` |
| H6 | **Partly solved** | One confirmed run gives each applicable regime its own clock, so DORA and GDPR together work (tested). DORA versus NIS2 is decided per entity with a stored reason, and an admin can override it with a reason. Missing: per-regime obligation records with their own anchor and lifecycle. One confirmation covers all regimes, and closure is per incident. | `test_h6_*` |

## Medium

| ID | Status | Notes |
|---|---|---|
| M1 | Fixed (Phase 3) | New events use hash format 3: SHA-256 over RFC 8785 canonical JSON, with the format named in what is hashed and the algorithm stored per event (`hash_alg`). Checkpoints are format 2 and name `sig_alg` and `hash_alg`; exports are `corvin-audit-export/3`. `tests/fixtures/audit_vectors.json` holds vectors that `scripts/check_audit_vectors.mjs` (JavaScript, run in CI) recomputes; the RFC's own vectors are checked too. Format 1 and 2 events and format 1 checkpoints are untouched and still verify (migration 0018 only adds a column). |
| M2 | **Fixed (Phase 3)** | A separate signer (`scripts/audit_signer.py`, standard library only) can hold the key on another host: the app sends the chain's end with a bearer token, checks the answer against the pinned `AUDIT_SIGNER_PUBLIC_KEY`, and the signer keeps its own log and refuses a chain that moved back (events deleted) or a signed event whose hash changed. Key rotation: every checkpoint names its key, the trail records a key change (`previous_key_id`), `AUDIT_PREVIOUS_PUBLIC_KEYS` lists earlier keys in exports, the verifier takes one `--public-key` per key and picks by key ID; the procedure is in `docs/audit-signer.md`. A checkpoint is asked for right after a committed confirmation, submission or closure, and the loop wakes at once. Destinations: https only (plain http only to loopback), no link-local, multicast, unspecified or reserved addresses (also after a DNS lookup), no credentials in the URL, no redirects (`app/audit/delivery.py`). Phase 0 finding: the key was in an environment variable on the app host, checkpoints carried a `key_id` but had no rotation, came only every 15 minutes, and the webhook accepted any URL. | `test_checkpoint_signer.py` |
| M3 | **Fixed (Phase 3)** | With `AUDIT_TIMESTAMP_URL` and `AUDIT_TIMESTAMP_CA_FILE` set, an RFC 3161 authority stamps the hash of every signed checkpoint (`app/audit/timestamp.py`, with `tsp-client`). A stamp is kept only if it covers this checkpoint, answers this request, leads to the pinned certificate and agrees with the checkpoint's time within 5 minutes; without one the checkpoint is still stored, and the next pass tries again. Checkpoint formats are unchanged: the stamp sits next to the signed fields. Exports are `corvin-audit-export/7`: an incident's export lists the first stamped checkpoint for each of its events. The verifier (`--timestamp-ca`) and the daily check (`VERIFIER_TIMESTAMP_CA`) check every stamp, fail on a history that was dated back or rewritten under a stamp, and name events first stamped long after their own time. Off by default; setup in [`timestamps.md`](timestamps.md). Before this, a trail made up and signed today with dates 90 days old passed every check. Tests: `tests/test_checkpoint_timestamps.py`, with OpenSSL as the authority and one real stamp from Sectigo's qualified service. |
| M4 | **Fixed (Phase 3)** | Two roles. `python -m scripts.migrate` runs the migrations as the owner (`MIGRATION_DATABASE_URL`), creates the app's role when it may, gives it only the privileges listed per table in `app/db_roles.py` (audit events: read and add), and checks it by signing in as it. The app checks its own role at startup: production refuses a role that could switch off the triggers (superuser, owner of the audit tables, their trigger functions, the schema or the database, `CREATEROLE`, `CREATE`, `session_replication_role`) and refuses the owner's login in its environment; elsewhere it warns. Docker Compose has a one-shot `migrate` service, and the web app and worker never get the owner's password. CI starts the stack and checks this, and the Postgres suite now runs the whole app as the restricted role. Setup: `docs/database-roles.md`. Phase 0 finding: one database URL; the app's role owned the tables (in Compose it was a superuser) and could disable the triggers, delete events and drop the table. | `test_database_roles.py` |
| M5 | **Fixed (Phase 3)** | Exports are `corvin-audit-export/6` and carry a manifest (`corvin-export-manifest/1`): scope, incident, event count, highest sequence number and the chain's end, signed with the checkpoint key, by the app or by the separate signer (`POST /sign-manifest`). The verifier fails when the file and its manifest differ, and says when completeness is not shown (no signature, or an export from before manifests). It also checks the timeline people read against the events, which it did not do before: an edited timeline used to pass. The JavaScript vectors cover the manifest. It is Corvin's statement of what it handed over; proofs of inclusion stay in section 7. Tests: `tests/test_export_manifest.py`. |
| M6 | **Fixed (Phase 3)** | `scripts/daily_verify.py` runs on another host, collects the trail with a token that opens nothing else, runs the verifier, and compares the trail with its memory of the last good check. It writes an HTML report for non-engineers, alerts a webhook and stderr when the check fails or could not be done, and calls a heartbeat URL when it passes. Every export of the trail is logged (`audit.exported`) with who, what, when and the file's SHA-256, and stays readable after an erasure ([`routine-verification.md`](routine-verification.md)). Tests: `tests/test_routine_verification.py`. |
| M7 | Not addressed | Facts are plain values with no provenance. |
| M8 | **Fixed (Phase 2)** | Confirm, record as submitted and close first take the incident's row lock (a no-op update, as the audit chain head does; on SQLite the database write lock) and reload what the request read, so a second request waits for the first and checks what it left. Confirming the run that is already the incident's settled decision records nothing; closing a closed incident records nothing; recording a draft already recorded as submitted is refused, and the page shows that as a notice rather than an error. No idempotency keys: the state itself tells a repeat apart, which is the simpler thing (`tests/test_idempotent_actions.py`). Phase 0 finding: confirming the same run twice appended a second confirmation, and two requests racing could both close an incident or record a submission. |
| M9 | Not addressed | Each step is its own transaction; there is no multi-step resume. |
| M10 | Not addressed | No incident links and no root-cause field. |
| M11 | **Fixed (Phase 1)** | The owner decided (18 December 2026) that one fact answers both halves of Article 8(1): successful, malicious and unauthorised access meets the critical-services criterion and Article 9(5)(b), so on its own it makes the incident major; "may result in data losses" is not asked separately. That was already the code's behaviour and is now pinned by `test_m11_malicious_access_alone_is_major`. The question now says access through an ICT third-party service provider counts, as the brief describes the Q&A. ESA Q&A 2026_7779 itself has not been read here (its site is not reachable from this environment). Phase 0 finding: the behaviour was in place; the field text did not mention access through an ICT provider. | `test_m11_*` |
| M12 | Partly solved | The early-warning template copies the sender-controlled description verbatim, with no "suspicion" marking and no guidance against naming an attacker. Its placeholder text also hard-codes "24h from awareness", which is wrong for Finland (C7). |

## Missing flows (L)

All **not addressed**: DORA recurring incidents (the v2 rules say so), client notification, reclassification to
non-major, monthly updates, NIS2 intermediate and progress reports (`nis2.py` says so), notices to service
recipients, a GDPR register with reasons for non-notification, an Article 34 task (today it is an advisory),
processor mode, structured DORA fields, the delay notice, and combined submissions (one draft per stage).

## Clock table and weekend rule

| Row | Status |
|---|---|
| DORA initial | Fixed: runs from the first confirmed major call (C1) |
| DORA intermediate, 72h from the initial actually sent | Already solved (projected and marked provisional until sent) |
| DORA monthly update | Not addressed |
| DORA final, 1 month from the latest intermediate | Already solved |
| NIS2 early warning 24h and notification 72h from awareness | Already solved for the Directive text; the 24h notification for trust service providers is not addressed |
| NIS2 final, 1 month from the notification submitted | Already solved; progress report for ongoing incidents not addressed |
| Finland rows | Fixed: NIS2 from detection (Act 124/2025 s. 11(2)), final report s. 13 (C7) |
| GDPR authority 72h | Already solved; the register for unnotified breaches is not addressed |
| GDPR individuals: no hours shown | Already solved (regression test added) |
| GDPR processor to controller | Not addressed |
| Weekend rule: noon next working day, local time, bank holidays | Already solved, with tests |
| Article 5(5): no relief for initial and intermediate; final keeps it | Already solved, with an explicit test (`test_excluded_entities_keep_weekend_deadlines_for_initial_and_intermediate_only`) |
| Authority withdrawing relief as a profile setting | Not addressed |
| NIS2 and GDPR hour deadlines do not move | Already solved (the rule is DORA-only; tested) |
| Alert on the stricter reading of month-based deadlines | Not addressed |

## Keep-list (section 2)

Every item exists and has tests, including the separate detection and awareness times, "unknown" not "no",
versioned rules, sign-off before drafts, the DORA arithmetic, the weekend rule, deduplication, locked
drafts, the audit triggers (Postgres), Ed25519 checkpoints, the offline verifier, per-incident export and
the sign-off reminder. Phase 0 adds two regression tests: no 72-hour deadline for notifying individuals,
and no draft without a named confirmation.

## Existing tests a fix will have to change

- `tests/test_weekend_rule.py::test_incident_clocks_use_the_settings` changed the settings *after*
  confirmation and expected the deadline to follow them. That is what C2 said was wrong; it is now
  `test_incident_clocks_use_the_settings_in_force_at_confirmation`.
- Many tests feed `awareness_at` through the webhook and expect it on the incident (`DEMO_WEBHOOK_PAYLOAD`).
  H2 makes awareness a human decision, so those fixtures will need a confirm step.

## Where the code and the brief disagree

- The brief calls C8 unchecked ("check first"). Part of it exists (the sign-off reminders), so it is
  partly solved, not missing.
- The brief says the reminder loop "runs in the web process". That was the default, but a cron mode
  existed (`REMINDER_INTERVAL_SECONDS=0`). Since H3 a separate worker also runs it.
- Letter K is used twice, for C6 and H3. Please check against the original list.
- The brief asks for CSRF protection (C5) and MFA (gaps). The earlier code-review task listed "CSRF tokens"
  and "MFA or SSO" under "DO NOT ADD NOW". That list was for that task, so I need your call.

## Legal checks still to do before Phase 1 encodes anything

Ground rule 8 and the earlier instruction ("check the legal points against the official texts") apply.

- Finland Act 124/2025 sections 11 to 14 (C7): read on Finlex on 18 December 2026; the brief's reading holds.
- NIS2 Directive Article 41(1), "apply those measures from 18 October 2024" (the Directive row's effective
  date in `app/clocks/nis2.py`): not re-read, because EUR-Lex refuses automated access.
- ESA Q&A 2026_7779 (M11): not yet read. The owner's decision settles the question; the ICT-provider wording follows the brief.
- The NIS2 Directive and GDPR rows of the clock table: the brief took them from the reviews.

## Section 9 and the gaps, briefly

- README: already says "tamper-evident, not tamper-proof". It still calls Corvin an "incident-response
  orchestrator", which the brief wants changed. *Done 20 December 2026:* it now calls Corvin the
  compliance system of record beside security operations and opens with the problem, a screenshot, a
  five-minute start and the known limits.
- LICENSE exists. There is no SECURITY.md, threat model or decision records. *Done 20 December 2026:*
  `SECURITY.md` and `docs/threat-model.md`; decision records are still to do.
- CI runs tests, lint, a coverage floor and pip-audit. It has no type checks and no secret scanning, and
  the verifier runs only inside tests.
- Backups: done (`docs/backup-and-restore.md`, a tested restore including the checkpoint check).
- Session expiry (8 hours) and login lockout exist; MFA does not. Read access is not logged. There is no
  offline fallback.
- Hostile content: Jinja autoescaping is on, there is no CSV export, and the LLM only polishes text (a
  guard stops it changing facts). It never decides reportability.

## Questions for the owner (section 11, plus Phase 0)

Answers so far are in **bold**.

1. One legal entity per deployment, or a group? **One legal entity per deployment.**
2. How should second-person approval work when only one person is on duty? **The emergency path: one person
   proceeds with a reason, it is flagged and reviewed afterwards.**
3. Does any existing database contain real personal data? **No.**
4. Which entity type and country should the demo target (a Finnish NIS2 company, a Finnish bank)? **A Finnish
   bank (credit institution, FI, DORA and GDPR).**
5. Is there a date by which this must be presentable? **No date.**
6. Letter K covers both C6 and H3 in the brief. Does that match your original list? (open)
7. CSRF tokens and MFA were "do not add now" in the earlier task. Are they in scope now? (open; not added)
8. M11: should "may result in data losses" be its own fact, or does malicious access alone stay major? **Malicious
   access alone stays major.**
9. C8: may an incident be closed while nobody has confirmed its classification? Today it can, which ends its
   provisional deadlines and reminders. The alternative is to require a confirmed classification (even "not
   reportable") before closing, or the C4 exception path. (open; closing stays allowed)
10. H1: who approves the final text before it is sent? **One compliance user: anyone allowed to record
    submissions approves it; the second person's check on the recorded submission (C6) still follows.**
11. H3: who gets an unacknowledged reminder? **Configured contacts: admins set a deputy and a management email
    or Slack webhook in the environment; anyone signed in acknowledges on the incident page.**
12. H2: who confirms or adjusts the awareness time of an incident from a webhook? **Anyone who edits facts
    (analyst, compliance or admin), by name, as today; moving it later still needs the C6 check.**
13. H2: what happens to the shared `WEBHOOK_TOKEN`? **Remove it: only signed per-source calls are accepted; the
    demo sender script and the demo seed get a demo source with its own secret.**
14. H1: when the authority rejects a report, should the clocks that run from it (DORA's intermediate report
    after a rejected initial notification) restart from the corrected one? Corvin keeps them on the rejected
    report, the earlier and stricter reading, and opens the rejected report's own milestone again. (open)
15. H5: how long is each kind of record kept, and is anything erased automatically? **The owner sets a period
    per record type in Settings, unset until filled in. Records past their period are listed for a person to
    erase; nothing is erased automatically.**
16. H5: who may erase an incident? **A compliance user asks and a different person agrees, as with the C6
    checks. There is no emergency path.**
17. H5: which legal bases can an erasure name? **A fixed list plus a required note: the retention period ended
    (GDPR Art. 5(1)(e)), an erasure request was upheld (Art. 17(1)), personal data entered by mistake
    (Art. 5(1)(c)). The owner is to check the articles.**
18. H5: do staff names stay after an erasure? **Yes: actor labels stay; erasure removes the incident's
    content, not who did what.**
