<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/static/brand/corvin-logo-white.png">
    <img src="app/static/brand/corvin-logo.png" alt="Corvin" width="220">
  </picture>
</p>

# Corvin

**The compliance system of record beside your security operations.** Corvin
takes incidents from a SIEM, EDR or a manual form, works out whether DORA, NIS2
or GDPR reporting applies, runs the legal deadline clocks, drafts the
notifications, and keeps a tamper-evident record of decisions and actions. It
does not contain or fix incidents: your incident-response tools keep doing that.

> Corvin is decision support. A named person confirms every classification
> before any clock or draft counts, and the shipped rules need sign-off from
> your own legal team before real use.

[![CI](https://github.com/el1tino/Corvin/actions/workflows/ci.yml/badge.svg)](https://github.com/el1tino/Corvin/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688)
![Ruff](https://img.shields.io/badge/lint-ruff-261230)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

![Corvin dashboard](docs/screenshots/dashboard.png)

## At a glance

- **Rules as data.** DORA (Delegated Regulation 2024/1772), NIS2 and GDPR rules
  live in versioned YAML, each rule citing its article. Every result says which
  rules fired and which facts are still missing.
- **Deadline clocks that hold up.** Each clock runs from the right legal event,
  keeps the rules in force when it started, is marked provisional until a
  person signs off, and applies the DORA weekend and bank holiday rule and the
  Finnish NIS2 law.
- **A second person for the risky calls.** A borderline "not reportable", a
  recorded submission, a clock override and an erasure each need someone else
  to agree.
- **Evidence, not just logs.**
  - The audit trail is hash-chained in RFC 8785 canonical form.
  - Signed checkpoints can come from a separate signer, with key rotation.
  - The records behind each decision are committed to the chain.
  - A standalone script lets anyone verify an export offline.
- **Personal data that can be erased.** Incident content is encrypted with a
  key per incident; erasing destroys the keys, and the chain still verifies.
- **Tested.** Over 900 tests on SQLite and Postgres with 97% coverage, plus a
  JavaScript cross-check of the hash format, all in CI.

## Try it in five minutes

```bash
cp .env.example .env
docker compose up --build
CORVIN_URL=http://localhost:8000 python scripts/phishing_scanner_webhook_client.py
```

Open <http://localhost:8000> and log in as `compliance@corvin.demo` with the
password `CorvinDemo!2026`. The bank (Korppi Bank Oyj) and all its data are
synthetic. Confirm the awareness time, run classification, confirm it, and
watch the deadline clocks appear. More: [Quick start](#quick-start) and the
[ten-minute demo](#ten-minute-demo).

## Known limits

- **Decision support, not legal advice.** The thresholds are a starting point
  and need legal sign-off.
- **One organisation per deployment.** Sign-in is email and password, with no
  two-factor or single sign-on yet.
- **Tamper-evident, not tamper-proof.** Whoever controls the app, the database,
  the signer and every checkpoint store could re-sign history. Outside
  timestamps (RFC 3161) are planned.
- **Some reporting flows are not built yet.** For example: DORA reclassification
  and client notices, NIS2 progress reports, and a register of every GDPR
  breach. See [docs/roadmap.md](docs/roadmap.md).

The full list is under [Scope and honest limitations](#scope-and-honest-limitations).

**Contents:** [The problem](#the-problem) · [What it does](#what-it-does) ·
[Architecture](#architecture) · [Design decisions](#design-decisions-worth-a-look) ·
[Quick start](#quick-start) · [Webhook contract](#webhook-contract) ·
[Configuration](#configuration) · [Development](#development) ·
[Limitations](#scope-and-honest-limitations) · [Security policy](SECURITY.md) ·
[Threat model](docs/threat-model.md) · [Roadmap](docs/roadmap.md)

---

## The problem

When a fintech is breached, three EU regimes may apply at once, and they
disagree on what counts, who to tell, and when the clock started:

| Framework | Reportable when... | Clocks | Runs from |
|---|---|---|---|
| **DORA** (Reg. 2022/2554) | Major under Delegated Reg. 2024/1772 Art. 8: critical services affected AND either malicious unauthorised access or two or more Art. 9 thresholds (clients/counterparts/transactions, reputation, duration/downtime, geography, data loss, economic impact) | Initial **4h** · Intermediate **72h** · Final **1 month** (Delegated Reg. 2025/301 Art. 5) | Classification as major (capped at 24h from awareness unless classified later), then *the previous report actually sent* |
| **NIS2** (Dir. 2022/2555) | Severe operational/financial disruption, or considerable damage to others | Early warning **24h** · Notification **72h** · Final **1 month** (Art. 23(4)) | Awareness by the Directive; detection in Finland (Act 124/2025 s. 11(2)). The final report runs from the notification actually submitted |
| **GDPR** (Art. 33 and 34) | Personal data breach not unlikely to risk individuals | Supervisory authority **72h** · Data subjects *without undue delay* if high risk | Awareness |

One incident can be reportable under more than one regime at the same time:
a DORA major incident can also be a GDPR personal data breach. For financial
entities covered by DORA, NIS2 incident reporting gives way to DORA (NIS2
Art. 4(1)), so which regimes apply depends on the entity. Existing GRC tools are registers someone types into after the fact. Corvin is
the bridge from the SOC: intake, classification, and deadline math happen
automatically; a **named human** confirms before anything becomes authoritative;
the tool drafts and exports, and a person submits.

## What it does

1. **Intake.** One documented JSON webhook any SIEM/EDR/scanner can post to, plus a manual form.
   Each sending system signs its calls with its own secret, and the source
   is whoever's secret verified, never what the payload says. The same
   alert sent twice (same source and `source_reference`) returns the
   existing incident and logs the repeat delivery without touching its
   facts, also when the two arrive at the same moment.
2. **Classification.** A transparent, versioned, *rules-as-data* engine returns
   `reportable` / `not_reportable` / `needs_human_input` per framework, with
   which rules fired and which facts are still missing, in plain language.
   DORA follows Delegated Regulation 2024/1772 Articles 6, 8(1) and 9 (ruleset
   version 2; incidents classified under version 1 keep it). Only the regimes
   that apply to the entity are evaluated: for a financial entity under DORA,
   NIS2 shows as "not applicable, DORA applies instead" unless an admin records
   an override for national rules. With no entity type set, all three are
   evaluated and a warning says so.
3. **Sign-off.** Nothing downstream is authoritative until a named user confirms
   the classification. Editing facts after a run invalidates it.
4. **Clocks.** Statutory deadlines per framework, computed in UTC from the
   correct start moment for each regime, displayed in the customer's timezone.
   A DORA deadline on a weekend or bank holiday in the entity's member state
   moves to noon of the next working day (2025/301 Art. 5(4)), except the
   initial and intermediate reports of the entities Art. 5(5) excludes; the
   reason is shown next to the deadline. NIS2 clocks follow the country's
   law: Finland's Cybersecurity Act 124/2025 runs both from detection, other
   countries follow the Directive (from awareness) and the page says their
   national law is not encoded, and with no country set the clock runs from
   the earlier of the two and says so. Changing the detection or awareness
   time is recorded with the old and new value.
5. **Drafts.** Authority-specific notifications filled verbatim from the
   incident's own data; anything unknown is a visible `[PLACEHOLDER]`. Exported
   as DOCX/PDF. A named compliance user approves the final text once no
   placeholder is left; recording it as sent anchors the follow-up clocks and
   locks that draft: a correction is a new version. Optional AI polish may
   reword prose only; it is shown as a diff and must be accepted by a named
   person before export.
6. **Audit trail.** Every write, run, sign-off, draft, export and submission is
   an append-only, hash-chained event that keeps a tamper-evident record of
   decisions and actions, with a SHA-256 of every draft text and exported
   file. An Audit page shows the whole trail,
   account and settings changes included, with search and filters; one click
   recomputes every hash and records who checked and what they found. The full
   trail, or one incident's, downloads as a JSON file an auditor can check
   without Corvin using `scripts/verify_audit_export.py`, and signed
   checkpoints kept outside the database show whether events were deleted.
7. **A dashboard that answers "what needs me?"** Summary tiles count what's
   overdue, due within 24 hours, awaiting sign-off and not yet classified, and
   each one filters the list. Incidents are ordered by urgency, each shows the
   next deadline as "overdue by 3h" or "in 3h 59m", and each names the one
   next action ("Confirm classification", "Submit DORA initial notification").
   A deadline met by a recorded submission stops counting. On a phone, rows
   become cards with the deadline and the action first. A search box finds
   incidents by title, description, source or ID, and long lists are paged:
   closed incidents are counted and paged in the database, so the page stays
   fast as history builds up.
8. **Settings for admins.** Authorities, entity, entity type, the regimes that
   apply, and display timezone are edited in the app, validated (an unknown
   timezone is rejected instead of breaking every page) and audited field by
   field. The admin's half of the data-residency control lives here too, with
   a plain-language result ("Blocked: no admin has confirmed non-EU drafting").
9. **Reminders, so nobody has to be watching.** As a statutory deadline
   approaches (halfway through its time limit, 2 hours and 30 minutes before,
   by default) and if it passes, Corvin posts to Slack (or any
   Slack-compatible webhook) and/or sends an email, once per stage, and
   records each delivery in the audit trail. While a classification is not
   confirmed no deadline reminder goes out; instead Corvin escalates
   "classification not confirmed" 12 hours and 4 hours (by default) before the
   earliest provisional deadline, and when it passes, and flags an open
   incident with no awareness time. Messages leave out the incident title by
   default, since a chat or mail provider may sit outside the EU. Item 19
   covers what happens when a channel fails or nobody reacts.
10. **Accounts managed in the app.** Admins add people, change roles, reset
    passwords and deactivate accounts from a Users page, every change audited
    (never the password itself). A password an admin sets is one-time: its
    owner must choose their own before anything else opens. The
    last active admin can't be demoted or deactivated, so an organisation can't
    lock itself out, and a production deployment gets its first admin from
    `scripts/create_admin.py`.
11. **Closing never drops a live deadline.** An incident with open statutory
    deadlines can't be closed (the API answers 409 with the list). A compliance
    user can close it anyway with a reason from a fixed list and a written
    justification; it then appears under "Closed with exceptions" and its
    deadline reminders keep running. One permission policy
    (`app/services/permissions.py`) covers the API, the dashboard and the
    services, and a test walks every route for every role.
12. **Deadlines run from recorded events, under a frozen profile.** The DORA
    initial clock starts at the first confirmed run that called the incident
    major, not at whichever run is newest, and the page shows how long that
    call took after awareness. The regulatory profile (member state, entity
    type, frameworks) is frozen when a classification is first confirmed, so
    changing the settings later doesn't move a live deadline. A compliance
    user can correct an incident's profile with a written reason; the
    correction is versioned in the trail. Every clock says what it runs from,
    under which rule and profile version, and each change to a computed
    deadline is kept as a numbered version with its trigger.
13. **New facts reopen a confirmed decision when they matter.** After
    confirmation, a change to the facts is compared with the confirmed
    decision. If a regime's result changes, a criterion becomes met or stops
    being met, or the EU Member States affected, malicious access or GDPR
    high risk change, the rules run again on the new facts, the incident goes
    back to awaiting sign-off with a review due in 4 hours, and an alert
    naming the owner of the decision goes out. The confirmed decision keeps
    governing the deadlines until someone confirms a run again; the trail
    says whether they re-confirmed or replaced it. A repeat alert never
    overwrites the facts: what it sent waits as a proposal to accept or to
    reject with a reason. An incident under review can't be closed.
14. **A provisional deadline before anyone decides.** Until a person confirms
    a classification, the incident page, the dashboard and the API show
    provisional deadlines: the earliest each first report can fall if the
    incident is reportable (DORA's initial notification 24 hours after
    awareness, NIS2's by its country's rule, GDPR's 72 hours), in local time
    and UTC, for every regime the settings say applies, whatever an
    unconfirmed run found. They are marked "provisional", never "overdue",
    and sort the dashboard without counting as statutory deadlines. The page
    lists the facts still missing that could change an open outcome, and
    reminders escalate 12 hours after awareness, again at 20 hours and when
    the 24 hours pass (for DORA; from detection for Finnish NIS2).
15. **A second person checks a "not reportable" that could hide a
    deadline.** Confirming that a regime is not reportable although one of
    its criteria is met, or dropping a regime the confirmed decision found
    reportable, needs a written reason and a check by someone else: not the
    person who decided, nor whoever created the incident. The decision
    applies at once, so no clock ever waits for the check; until it is done
    that regime keeps its provisional deadline, the incident can't be closed,
    and the team gets an alert (who decided and which regime, never the
    reason). If the checker disagrees, they say why and the decision goes
    back under review. When nobody else is on duty, one person can settle the
    check alone with a reason: it is flagged and alerted, no longer blocks
    closing, and waits for someone else's review afterwards. Recording a
    notification as submitted works the same way: the clocks that run from
    it start at once, but its milestone stays open (reminders, dashboard,
    closing) until someone who neither recorded it nor confirmed the
    classification checks that it reached the authority. If they disagree,
    it stops counting and a correction can be recorded.
16. **A second person checks a change that would loosen a deadline.**
    Correcting an incident's regulatory profile, or its detection or
    awareness time once the classification is confirmed, in a way that
    would make a deadline still to meet fall later or disappear, or stop a
    regime applying, needs a reason and waits for someone else's check
    before it applies. So does a Settings change that stops a regime
    applying, once applicability has been set up (another admin checks it).
    The page shows what the change would do ("GDPR supervisory authority
    notification: due 2026-03-13 08:15 UTC, would be 2026-03-13 20:00
    UTC"). Until the
    check, the current values and their earlier deadlines stay, so the check
    can never cause a late filing; a change that only brings deadlines
    forward applies at once. Agreeing applies it. Disagreeing discards it.
    The emergency path applies it at once, flagged for review; a
    disagreement after that undoes it. A held change whose starting values
    changed meanwhile lapses instead of applying.
17. **A recorded submission is evidence.** A draft goes from drafted to
    approved, sent, and accepted or rejected by the authority. Only approved
    text with no placeholder can be recorded as sent, with the time the
    authority shows (not the time of the click, never in the future), the
    SHA-256 of the exact file sent (the export Corvin made, or an uploaded
    file; only the hash is kept) and the authority's reference or receipt.
    A time more than 15 minutes before it is recorded, or a missing
    reference where Settings say the authority always gives one, is still
    recorded but marked unverified until the authority's answer brings a
    reference or receipt. The follow-up clocks run from the authority's
    time. A rejection opens that deadline again until a correction is sent;
    the clocks that run from the rejected report keep running from it.
18. **A sender only claims its times.** The detection and awareness times an
    alert carries are kept as the sender's claims next to the moment it
    arrived. The awareness time starts at receipt until a named person
    confirms it or gives the right one on the incident page (taking the
    sender's time is one click); moving it later on a confirmed incident
    still waits for a second person. Every webhook call, refused or not, is
    logged with its source, time and body hash, and an invalid payload from
    a known source is kept for a person to look at, on the Audit page.
19. **A reminder cannot fail silently.** Each channel is delivered and
    retried on its own (after 1, 2, 4... minutes); one that keeps failing
    tells the other channels and management, and the dashboard says so.
    Anyone signed in acknowledges reminders on the incident page; nobody
    did within 15 minutes, and they go to the deputy contact, then
    management. A separate worker sends them while the web app restarts, a
    lease in the database keeps two processes from sending the same one,
    and each run calls a heartbeat URL so an outside monitor notices when
    runs stop.
20. **A double click records once.** Confirming a classification, recording
    a submission or closing an incident a second time, from a double click,
    a retried request or two people on the same page, records nothing more.
    The second request waits for the first and then finds the work done;
    a second submission of the same draft is refused with a notice.
21. **Personal data can be erased, and records past their time are listed.**
    An admin sets a retention period per kind of record in Settings (closed
    incidents, quarantined webhook payloads); none is set until someone fills
    it in. Records past their period are listed on the Audit page for a
    person to erase: nothing is erased automatically. A compliance user asks
    for a closed incident to be erased, naming one of three legal bases (the
    retention period ended, GDPR Art. 5(1)(e); an erasure request was upheld,
    Art. 17(1); personal data entered by mistake, Art. 5(1)(c)) and writing a
    note, and a different person must agree; there is no emergency path.
    Erasing clears the incident's text, facts, drafts and checks, destroys its
    audit keys, and is itself an audit event with its basis. Staff names, the
    deadlines and who did what stay, and the chain still verifies.

<p align="center">
  <img src="docs/screenshots/classification.png" width="49%" alt="Classification reasoning per framework">
  <img src="docs/screenshots/clocks.png" width="49%" alt="Deadline clocks">
</p>
<p align="center">
  <img src="docs/screenshots/settings.png" width="62%" alt="Admin settings page">
  <img src="docs/screenshots/dashboard-phone.png" width="22%" alt="Dashboard on a phone">
</p>
<p align="center">
  <img src="docs/screenshots/audit-trail.png" width="85%" alt="Audit trail page after verifying the chain">
</p>

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        W[SIEM / EDR / phishing scanner] -->|POST /webhook/incidents| API
        H[Analyst form] --> API
    end
    API[FastAPI] --> S[services]
    S --> RE[rules_engine<br/>pure Python + YAML rules]
    S --> CL[clocks<br/>pure Python, UTC]
    S --> DR[drafting<br/>Jinja2 templates, optional LLM polish]
    S --> AU[audit<br/>hash chain]
    S --> DB[(PostgreSQL)]
    AU --> DB
    DB --> UI[Dashboard<br/>server-rendered]
    DR --> EX[DOCX / PDF]
```

```
app/
  rules_engine/   classification logic; rules are versioned YAML data, not code
  clocks/         deadline arithmetic per framework (no web/DB deps)
  audit/          hash-chaining + verification (no web/DB deps) and the DB service
  drafting/       templates, deterministic renderer, EU-gated LLM client, exporters
  services/       orchestration: the only layer that mutates state or writes audit events
  api/            JSON routes + the HTML dashboard (both call the same services)
  models/         SQLAlchemy ORM · migrations/  Alembic · tests/  about 400 tests, 6 realistic fixtures
```

The two packages that carry the domain logic, `rules_engine` and `clocks`,
have no FastAPI, SQLAlchemy, or network dependency and are tested in isolation.
Everything else is a thin layer around them.

## Design decisions worth a look

- **Rules are data.** Thresholds live in [`app/rules_engine/rules/*.yaml`](app/rules_engine/rules)
  with a `version`; each classification run records which version it used and a
  snapshot of the facts it saw, so tuning a rule never rewrites history. The
  engine is three-valued: a missing fact is an *unanswered question*, not a `False`.
- **Three timestamps, not one.** `detected_at`, `awareness_at`, and
  `classification_confirmed_at` are separate columns because the regimes
  disagree on which one starts the clock. All arithmetic is done in UTC, so a
  4-hour window that spans a DST change is still exactly 4 hours, and only
  display is localized ([`app/clocks/utils.py`](app/clocks/utils.py)).
- **DORA's 24h cap, and what happens after it.** Initial notification is due
  4h after classification as major (the first confirmed run that called it
  major) *but* no later than 24h after awareness; the clock
  takes the earlier and says so. Classified as major more than 24h after
  awareness, it is due 4h after classification (2025/301 Art. 5(2)), so a
  deadline is never one that had already passed. Intermediate reports run from
  the initial notification actually sent and the final report from the latest
  intermediate report sent, so a human "records as submitted" and the
  provisional projection becomes the real deadline. NIS2's final report runs
  from the incident notification actually submitted (Art. 23(4)(d)).
- **Weekends and bank holidays, with the reason on screen.** A DORA deadline
  on a Saturday, Sunday or national bank holiday in the entity's member state
  moves to noon the next working day in that state's time zone. Credit
  institutions, central counterparties, trading venues and entities
  identified under NIS2 Art. 3 don't get this for initial and intermediate
  reports (2025/301 Art. 5(5)); everyone gets it for the final report. With no
  entity type set, Corvin assumes the stricter rule and says why.
- **Deterministic-first drafting.** The LLM never decides what the facts are.
  Jinja2 fills every field from the incident and marks gaps as `[PLACEHOLDER]`;
  the model may only polish prose. Its output is rejected if the placeholder
  set or any field line changes, or if the prose loses or alters a number,
  date, name, identifier or negation ([`app/drafting/polish_guard.py`](app/drafting/polish_guard.py)).
  Accepted polish still needs a named person to accept the diff before export.
  No API key configured? Drafting still works. That is a supported mode, not a fallback.
- **EU data residency is decided by the endpoint, not a label.** A provider
  counts as EU only when the endpoint the SDK client really connects to
  guarantees EU processing; today that is Claude on Google Vertex AI with
  `VERTEX_REGION=eu`. The Claude API has no EU-only option, so it, and any
  other endpoint, gets incident data only when the deployment permits it
  (`ALLOW_NON_EU_LLM=true`) *and* an admin confirms it in Settings, a change
  recorded in the audit trail. Either key alone keeps drafting on the
  templates. Each external call is logged with provider, endpoint, model and a
  SHA-256 of what was sent and received, never the content, and the same
  record goes into the draft's audit event
  ([`app/drafting/llm_client.py`](app/drafting/llm_client.py)).
- **Tamper evidence in five layers.**
  - *The chain.* Each event gets a random salt and a body hash over all its
    fields (who, what, when, sequence number, payload). Its chain hash covers
    the previous hash, the sequence number and that body hash. So an
    incident's export can carry the whole chain, as hashes only, and still
    reveal nothing about other incidents; `scripts/verify_audit_export.py`
    (standard library only) checks it on its own. Both hashes are SHA-256
    over RFC 8785 canonical JSON (hash formats 3 and 4), and every event records
    its format and algorithm (`hash_alg`), so another implementation can
    recompute them: `scripts/check_audit_vectors.mjs` does it in JavaScript
    against the test vectors in `tests/fixtures/`, and CI runs it. Values
    RFC 8785 cannot represent exactly (a non-finite number, an integer above
    2^53 - 1) are refused: facts at intake, naming the field, and any other
    payload before anything is written. Events written in the
    older formats (hash format 1, and format 2's sorted-key JSON) keep their
    hashes and still verify, and no event may use an older format than the
    one before it.
  - *The records behind decisions.* Every insert or change of an incident
    (facts, raw alert, detection and awareness times included), a
    classification run (the facts it saw and its results), a draft or an
    incident's second-person check is committed to the chain in the same
    transaction: a `records.committed` event holds an HMAC-SHA-256 of each
    field, keyed with the incident's own secret, never the values. A session
    hook does it for every write through the app
    ([`app/audit/records.py`](app/audit/records.py)), so a raw SQL edit,
    insert or delete is the only kind that is not committed, and
    verification recomputes the hashes from the database and names the
    record and the field that differ. Exports carry the records and the
    incident's key, so the standalone script checks them too. Records that
    existed before this are committed once at the first start.
  - *Content that can be erased.* From hash format 4 on, an event about an
    incident keeps no text in the chain. Its summary and payload are
    encrypted with AES-256-GCM under the incident's own content key, in a
    separate table, and the chain holds only a keyed hash of them
    (`content_mac`, HMAC-SHA-256 under the incident's hash key).
    Verification decrypts each event and checks it against that hash, so a
    changed, swapped or deleted content row is named. Erasing an incident
    destroys both keys and the encrypted rows: the chain still verifies, and
    the content, and the per-field hashes of its records, can no longer be
    read or guessed. The first format 4 event after older ones follows an
    `audit.transition` event naming the last older event, signed when
    `AUDIT_SIGNING_KEY` is set, which the verifiers require. Older events keep
    their content in the chain, unchanged
    ([`app/audit/content.py`](app/audit/content.py)).
  - *Signed checkpoints.* With `AUDIT_SIGNING_KEY` set, a checkpoint signs the
    current end of the chain with Ed25519. Kept outside the database, it
    shows when the newest events were deleted or history was rewritten,
    which a shorter but intact chain would hide. Set `AUDIT_CHECKPOINT_FILE`
    (a file on a volume the database host cannot write) and/or
    `AUDIT_CHECKPOINT_WEBHOOK_URL`, and the app signs one every 15 minutes
    and stores it there itself, skipping passes while nothing has happened
    and logging an error when the trail does not verify or a copy cannot be
    stored ([`app/services/checkpoint_job.py`](app/services/checkpoint_job.py)).
    The Audit page's download and `python -m scripts.audit_checkpoint --out FILE`
    (for cron) still work. A checkpoint is also signed right after a decision
    is confirmed, a submission recorded or an incident closed. The key can
    live on another host: a small signer ([`scripts/audit_signer.py`](scripts/audit_signer.py))
    holds it, keeps its own log and refuses to sign a chain that moved back
    or whose signed history changed, and the app checks each answer against
    the signer's pinned public key. Every checkpoint names its key, the trail
    records a key change, and the verifier takes one `--public-key` per key.
    Checkpoints go only to https addresses (plain http only to this machine),
    never to link-local, multicast or reserved addresses, and redirects are
    not followed. Setup and key rotation: [`docs/audit-signer.md`](docs/audit-signer.md).
    Backups, restores and how to check a restored
    trail against the checkpoints: [`docs/backup-and-restore.md`](docs/backup-and-restore.md).
  - *The database.* On Postgres, triggers raise an error on `UPDATE`,
    `DELETE` and `TRUNCATE` of the audit table (migration 0010). The rules
    used before ignored the first two silently and never saw `TRUNCATE`,
    which emptied the table.
- **Sign-in resists password guessing.** After 5 failed attempts an account is
  locked for 15 minutes, even for the right password; one IP is capped across
  all accounts too. Unknown email addresses lock the same way, so the response
  never reveals which accounts exist. Both sign-in forms share the throttle
  ([`app/auth/throttle.py`](app/auth/throttle.py)).
- **Forged cross-site requests are refused.** Beyond the `SameSite=Lax` session
  cookie, any form post or API write that a browser marks as coming from
  another site is rejected before a handler runs, the login form included
  ([`app/auth/origin.py`](app/auth/origin.py)). Bearer-token API calls and the
  SIEM webhook are unaffected.
- **Pages cannot be framed or injected into.** Every response carries a strict
  Content-Security-Policy (scripts, styles, images and fonts from Corvin only;
  no inline script or style attributes), `frame-ancestors 'none'` against
  clickjacking, `nosniff`, a same-origin referrer policy, `no-store` outside
  `/static`, and HSTS in production
  ([`app/security_headers.py`](app/security_headers.py)). A test keeps inline
  scripts and `style=""` out of the templates. The interactive API docs
  (`/docs`, `/redoc`) load from a CDN, so they get a wider policy of their own.
- **Signing out means everywhere.** Each token carries the user's session
  version; logging out, changing or resetting a password, a role change and a
  deactivation all bump it, so every earlier token stops working at once,
  copied ones included. The browser that changed its own password gets a fresh
  session and stays signed in ([`app/auth/deps.py`](app/auth/deps.py)).
- **One service layer, two front doors.** The JSON API and the HTML dashboard
  call identical `services.*` functions, so a webhook and a human click produce
  the same audit events.

## Quick start

```bash
cp .env.example .env          # set JWT_SECRET_KEY / WEBHOOK_SOURCES for anything beyond a demo
docker compose up --build     # Postgres, the app and the reminder worker; migrations and demo seed run on start
```

Open <http://localhost:8000> and log in with one of the seeded demo accounts:

| Email | Password | Role |
|---|---|---|
| `analyst@corvin.demo` | `CorvinDemo!2026` | analyst: confirms classifications |
| `compliance@corvin.demo` | `CorvinDemo!2026` | compliance: drafts, exports, records submissions, audit trail |
| `admin@corvin.demo` | `CorvinDemo!2026` | admin: users and customer config (authorities, timezone) |

With `APP_ENV=production` the app refuses to start on weak secrets: any placeholder the repository publishes (the built-in defaults and every value in `.env.example`, so an unedited copy is caught) and a `JWT_SECRET_KEY` under the 32 bytes RFC 7518 requires for HS256. Generate a JWT secret with `python -c 'import secrets; print(secrets.token_urlsafe(48))'` and webhook secrets as `.env.example` shows. The demo accounts are never created there either: the container skips the seed and the seed script itself refuses to run, since their password is public. Create the first admin instead, then add everyone else under **Users**:

```bash
docker compose exec web python -m scripts.create_admin --email you@example.eu --name "Your Name"
```

It asks for the password twice without echoing it (or reads `CORVIN_ADMIN_PASSWORD`, for automation). The container runs as an unprivileged user that can't modify the application code.

### Ten-minute demo

```bash
CORVIN_URL=http://localhost:8000 python scripts/phishing_scanner_webhook_client.py
```

That sends a confirmed phishing-borne data exfiltration the way an email/threat
scanner would, signed with the demo source's published secret (set
`CORVIN_WEBHOOK_SECRET` for a real one), with `personal_data_involved` already
set, so the GDPR path lights up. Then in the dashboard: confirm the awareness
time, run classification, confirm, watch three
clocks appear, generate the DORA initial and GDPR Art. 33 drafts, edit a
placeholder, approve the text, export PDF, record it as sent with the
authority's reference, download the audit trail.

## Webhook contract

```
POST /webhook/incidents
Content-Type: application/json
webhook-id: msg_2KWPBgLlAfxdpx2AI54pPJ85f4W
webhook-timestamp: 1773130500
webhook-signature: v1,<base64 HMAC-SHA256>
```
```json
{
  "schema_version": 1,
  "title": "Phishing-borne data exfiltration",
  "source_reference": "alert-12345",
  "detected_at": "2026-03-10T08:00:00Z",
  "awareness_at": "2026-03-10T08:15:00Z",
  "facts": {
    "personal_data_involved": true,
    "breach_likely_risk_to_individuals": true,
    "critical_services_affected": true,
    "malicious_unauthorised_access": true,
    "affected_clients_pct": 12,
    "downtime_minutes": 45
  }
}
```

Each sending system is listed in `WEBHOOK_SOURCES` with its own secret (two
while one is being replaced) and calls-per-minute limit. A call is signed the
[Standard Webhooks](https://www.standardwebhooks.com/) way: HMAC-SHA256, keyed
with the base64 bytes after `whsec_`, over `{webhook-id}.{webhook-timestamp}.{body}`
(the raw body as sent), base64 in `webhook-signature` after `v1,`; the
reference libraries for most languages do this. The incident's source is the
source whose secret verified. `source_system` may be left out; if given, it
must name that source (`422` otherwise). A timestamp more than five minutes
from the server's clock is refused (`401`), and the same `webhook-id` again
answers `200` with the incident it led to and changes nothing, so a sender
can retry safely. Bodies over `WEBHOOK_MAX_BODY_BYTES` (256 KiB) get `413`; a
source over its limit gets `429` with `Retry-After: 60`, and the limit is
counted in the database, so it holds across restarts and workers.

`detected_at` and `awareness_at` are the sender's claims, kept as
`claimed_detected_at` and `claimed_awareness_at` next to `received_at`. The
incident's `awareness_at` starts at `received_at`; `detected_at` is the claim,
never later than receipt, and a claim in the future is refused. A person
confirms the awareness time with `POST /api/incidents/{id}/awareness` (no body:
as it stands; or `awareness_at`, and a `reason` if it moves a deadline later on
a confirmed incident, which then answers `202` and waits for a second person).
The incident shows `awareness_confirmed_by` and `awareness_confirmed_at`.

Every call is logged with its outcome (`accepted`, `duplicate`,
`unauthorized`, `invalid`, `too_large`, `rate_limited`), the source that
signed it (none when no secret verified), the time and the SHA-256 of the
body. An invalid payload from a known source is kept for a person to look at;
nothing else of a call is kept beyond its hash. Compliance and admins read the
log on the Audit page and with `GET /api/webhook-deliveries` (`outcome`,
`source`, `limit`).

A new incident answers `201` with `"repeat_delivery": false`. Sending an alert
with the same source and `source_reference` again answers `200` with
the existing incident and `"repeat_delivery": true`; the repeat is in the audit
trail with a hash of its payload and the names of any facts that differed, and
the incident's facts are not changed. On a confirmed incident, a repeat whose
facts would change the classification puts them in `fact_proposal` and opens a
review (`review` in the response); accept them with
`POST /api/incidents/{id}/proposal/accept` or reject them with
`POST /api/incidents/{id}/proposal/reject` and a `reason`. An alert without
`source_reference` always creates a new incident.

Confirming a decision that needs a second person's check answers `422` until
the request carries a `reason`; the open check is in `approvals` on the
incident. Another person answers it with `POST /api/approvals/{id}/approve`
or `POST /api/approvals/{id}/reject` (a `note`, required to disagree), and
`POST /api/approvals/{id}/emergency` with a `reason` settles it alone.
A profile correction, a facts update with a new detection or awareness time,
or a Settings change that would loosen a deadline or stop a regime applying
answers `422` until it carries a `reason`, and then `202`: the change is held
(in `approvals` on the incident, or `held_changes` in `GET /api/config`), with
`from`, `to` and its `effects` on the deadlines, until someone approves it.

A draft is approved with `POST /api/incidents/{id}/drafts/{draft_id}/approve`
(`409` while a placeholder is left). `POST .../submitted` records it as sent
and takes `submitted_at` (the authority's time), `sent_file_sha256` (by
default the latest export of the approved text), `authority_reference` and
`receipt_sha256`; the draft comes back with `submission_verified`.
`POST .../authority-answer` takes `outcome` (`accepted`, `rejected` with a
`note`, or `receipt`), and optionally `authority_reference` and
`receipt_sha256`.

Only `schema_version` (`1`) and `title` are required. Every `facts` field is
optional; what the sender doesn't know comes back as *needs human input*
rather than a guess. The full field list is
[`app/schemas/facts.py`](app/schemas/facts.py) and the payload is
[`app/schemas/webhook.py`](app/schemas/webhook.py). The OpenAPI spec is at
`/docs` when running.

`GET /api/incidents` lists newest first and takes `q` (search), `status`
(`open` or `closed`), `limit` (default 100, at most 500) and `offset`; the total
number of matches is in the `X-Total-Count` header.

Admins manage accounts with `GET`/`POST /api/users`, `PATCH /api/users/{id}`
(any of `full_name`, `role`, `is_active`; all or nothing) and
`POST /api/users/{id}/password`. Anyone can change their own password with
`POST /auth/password`, which returns a fresh token, and `POST /auth/logout`
ends every session of the caller. While a password set by an admin is still
in use, `/auth/token` says `"must_change_password": true` and every other call
answers 403 until `POST /auth/password`.

Compliance and admins read the whole trail with `GET /api/audit` (`kind`:
`incidents`, `accounts`, `settings` or `verifications`; `q`, `limit`, `offset`;
total in `X-Total-Count`), check it with `POST /api/audit/verify` (recorded as
an event) and download it with `GET /api/audit/export`.
`POST /api/audit/checkpoint` signs and returns a checkpoint (409 when
neither `AUDIT_SIGNING_KEY` nor `AUDIT_SIGNER_URL` is set, the chain does not
verify or the signer refuses). Check any export offline (after a key
rotation, pass `--public-key` once per key):

```bash
python scripts/verify_audit_export.py export.json --checkpoints corvin.jsonl --public-key <base64 key>
# exit 0: verified · 1: a check failed (the first problem is printed) · 2: unreadable file
```

`GET /healthz` answers 200 with the schema's migration revision when the
database responds and 503 when it doesn't; the Docker image uses it as its
health check.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | SQLAlchemy URL (Postgres in prod, SQLite works for local/tests) | compose-internal Postgres |
| `JWT_SECRET_KEY` | Session signing (HS256, at least 32 bytes) | a placeholder (refused in production) |
| `WEBHOOK_SOURCES` | The systems allowed to post alerts, as JSON: `{"name": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}`, one or two secrets each (24 to 64 random bytes, base64). A malformed entry stops startup | the demo `phishing-scanner` source with a published secret (refused in production) |
| `WEBHOOK_MAX_BODY_BYTES` | Largest webhook body read | `262144` |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `ANTHROPIC_EFFORT` | Optional prose polish for drafts; a classifier refusal is retried server-side on a fallback model, and the draft records which model wrote it | unset (templates only) · `claude-opus-5-5` · `medium` |
| `LLM_PROVIDER`, `VERTEX_PROJECT_ID`, `VERTEX_REGION` | Which endpoint drafting calls: the Claude API, or Claude on Vertex AI (Google credentials). Only Vertex AI with `VERTEX_REGION=eu` counts as EU | `anthropic`, unset, unset |
| `ALLOW_NON_EU_LLM` | Data-residency gate for any endpoint without an EU guarantee (the environment key; an admin must also confirm in Settings) | `false` |
| `LLM_PROVIDER_REGION` | Shown in Settings only; declaring `eu` does not skip the two keys | `non-eu` |
| `DEFAULT_TIMEZONE` | Display timezone (storage is always UTC) | `Europe/Brussels` |
| `APP_ENV` | `production` enables the secret check and secure cookies | `development` |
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
| `AUDIT_SIGNER_URL`, `AUDIT_SIGNER_TOKEN`, `AUDIT_SIGNER_PUBLIC_KEY` | A separate signer instead of `AUDIT_SIGNING_KEY` ([`docs/audit-signer.md`](docs/audit-signer.md)): its https URL, the bearer token it expects (32 bytes or more; a secret) and its public key, which every answer is checked against. All three or none, and not with `AUDIT_SIGNING_KEY` | unset |
| `AUDIT_PREVIOUS_PUBLIC_KEYS` | Earlier public keys after a rotation, comma separated; exports list them with the current one | unset |
| `AUDIT_CHECKPOINT_INTERVAL_SECONDS` | How often the app signs a checkpoint (`0`: no in-app loop, run `python -m scripts.audit_checkpoint` from cron) | `900` |
| `FORWARDED_ALLOW_IPS` | Read by uvicorn: behind a reverse proxy, set it to the proxy's address so the per-IP limit sees real client IPs | `127.0.0.1` |

## Development

```bash
pip install -r requirements-dev.txt
pytest                # a few minutes on SQLite, no services needed
ruff check . && ruff format --check .

# Same suite against the production engine (CI does this too):
CORVIN_TEST_DATABASE_URL=postgresql+psycopg://corvin:corvin@localhost:5432/corvin pytest
```

| Tests | Cover |
|---|---|
| `test_nis2_jurisdiction.py` | Finland's NIS2 clocks from detection (Act 124/2025 s. 11(2)) with the Finnish report names, the Directive from awareness elsewhere with a note, the earlier anchor and a warning when no country is set, fallbacks without a detection time or before the Act took effect, the page and API |
| `test_provisional_deadlines.py` | Provisional deadlines for a new or classified-but-unconfirmed incident on the page (local time and UTC, never "overdue"), the dashboard (sorted, not counted as overdue) and the API; the regimes from the settings, not an unconfirmed run; the missing facts per open regime; none once confirmed or closed; detection when awareness is missing; escalation at 12 and 20 hours and when the 24 hours pass, and from detection for Finnish NIS2 |
| `test_second_person.py` | A borderline or dropped "not reportable" needing a reason; the decision applying at once while the regime keeps its provisional deadline; a clear decision needing nothing; the checker not being the decider or the incident's creator; agreeing, disagreeing (reopening the decision, and a closed incident), a newer decision replacing the check, and no second ask for the same run; the emergency path flagged until reviewed and not blocking closing; alerts without the reason or title; the page, its forms and the dashboard's next action; a recorded submission starting the later clocks at once while its milestone stays open until checked, the classifier unable to check it, and a disputed one no longer counting |
| `test_held_changes.py` | A later detection or awareness time, a profile correction that moves a deadline later or drops a regime, and a Settings change that stops a regime applying, each held with a reason and its effect on the deadlines; earlier-only changes, unconfirmed incidents and the first Settings setup applying at once; who may check each; agreeing applying it, disagreeing discarding it, the emergency path applying it at once and a later disagreement undoing it (unless edited again since); a stale change lapsing and a newer one replacing it; closing blocked; the incident and Settings pages, the dashboard notice and the alert without the reason |
| `test_review.py` | A material change after confirmation (a result or criterion changing, a further Member State, GDPR high risk) reopening the decision with a review clock while the confirmed decision keeps governing; changes that cross nothing leaving it; confirming a run closing the review as re-confirmed or replaced; repeat alerts proposing facts instead of overwriting them, accepted or rejected with a reason; the review alert naming the owner and the overdue alert, each once; closing refused while under review |
| `test_rules_engine.py`, `test_rules_engine_conditions.py`, `test_fixtures.py` | Every operator and combinator, YAML loading and version precedence, and six realistic incidents: DORA-only, GDPR-only, NIS2-only, all three, none, needs-human-input |
| `test_dora_v2.py` | DORA ruleset version 2 against 2024/1772 Art. 6, 8(1) and 9: critical services required, the malicious access route, two or more thresholds, strict limits, unknowns that could tip the count sent to a human, version 1 left untouched |
| `test_applicability.py` | Entity type and regimes: NIS2 not applicable for DORA financial entities, the audited override, GDPR unaffected, the warning and all three evaluated when nothing is set, validation, the migration |
| `test_clocks.py`, `test_weekend_rule.py` | 24h cap, late classification, final reports from the latest submission, calendar-month arithmetic, DST-spanning windows, backdated awareness, naive-timestamp rejection; weekend and bank holiday moves to noon, local time deciding the day, the Art. 5(5) exclusions by stage, the reason shown on the incident page and in the API |
| `test_audit_trail.py`, `test_audit_service_db.py`, `test_audit_v2.py`, `test_postgres_immutability.py`, `test_timestamp_audit.py` | Chain verification; edit/delete/reorder detection; hash format 2 covering the actor name and sequence number; format 1 and 2 events still verifying; deleting the newest events detected; concurrent appends getting consecutive numbers; raw SQL `UPDATE`, `DELETE` and `TRUNCATE` raising on Postgres; changes to detection and awareness times recorded with old and new values |
| `test_audit_format_v3.py` | RFC 8785 output byte for byte against the RFC's own vectors and number samples; payloads it cannot represent refused before a sequence number is taken; format 3 events recomputed independently; format 2 then 3 verifying and a step back to an older format or an unknown algorithm caught; exports and signed checkpoints (format 2, and format 1 still verifying) checked by the standalone script; the JavaScript check agreeing with Python on the vectors and on 20,000 random numbers |
| `test_record_commitments.py` | Raw SQL edits to an incident's facts, raw alert, times or title, to a classification run's snapshot and results, and to a second-person check failing verification and naming the record and the field; records inserted or deleted outside Corvin named; unreadable values failing rather than crashing; ordinary work still verifying; the standalone script doing the same from both exports |
| `test_audit_content.py` | Format 4 events keeping no text in the chain while the Audit page still finds them by it; a changed, deleted or forged content row and a missing key named; content moved to another event caught; the export (format 5) checked by the standalone script, which catches an edited content; the transition record, signed with a checkpoint key, and a format 4 event without one refused |
| `test_erasure.py` | Asking to erase a closed incident with a legal basis and a note; the asker unable to check it or settle it alone; agreeing destroying the keys and content and leaving no personal text anywhere in the database, with the erasure, its basis and the staff names in the trail; the chain, the other incidents and the export still verifying; disagreeing erasing nothing; an erased incident refusing changes; retention periods set, validated and cleared through the API and Settings; records past their period listed but kept; quarantined webhook payloads erased after a second person's check; the incident and Audit page forms |
| `test_audit_export.py` | One incident's export verified by the standalone script without other incidents' content; edits, broken links, deleted events and rewritten history caught; signed checkpoints from the API, the Audit page and the command, forged signatures and wrong keys refused |
| `test_checkpoint_signer.py` | Plain http, link-local (also after a DNS lookup), multicast, unspecified addresses, passwords in URLs and redirects refused for checkpoint destinations; a checkpoint asked for after a committed confirmation, submission or closure and not after a rollback; checkpoints from an old and a new key verifying after a rotation, with the change in the trail; the separate signer signing without the app holding the key, refusing a chain that moved back or was rewritten, a wrong token or a bad request; an answer not signed by the pinned key refused; signer settings checked at startup; the Audit page naming who holds the key |
| `test_drafting.py`, `test_llm_fallbacks.py`, `test_llm_client.py` | Placeholder rendering, exporter output, the two-key gate, and every provider outcome (rate limit, outage, refusal, truncation, placeholder drift) degrading to the deterministic draft with the reason recorded |
| `test_llm_residency.py` | EU status decided by the endpoint in use: a declared `LLM_PROVIDER_REGION=eu` needing both keys on the Claude API, Vertex AI `eu` counting as EU, other regions and base-URL overrides not; each call logged with provider, model and content hash but no content, and recorded in the draft's audit event |
| `test_polish_guard.py`, `test_polish_review.py`, `test_draft_lock.py` | AI polish limited to prose (field lines, numbers, dates, names and negations kept); the diff and named acceptance before export; submitted drafts locked, corrections as new versions, and SHA-256 of every draft text and exported file in the audit trail |
| `test_submission_evidence.py` | Approval by one compliance user (refused with a placeholder left, withdrawn by an edit, kept by an export); recording as sent only approved text, with the hash of the exported or uploaded file, the authority's time (not the future, not before the file was exported), reference or receipt; back-dated or reference-less records marked unverified, per-authority settings; follow-up clocks from the authority's time; acceptance, rejection reopening the milestone, and the page forms |
| `test_signed_webhooks.py` | Signed calls per source (two secrets during a rotation, several signatures, the old shared token refused), stale timestamps, replays and two copies at once processed once, the source from the credential not the payload, quarantined invalid payloads, the size limit, per-source limits counted in the database, receipt-time awareness with the claims kept, confirming or moving it by name (held when it loosens a deadline), the delivery log on the Audit page and the demo sender's signature |
| `test_duplicate_alerts.py` | The same alert twice returning the existing incident, the repeat logged without overwriting facts, concurrent deliveries creating one incident, alerts without a reference still creating new ones |
| `test_services_db.py` | Submitted drafts re-anchoring DORA clocks, sign-off provenance, closing incidents |
| `test_closure.py` | Closing refused through the API, the dashboard and the service while deadlines are open; exceptions for compliance only, with a listed reason and a justification hashed into the trail; the "Closed with exceptions" register; reminders continuing after such a closure; no other code path that closes |
| `test_deadline_anchors.py` | The DORA clock runs from the first confirmed major call; re-runs and later confirmations don't move it; settings changes after confirmation don't move a deadline; profile corrections need compliance and a reason and are versioned; each deadline change is recorded once with its trigger |
| `test_permissions.py` | Every route declares one policy action or is on the public list, and answers every role as the policy says; services refuse on their own; analysts see drafts read-only |
| `test_api.py`, `test_smoke_e2e.py`, `test_dashboard_ui.py` | Auth and role separation, validation, conflicts, rate limiting, downloads, and the full demo walkthrough through both the JSON API and the HTML forms |
| `test_dashboard_service.py`, `test_dashboard_pages.py` | The next action through the whole workflow, urgency order, tile counts and views, a submitted milestone never reported as due again; the role-aware menu, keyboard skip link, and the settings page (admin only, audited, bad input rejected without losing what was typed); config API updates change only the fields sent |
| `test_login_throttle.py` | Lockout after repeated failures on either sign-in form, even for the right password; the lock lifting on time; unknown emails and other letter case treated alike; per-IP spraying across accounts; bounded memory |
| `test_cross_site.py` | Forged form posts and cookie-authenticated API writes from another site refused (by Origin, by Referer, `null`, lookalike hosts), login included; same-site posts, bearer calls and reads unaffected; trusted proxy origins |
| `test_dashboard_search.py` | Search across title, description, source and ID with wildcards taken literally; closed incidents paged in SQL (only one page loaded); paging of open views, out-of-range pages, escaped search text; API `q`/`status`/`limit`/`offset` and `X-Total-Count` |
| `test_reliable_reminders.py` | A failed channel retried after a doubling backoff and never counted as sent; a dead letter after the last try telling the other channels and management; a channel removed from the settings; the intent surviving a run that stops before sending; two workers unable to send the same delivery; the default and configured stages, only the latest one sent; escalation to the deputy then management, stopped by an acknowledgement, skipping a missing contact, and not for reminders already dealt with; leases for the reminder and checkpoint jobs; the heartbeat and its failure; settings that stop startup; the worker loop; the incident page, API, dashboard and settings page |
| `test_idempotent_actions.py` | Confirming the same run, closing and recording the same submission a second time add nothing to the trail, through the API and a double click on the page (a notice, not an error); a second request that read the incident before the first committed records nothing more, and one that arrives part way through waits for the first |
| `test_reminders.py`, `test_signoff_reminders.py` | Reminders as a deadline approaches and after it passes, each stage sent once; none for met deadlines or normally closed incidents, and no deadline reminder while a classification is unconfirmed; "classification not confirmed" 12 hours before, inside the lead time and after the earliest provisional deadline, worded as not a legal deadline; incidents with no awareness time; failed deliveries retried after a backoff, each channel recorded on its own; titles left out by default; the webhook channel against a real local HTTP server (and its socket closed on errors); SMTP with STARTTLS and login; the background loop end to end; a bad webhook URL stopping startup |
| `test_users.py` | Users pages and API for admins only; creating, editing, resetting and deactivating accounts; duplicates (any letter case) and weak passwords refused with the form kept but the password never echoed; the last active admin protected; a refused change saving nothing; every change audited without passwords and the chain still verifying; the `create_admin` command |
| `test_sessions.py` | Logout through the API or the dashboard ends every token of that user, copied cookies included; a dead session can still log out; changing your password keeps you signed in and signs out everything else; role changes, resets and deactivation end the target's sessions, and reactivating doesn't revive old tokens |
| `test_tokens.py` | Only our own unexpired HS256 tokens are accepted: expired, foreign-key, wrong-algorithm, `alg: none`, tampered and malformed tokens all decode to "not logged in"; secure cookies in production |
| `test_audit_page.py` | The Audit page and API for compliance and admins only; account and settings events shown alongside incident ones; filters, literal search and paging; verification recorded with who and what they found, tampering reported as broken at the right event; the export re-verified offline from the file alone, and a one-character edit caught |
| `test_temporary_passwords.py` | Admin-set passwords lock the API (403) and every page (to Account) until the owner picks a different one; resets make it temporary again, except an admin's own; the command-line admin unaffected |
| `test_health.py` | `/healthz` reports the migration revision after `alembic upgrade`, and 503 with the reason logged, not returned, when the database is unreachable |
| `test_migrations.py`, `test_config_and_types.py` | Alembic up/down matches the ORM exactly, and existing data still works after the upgrades that change it; production refuses weak secrets, including every value in `.env.example`; UTC normalisation at the DB boundary |

CI runs lint, a `pip-audit` scan of every pinned dependency, the suite on SQLite
with coverage (failing below 95%), the suite again on Postgres 16, and a Docker
image build that must run as a non-root user. Dependabot proposes dependency,
GitHub Actions and base-image updates weekly.

Screenshots in `docs/screenshots/` are regenerated with
`python -m scripts.capture_screenshots` (needs `playwright` and a Chromium).

## Scope and honest limitations

What is done and what is planned next: [`docs/roadmap.md`](docs/roadmap.md).

- The shipped thresholds are a **starting point** modelled on the DORA
  classification RTS, NIS2 Art. 23 and GDPR Art. 33; each YAML file carries a
  disclaimer and must be reviewed against the primary texts and the customer's
  national transposition before live use. That review is a legal task, not a
  code task, which is exactly why the rules are editable data.
- Single tenant by design. Multi-tenant/MSSP mode, native SIEM connectors,
  the DORA Register of Information (xBRL-CSV), and any direct submission to an
  authority portal are out of scope.
- Recurring incidents (2024/1772 Art. 8(2)) are not assessed together: each
  incident is classified on its own facts.
- NIS2 intermediate reports on request and progress reports for ongoing
  incidents (Art. 23(4)(c) and (e)) are not tracked.
- Deadline lengths (4h, 24h, 72h, one month) are in code
  ([`app/clocks/`](app/clocks)), not in the YAML rules, so changing one is a
  code change with tests.
- National rules may differ from the EU texts. Only Finland's NIS2 rule is
  encoded (Cybersecurity Act 124/2025 runs both clocks from detection); any
  other country follows the Directive text and the incident page says its
  national law is not encoded. Finnish guidance on what counts as detection
  has not been reviewed. The weekend rule uses national bank
  holidays from the `holidays` package and the capital's time zone, so
  regional holidays are not included.
- Only Vertex AI's `eu` multi-region counts as an EU endpoint. Single EU
  regions are not on the list yet, so they need both consent keys.
- Sign-in is email and password only; there is no two-factor
  authentication or single sign-on yet.
- The audit trail is tamper-evident, not tamper-proof. Anyone holding the
  database and the signing key can rewrite events after the last checkpoint
  stored elsewhere, so store checkpoints often and keep the key on a separate
  signer ([`docs/audit-signer.md`](docs/audit-signer.md)). Whoever runs both
  the signer and the checkpoint store can still re-sign history; an outside
  timestamp authority (brief item M3) is not there yet. The `audit.transition`
  record that starts hash format 4 is signed only by a key in the app's
  environment, not through the signer. The role that owns the audit table can drop its triggers:
  run Corvin as a role that does not own the tables. The incidents' audit keys
  live in the same database, so a backup holds them until it expires, and
  erasing an incident does not reach backups taken before. Events written
  before hash format 4 keep their text in the chain and cannot be erased
  (they are demo data only). An incident's export
  cannot prove it includes all of that incident's events, and other
  incidents' hash format 1 events are checked by linkage only.
- Form posts rely on `SameSite=Lax` cookies rather than CSRF tokens, which
  is adequate for a single-instance MVP and called out in code.
- The webhook's per-source limit counts in the database without a lock, so
  a burst arriving at once on several workers can overshoot it slightly.
  Calls that fail the signature check are logged but not limited: put a
  reverse proxy limit in front of the endpoint if it faces the internet.

## License

MIT. See [LICENSE](LICENSE).
