<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/static/brand/corvin-stacked-midnight.svg">
    <img src="app/static/brand/corvin-stacked-paper.svg" alt="Corvin" width="240">
  </picture>
</p>

# Corvin

**The compliance system of record beside your security operations.** Corvin
takes incidents from a SIEM, EDR or a manual form, works out whether they must
be reported under DORA, NIS2 and GDPR, or under the UK's or Singapore's rules,
runs the legal deadline clocks, drafts the notifications, and
keeps a tamper-evident record of decisions and actions. It does not contain or
fix incidents: your incident-response tools keep doing that.

**Who it's for:** any company in the EU, the UK or Singapore that handles
personal data and has to know when a breach must be reported. Financial firms
get the most: DORA, and the UK's and Singapore's financial rules, with their
deadlines and official forms.

> Corvin is decision support. A named person confirms every classification
> before any clock or draft counts, and the shipped rules need sign-off from
> your own legal team before real use.

[![CI](https://github.com/el1tino/Corvin/actions/workflows/ci.yml/badge.svg)](https://github.com/el1tino/Corvin/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.169-009688)
![Ruff](https://img.shields.io/badge/lint-ruff-261230)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**[Take the tour](https://el1tino.github.io/Corvin/)**: one incident from the
alert to the filed report, in your browser. Nothing to install, no account.

[![Corvin dashboard](docs/screenshots/dashboard.png)](https://el1tino.github.io/Corvin/)

## At a glance

- **Rules as data.** The rules of DORA (Delegated Regulation 2024/1772), NIS2,
  GDPR, the UK's FCA and PRA, and Singapore's MAS and PDPA live in versioned
  YAML, each citing its article and the day it applies from.
  Every result says which rules fired and which facts are still missing. A
  Rules page asks a person to compare them with the law every three months.
- **Deadline clocks that hold up.** Each clock runs from the right legal event,
  keeps the rules in force when it started, is marked provisional until a
  person signs off, and applies the DORA weekend and bank holiday rule and the
  Finnish NIS2 law.
- **Reports on the official form.** A DORA report is the law's own numbered
  fields (Implementing Regulation 2025/302), a UK report the fields of the FCA's
  and the PRA's online form, a report to MAS those of its template, in their
  order and wording. Corvin fills in what
  it knows, asks for the rest once and says what is missing.
- **A second person for the risky calls.** A borderline "not reportable", a
  recorded submission, a clock override and an erasure each need someone else
  to agree.
- **Evidence, not just logs.**
  - The audit trail is hash-chained in RFC 8785 canonical form.
  - Signed checkpoints can come from a separate signer, with key rotation.
  - An outside authority can timestamp each checkpoint, so its date does not
    rest on Corvin's own clock.
  - The records behind each decision are committed to the chain.
  - A standalone script lets anyone verify an export offline.
- **Personal data that can be erased.** Incident content is encrypted with a
  key per incident; erasing destroys the keys, and the chain still verifies.
- **A register of every breach.** GDPR wants each personal data breach
  documented, reported or not, with its effects and what was done. One page
  lists them and says what is still missing.
- **Telling the people affected.** When a breach puts people at high risk,
  Corvin drafts the notice to them and keeps the incident open until it is
  sent, or a second person agrees that the law doesn't ask for it.
- **Ready for a bad day.** Blank report forms and the authority contacts can
  be printed beforehand, and a dead alert channel or a stopped signer shows on
  the page.
- **For UK firms too.** Banks, insurers, payment firms and every other firm the
  FCA authorises get the rules that start on 18 March 2027, with their own
  questions, deadlines and form.
- **For Singapore too.** A bank, an insurer, a capital markets firm, a payment
  system or a digital token firm sees from the first minute that MAS wants a
  phone call within the hour, whom to call and what to say, then MAS's two
  reports. Data breaches follow the PDPA, also for a firm that MAS does not
  regulate.
- **Tested.** Over 2,000 tests on SQLite and Postgres with 98% coverage, plus a
  JavaScript cross-check of the hash format, all in CI. A table ties
  [each legal rule to its article and its test](docs/rules.md).

## Try it

To look around first, [take the tour](https://el1tino.github.io/Corvin/). To run
Corvin yourself you only need Docker. All data is made up: the bank is called Korppi Bank Oyj.

```bash
cp .env.example .env
docker compose up --build
```

Open <http://localhost:8000> and log in. Every account has the password
`CorvinDemo!2026`:

| Email | Role |
|---|---|
| `compliance@corvin.demo` | Compliance: drafts, exports, records submissions, audit trail. **Start here** |
| `analyst@corvin.demo` | Analyst: facts and classifications |
| `admin@corvin.demo` | Admin: users and settings, and the second person for checks |

Then send the demo alert, as a phishing scanner would:

```bash
docker compose exec web python -m scripts.phishing_scanner_webhook_client
```

An incident opens with the known facts filled in. Confirm the awareness time,
run the classification and confirm it, and the deadline clocks appear.
Answer what the DORA form still lacks, make the draft, approve and export it,
record it as sent, and download the audit trail.

For real use, see [Run it for real](#run-it-for-real) and
[Connect a SIEM](docs/connect-a-siem.md).

## Known limits

- **Decision support, not legal advice.** The thresholds are a starting point
  and need legal sign-off.
- **One organisation per deployment.** Sign-in is email and password, with no
  two-factor or single sign-on yet.
- **Tamper-evident, not tamper-proof.** Whoever controls the app, the database,
  the signer and every checkpoint store could re-sign history. Timestamps by
  an outside authority show when that was done, once you
  [set one up](docs/timestamps.md).
- **Some reporting flows are not built.** For example: NIS2 progress reports,
  and a data processor's duty to tell its client.

The full list: [docs/limitations.md](docs/limitations.md).

**Contents:** [The problem](#the-problem) · [Screenshots](#screenshots) · [Architecture](#architecture) ·
[Run it for real](#run-it-for-real) · [Configuration](#configuration) · [Development](#development) · [Documentation](#documentation)

---

## The problem

When a fintech is breached, three EU regimes may apply at once, and they
disagree on what counts, who to tell, and when the clock started:

| Framework | Reportable when... | Clocks | Runs from |
|---|---|---|---|
| **DORA** (Reg. 2022/2554) | Major under Delegated Reg. 2024/1772 Art. 8: critical services affected AND either malicious unauthorised access or two or more Art. 9 thresholds (clients/counterparts/transactions, reputation, duration/downtime, geography, data loss, economic impact) | Initial **4h** · Intermediate **72h** · Final **1 month** (Delegated Reg. 2025/301 Art. 5) | Classification as major (capped at 24h from awareness unless classified later), then *the previous report actually sent* |
| **NIS2** (Dir. 2022/2555) | Severe operational/financial disruption, or considerable damage to others | Early warning **24h** · Notification **72h**, or **24h** if trust services are affected · Final **1 month** (Art. 23(4)) | Awareness by the Directive; detection in Finland (Act 124/2025 s. 11(2)). The final report runs from the notification actually submitted |
| **GDPR** (Art. 33 and 34) | Personal data breach not unlikely to risk individuals | Supervisory authority **72h** · Data subjects *without undue delay* if high risk | Awareness |

A UK firm has its regulators' rules in the place of DORA and NIS2, from 18
March 2027:

| Rules | Reportable when... | Clocks | Runs from |
|---|---|---|---|
| **FCA and PRA** (SUP 15.18, Regulatory Reporting 25) | A service to someone outside the firm, or their data, is affected AND there is a risk of intolerable harm to consumers, or to the firm's soundness or the market. No figures: a person judges | First *as soon as practicable*: **24h** expected, **4h** for payment services · Update after a significant change · Final **30 working days** | The decision that it is reportable, detection for payment services; the final report from the day it was resolved |

A firm in Singapore has these in the place of all of the above:

| Rules | Reportable when... | Clocks | Runs from |
|---|---|---|---|
| **MAS** (Notices FSM-N03, N05, N13 and N21) | A critical system failed or security was breached AND operations suffer a severe and widespread impact, or the service to customers a material one. No figures: a person judges | Phone call **1h** · Initial report **24h** (MAS's guidance) · Final **14 days** | Detection, or finding out later how serious it is once a second person agrees |
| **PDPA** (sections 26A to 26D) | Personal data breach that affects 500 people or more, or is likely to do someone significant harm | PDPC **3 calendar days** · The people affected with it or after it, if significant harm is likely | The decision that it is notifiable |

One incident can be reportable under more than one regime at the same time:
a DORA major incident can also be a GDPR personal data breach. For financial
entities covered by DORA, NIS2 incident reporting gives way to DORA (NIS2
Art. 4(1)), so which regimes apply depends on the entity.

Existing GRC tools are registers someone types into after the fact. Corvin is
the bridge from the SOC: intake, classification, and deadline math happen
automatically; a **named human** confirms before anything becomes authoritative;
the tool drafts and exports, and a person submits.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/incident.png" alt="Incident page"><br>
      <sub>An incident: the time left, the next step, and every law's deadlines on one line</sub></td>
    <td width="50%"><img src="docs/screenshots/clocks.png" alt="Deadline clocks"><br>
      <sub>Deadline clocks, with the law behind each date one click away</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/audit-trail.png" alt="Audit trail page"><br>
      <sub>The audit trail verified, with signed checkpoints switched on</sub></td>
    <td width="50%"><img src="docs/screenshots/settings.png" alt="Settings page"><br>
      <sub>Settings: which regimes apply to the entity, and why</sub></td>
  </tr>
</table>

More in [docs/features.md](docs/features.md#more-screenshots).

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
    S --> DR[drafting<br/>Jinja2 templates]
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
  drafting/       templates, deterministic renderer, exporters
  services/       orchestration: the only layer that mutates state or writes audit events
  api/            JSON routes + the HTML dashboard (both call the same services)
  models/         SQLAlchemy ORM · migrations/  Alembic · tests/  the test suite
```

The two packages that carry the domain logic, `rules_engine` and `clocks`,
have no FastAPI, SQLAlchemy, or network dependency and are tested in isolation.
Everything else is a thin layer around them.

## Run it for real

With `APP_ENV=production` the app refuses to start on weak secrets: any
placeholder the repository publishes (the built-in defaults and every value in
`.env.example`, so an unedited copy is caught) and a `JWT_SECRET_KEY` under the
32 bytes RFC 7518 requires for HS256. Generate a JWT secret with
`python -c 'import secrets; print(secrets.token_urlsafe(48))'` and webhook
secrets as `.env.example` shows.

The demo accounts are never created there: the container skips the seed and the
seed script itself refuses to run, since their password is public. Create the
first admin instead, then add everyone else under **Users**:

```bash
docker compose exec web python -m scripts.create_admin --email you@example.eu --name "Your Name"
```

It asks for the password twice without echoing it (or reads
`CORVIN_ADMIN_PASSWORD`, for automation). The container runs as an unprivileged
user that can't modify the application code.

## Configuration

Copy `.env.example` to `.env`. The settings most deployments touch:

| Variable | Purpose | Default |
|---|---|---|
| `CORVIN_DB_OWNER_PASSWORD`, `CORVIN_DB_APP_PASSWORD` | Docker Compose's two database logins: one owns the tables, and the app's cannot switch off the audit trail's protection ([docs/database-roles.md](docs/database-roles.md)) | published ones (the owner's is refused in production) |
| `DATABASE_URL` | Without Compose: the SQLAlchemy URL the app signs in with (Postgres in prod, SQLite for local use and tests only) | Postgres on `localhost` |
| `JWT_SECRET_KEY` | Session signing (HS256, at least 32 bytes) | a placeholder (refused in production) |
| `WEBHOOK_SOURCES` | The systems allowed to post alerts, as JSON: `{"name": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}`, one or two secrets each (24 to 64 random bytes, base64). A system that can't sign gets `"api_keys": ["whkey_..."]` instead ([Connect a SIEM](docs/connect-a-siem.md)). A malformed entry stops startup | the demo `phishing-scanner` source with a published secret (refused in production) |
| `DEFAULT_TIMEZONE` | Display timezone (storage is always UTC) | `Europe/Brussels` |
| `APP_ENV` | `production` enables the secret check, the database check and secure cookies | `development` |
| `AUDIT_SIGNING_KEY` | Base64 Ed25519 private key that signs audit checkpoints; make one with `python -m scripts.audit_checkpoint --generate-key`. A malformed key stops startup | unset (checkpoints off) |
| `AUDIT_CHECKPOINT_FILE`, `AUDIT_CHECKPOINT_WEBHOOK_URL` | Where scheduled checkpoints go: a file appended one JSON line per checkpoint (the format `verify_audit_export.py --checkpoints` reads), and/or a URL each one is POSTed to as JSON (a secret if it carries a token). Either turns the schedule on and needs `AUDIT_SIGNING_KEY`; a file that cannot be opened stops startup | unset (no schedule) |

Reminders, sign-in limits, the separate signer and the rest: [docs/configuration.md](docs/configuration.md).

## Development

```bash
pip install -r requirements-dev.txt
pytest                # about 20 minutes on SQLite, no services needed
ruff check . && ruff format --check .

# Same suite against the production engine (CI does this too):
CORVIN_TEST_DATABASE_URL=postgresql+psycopg://corvin:corvin@localhost:5432/corvin pytest
```

CI runs lint, type checks, a `pip-audit` scan of every dependency, a secret scan
of the whole history, the suite on SQLite with coverage (failing below 95%), the
suite again on Postgres 16 with the app's restricted database role, the export
verifier on a frozen sample trail, and a Docker image that must run as a non-root
user and start under Docker Compose. Dependabot proposes dependency, GitHub
Actions and base-image updates weekly.

Two scripts take pictures of the running app, with what `requirements-tour.txt`
lists and a Chromium (`python -m playwright install chromium`):
`python -m scripts.capture_screenshots` for `docs/screenshots/`, and
`python -m scripts.build_tour` for the click-through tour in `docs/tour/`, which
the `Tour` workflow builds and publishes.

What each test file covers: [docs/testing.md](docs/testing.md).

## Documentation

| Page | What it covers |
|---|---|
| [What Corvin does](docs/features.md) | The full feature tour |
| [Rules, sources and tests](docs/rules.md) | Every legal rule with its article and the test that guards it |
| [Decision records](docs/decisions.md) | The big choices, what they cost, and what is still open |
| [Design decisions](docs/design-decisions.md) | How the parts work, and why they are built that way |
| [Connect a SIEM](docs/connect-a-siem.md) | Splunk, Wazuh and anything that can run a command, step by step |
| [Webhook contract](docs/webhook-contract.md) | The format and signature (or key) of an alert, and the API |
| [Configuration](docs/configuration.md) | Every setting |
| [Tests](docs/testing.md) | What each test file covers |
| [Scope and honest limitations](docs/limitations.md) | What Corvin does not do, or not yet |
| [Audit signer](docs/audit-signer.md) | Keeping the checkpoint key off the app host, and key rotation |
| [Independent timestamps](docs/timestamps.md) | Proving the dates in the trail with an outside timestamp authority |
| [Daily check](docs/routine-verification.md) | Verifying the trail every day from another host, with a readable report |
| [Database roles](docs/database-roles.md) | Why the app does not own its tables, and how to set that up |
| [Backup and restore](docs/backup-and-restore.md) | Tested backups, and checking a restored trail |
| [Threat model](docs/threat-model.md) | What Corvin protects, from whom, and what is still open |
| [Security policy](SECURITY.md) | How to report a vulnerability |
| [Roadmap](docs/roadmap.md) | What is done, next and postponed |

## License

MIT. See [LICENSE](LICENSE). The typeface, Archivo, comes with its own open
licence: [OFL.txt](app/static/fonts/OFL.txt).
