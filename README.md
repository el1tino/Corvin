<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/static/brand/corvin-stacked-midnight.svg">
    <img src="app/static/brand/corvin-stacked-paper.svg" alt="Corvin" width="240">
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
  live in versioned YAML, each citing its article and the day it applies from.
  Every result says which rules fired and which facts are still missing. A
  Rules page asks a person to compare them with the law every three months.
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
  - An outside authority can timestamp each checkpoint, so its date does not
    rest on Corvin's own clock.
  - The records behind each decision are committed to the chain.
  - A standalone script lets anyone verify an export offline.
- **Personal data that can be erased.** Incident content is encrypted with a
  key per incident; erasing destroys the keys, and the chain still verifies.
- **A register of every breach.** GDPR wants each personal data breach
  documented, reported or not, with its effects and what was done. One page
  lists them and says what is still missing.
- **Ready for a bad day.** Blank report forms and the authority contacts can
  be printed beforehand, and a dead alert channel or a stopped signer shows on
  the page.
- **Tested.** Over 1,000 tests on SQLite and Postgres with 97% coverage, plus a
  JavaScript cross-check of the hash format, all in CI. A table ties
  [each legal rule to its article and its test](docs/rules.md).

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
  the signer and every checkpoint store could re-sign history. Timestamps by
  an outside authority show when that was done, once you
  [set one up](docs/timestamps.md).
- **Some reporting flows are not built yet.** For example: DORA reclassification
  and client notices, and NIS2 progress reports. See
  [docs/roadmap.md](docs/roadmap.md).

The full list: [docs/limitations.md](docs/limitations.md).

**Contents:** [The problem](#the-problem) · [Screenshots](#screenshots) · [Architecture](#architecture) ·
[Quick start](#quick-start) · [Configuration](#configuration) · [Development](#development) · [Documentation](#documentation)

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

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/incident.png" alt="Incident page"><br>
      <sub>An incident: its times, who confirmed what, and what blocks closing</sub></td>
    <td width="50%"><img src="docs/screenshots/clocks.png" alt="Deadline clocks"><br>
      <sub>Deadline clocks, each with its legal basis and the weekend rule applied</sub></td>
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
  models/         SQLAlchemy ORM · migrations/  Alembic · tests/  over 900 tests, 6 realistic fixtures
```

The two packages that carry the domain logic, `rules_engine` and `clocks`,
have no FastAPI, SQLAlchemy, or network dependency and are tested in isolation.
Everything else is a thin layer around them.

## Quick start

```bash
cp .env.example .env          # set JWT_SECRET_KEY / WEBHOOK_SOURCES for anything beyond a demo
docker compose up --build     # Postgres, migrations, the app and the reminder worker, with demo data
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

## Configuration

Copy `.env.example` to `.env`. The settings most deployments touch:

| Variable | Purpose | Default |
|---|---|---|
| `CORVIN_DB_OWNER_PASSWORD`, `CORVIN_DB_APP_PASSWORD` | Docker Compose's two database logins: one owns the tables, and the app's cannot switch off the audit trail's protection ([docs/database-roles.md](docs/database-roles.md)) | published ones (the owner's is refused in production) |
| `DATABASE_URL` | Without Compose: the SQLAlchemy URL the app signs in with (Postgres in prod, SQLite for local use and tests only) | Postgres on `localhost` |
| `JWT_SECRET_KEY` | Session signing (HS256, at least 32 bytes) | a placeholder (refused in production) |
| `WEBHOOK_SOURCES` | The systems allowed to post alerts, as JSON: `{"name": {"secrets": ["whsec_..."], "rate_limit_per_minute": 30}}`, one or two secrets each (24 to 64 random bytes, base64). A malformed entry stops startup | the demo `phishing-scanner` source with a published secret (refused in production) |
| `DEFAULT_TIMEZONE` | Display timezone (storage is always UTC) | `Europe/Brussels` |
| `APP_ENV` | `production` enables the secret check, the database check and secure cookies | `development` |
| `AUDIT_SIGNING_KEY` | Base64 Ed25519 private key that signs audit checkpoints; make one with `python -m scripts.audit_checkpoint --generate-key`. A malformed key stops startup | unset (checkpoints off) |
| `AUDIT_CHECKPOINT_FILE`, `AUDIT_CHECKPOINT_WEBHOOK_URL` | Where scheduled checkpoints go: a file appended one JSON line per checkpoint (the format `verify_audit_export.py --checkpoints` reads), and/or a URL each one is POSTed to as JSON (a secret if it carries a token). Either turns the schedule on and needs `AUDIT_SIGNING_KEY`; a file that cannot be opened stops startup | unset (no schedule) |

Reminders, sign-in limits, the separate signer and the rest: [docs/configuration.md](docs/configuration.md).

## Development

```bash
pip install -r requirements-dev.txt
pytest                # a few minutes on SQLite, no services needed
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

Screenshots in `docs/screenshots/` are regenerated with
`python -m scripts.capture_screenshots` (needs `playwright` and a Chromium).

What each test file covers: [docs/testing.md](docs/testing.md).

## Documentation

| Page | What it covers |
|---|---|
| [What Corvin does](docs/features.md) | The full feature tour |
| [Rules, sources and tests](docs/rules.md) | Every legal rule with its article and the test that guards it |
| [Decision records](docs/decisions.md) | The big choices, what they cost, and what is still open |
| [Design decisions](docs/design-decisions.md) | How the parts work, and why they are built that way |
| [Webhook contract](docs/webhook-contract.md) | How alert sources send incidents |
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

MIT. See [LICENSE](LICENSE).
