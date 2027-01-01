# UK incident reporting: build plan

**Goal:** build [the approved design](uk-incident-reporting.md) in six pull
requests, each merged when its checks are green.

**How:** a UK firm type is the switch. It brings its own laws, questions,
deadlines and form; every other entity type keeps the code path it has. One
law key is added, `uk_incident`, shown as "FCA/PRA".

**This file goes away** with the last step.

## Rules for every task

- A failing test first, then the code, then the full suite on SQLite and
  Postgres, then the pull request.
- No change for an EU entity: same pages, deadlines, reports and audit
  records. Besides the suite, each step compares a Finnish bank's pages from
  main and from the branch.
- Every legal rule carries its source and start date (18 March 2027).
- Stored profiles are never reinterpreted: an entity with country GB and an EU
  type keeps what it has until an admin chooses a UK type.
- `laws.UK_OPEN` is False until step 4. While it is, the UK types are refused
  by the API and missing from the pages. Tests open it with the `uk_open`
  fixture.
- No new library. No em dashes.

## Step 1: country, firm types, which laws apply

Files: new `app/laws.py`, migration 0028; changed `schemas/config.py`,
`applicability_service`, `config_service`, `profile_service`,
`clocks/start_dates.py`, `models/customer_config.py`, `routes_config.py`,
`routes_dashboard.py`, `settings.html`, `incident_detail.html`. Tests:
`tests/test_uk_settings.py`.

- `laws.law_name(regime) -> str` replaces every `regime.upper()`.
- `laws.UK_FIRMS: dict[str, UkFirm]` with `label`, `report` ("detailed",
  "short" or None), `pra: bool`, `payment_services: bool` (always one).
  Keys: `uk_bank`, `uk_insurer`, `uk_payment_firm`, `uk_enhanced_firm`,
  `uk_fca_firm`, `uk_other`.
- `laws.report_kind(profile)`: a firm that provides payment services sends
  detailed reports whatever its type (SUP 15.18.3R).
- Settings and profile: `uk_payment_services`, `uk_financial_stability`. In a
  profile only for UK types, so EU profiles stay as they are.
- `Applicability.frameworks` holds only the laws of the entity's country, and
  `applies()` is False for a known law that is not in it.
- A UK type needs country GB and the other way round. Its laws follow from the
  type; `regimes` is filled in, not chosen.
- `legal_zone("GB")` is Europe/London; GB stays out of the weekend rule.

## Step 2: questions and rules

Files: `rules_engine/rules/uk_incident_v1.yaml`, `schemas/facts.py`, new
`services/uk_service.py`, `rules_service`, `incident_service._evaluate`,
`incident_view`, `_fact_fields.html`. Tests: `tests/test_uk_rules.py`.

- Facts: `uk_service_disrupted`, `uk_data_affected`, `uk_consumer_harm`,
  `uk_safety_soundness`, `uk_market_risk`, `uk_stability_risk`,
  `uk_policyholder_risk`, `uk_payments_affected`, `uk_resolved_at`.
- Rules: `uk_incident.operational_incident`, one rule per threshold, and a
  decision: the incident test and any threshold.
- `uk_service.thresholds_asked(profile) -> tuple[str, ...]`. One not asked
  counts as "no" and is left out of the explanation and the form.
- The question groups on the forms are those of the entity's own laws.

## Step 3: deadlines, reminders, closing

Files: new `clocks/uk.py`, `clock_service`, `duty_service`,
`models/draft.py`, `reminder_service`, `next_step_service`,
`fallback_service`, `incident_detail.html`. Tests: `tests/test_uk_clock.py`,
`tests/test_uk_deadlines.py`.

- `compute_uk_clock(...)`, pure; `add_working_days(day, n, holidays)`.
  Holidays are the union of England, Wales, Scotland and Northern Ireland.
- Stages `uk_initial`, `uk_intermediate`, `uk_final`. Labels "First report",
  "Update", "Final report".
- Duties: the update when resolved or when a new threshold is met; "say when
  it was resolved" before closing a reported incident.
- The longer final deadline is a held change with a reason and a date.
- No decision 24 hours after detection: one reminder, worded as Corvin's own.

## Step 4: the report, then open the UK choice

Files: new `drafting/uk_form.py`, `services/uk_form_service.py`,
`routes_uk_form.py`, `uk_form.html`, a migration for the answers and the
firm's own details; `fallback_service`, exports. Tests:
`tests/test_uk_form.py`.

- The fields of SUP 15 Annex 15.1R and 15.2R with their phase rules, in the
  December 2026 version, which has to be found first.
- Remove `UK_OPEN`.

## Step 5: UK GDPR

Starts only when Articles 33 and 34 of the UK GDPR have been read at
legislation.gov.uk. Names, sources and limits by country; the key stays
`gdpr`. Also settle who is a payment service provider (Payment Services
Regulations 2017, regulation 2).

## Step 6: guides and walkthrough

`rules.md`, `limitations.md`, `roadmap.md`, `decisions.md`, README, and a
browser walkthrough as a bank, a payment firm and a small FCA firm.

## What could bite, and the step that tests it

- An admin moves an installation from EU to UK while incidents are open:
  confirmed ones keep their laws, the others change (step 1).
- A webhook sends UK facts to an EU entity: stored, and nothing else (step 2).
- Detection after awareness, or no detection time: the earlier one counts
  (step 3).
- The resolution time is corrected after the update was sent (step 3).
- An incident resolved on a holiday in one part of the UK only (step 3).
- An erased incident: no form, no duty it cannot settle (step 4).
