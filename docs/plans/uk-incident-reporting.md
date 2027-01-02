# Plan: Corvin for UK firms

Status: approved by the owner on 31 December 2026 and built, except for the
UK GDPR, whose text has to be read first.

## Why

New UK rules for reporting operational incidents start on **18 March 2027**.
They are final, and they apply to every firm the Financial Conduct Authority
(FCA) authorises and to payment firms. Banks, building societies, insurers
and the largest investment firms also report to the Prudential Regulation
Authority (PRA). Corvin does the same job for EU firms already.

## What a UK firm gets

- It chooses "United Kingdom" in Settings and sees only UK rules.
- Corvin asks the questions the UK rules ask, and a person decides whether
  the incident is reportable.
- Corvin shows every deadline, what it runs from and which rule sets it, and
  sends the usual reminders.
- It fills in the official form, ready to copy into the FCA's website
  (Connect). One report serves both regulators.
- Personal data breaches follow the UK GDPR, with the same breach register.

Approvals, the audit trail, reminders, exports, erasure and alerts from a
SIEM work as they do now.

## Left out

- One Corvin for the EU and the UK at once. Decision 1 in
  [`decisions.md`](../decisions.md) already says one legal entity per
  deployment. A group with a firm in each runs two. The UK rules fit that:
  each firm in a group reports for itself (PS26/2 chapter 2, "Submission of
  incident reports").
- The yearly register of important outside suppliers and the notice of a new
  one. They are separate duties, like the DORA register Corvin also leaves out.
- The Bank of England's own rules for payment systems, clearing houses and
  other market infrastructure, and Lloyd's special arrangements.
- Sending the report. A person does that in Connect.
- The general duty to tell the regulators anything they would expect to hear
  about, near misses included (FCA Principle 11, PRA Fundamental Rule 7).
  Corvin mentions it but does not track it.

## What must not happen

- An EU user notices any change.
- Corvin shows a legal deadline that no rule sets, or hides one that a rule
  does set.
- The UK test looks automatic. The rules have no number limits, so Corvin
  must say that a person judges it.

## Ways to build it

1. **Add the UK as one more law, chosen by country (picked).** Corvin already
   handles three laws side by side and already lets the country change a rule
   (Finland under NIS2). UK incident reporting becomes a fourth law, and the
   GDPR gets a UK variant. Least new machinery. The cost: some places that
   name the laws one by one get one more name.
2. **First rebuild Corvin around "country packs", then add the UK.** Tidier
   if many countries follow, but it changes about 25 working files before
   anyone gains anything, and we would be guessing what the next country
   needs. Better done when a second country outside the EU is really built.
3. **A separate UK copy of Corvin.** Quick to start, but every fix would have
   to be made twice.

## How it works

### Settings

    Country            [ United Kingdom            v ]
    Firm type          [ Bank                      v ]
    [x] We provide payment services
    [ ] We are important to UK financial stability (O-SII, or an insurer
        above the PRA's size limits)

    Laws that apply    UK incident reporting (FCA and PRA)
                       UK GDPR

DORA and NIS2 cannot be chosen for a UK firm, and the UK rules cannot be
chosen for any other country. An incident already confirmed keeps the
settings it was decided under, as today.

| Firm type | Report | Regulators |
|---|---|---|
| Bank, building society, PRA-designated investment firm | Detailed, in phases | FCA and PRA |
| Insurer under Solvency II | Detailed, in phases | FCA and PRA |
| Payment or e-money firm, enhanced scope SMCR firm, CASS large firm, investment exchange, trade repository, credit rating agency | Detailed, in phases | FCA |
| Any other FCA-authorised firm | Short, once | FCA |
| Not authorised by the FCA or PRA | None; UK GDPR only | |

Sources: SUP 15.18.1R and 15.18.3R; PRA Regulatory Reporting 25.1.

### Is it reportable?

Two questions decide whether it is an operational incident. One yes is enough:

1. Did it disrupt a service to someone outside the firm?
2. Did it affect the availability, authenticity, integrity or
   confidentiality of their data?

If so, one yes below makes it reportable. Each question shows the
regulators' own list of things to weigh and an example.

| Could it pose a risk | Asked of | Reported to |
|---|---|---|
| of harm to consumers that they cannot easily recover from? | everyone | FCA |
| to the safety and soundness of the firm or of others in the market? | everyone | FCA, and the PRA where it regulates the firm |
| to market stability, market integrity or confidence in the UK financial system? | everyone | FCA |
| to the stability of the UK financial system? | firms that ticked the box | PRA |
| to the protection of policyholders? | insurers | PRA |

An unanswered question leaves the decision open, as now. "Not reportable" for
an incident that did disrupt customers or their data needs a written reason
and a second person. That is Corvin's existing rule (brief item C6), and it
works here without a change.

Sources: SUP 15.18.6R(1); FG26/3 chapters 3 and 4; PRA Regulatory Reporting
1.2 and 25.2; SS1/26 chapters 2 and 3.

### Deadlines

| Report | Who | When | Source |
|---|---|---|---|
| First | everyone | As soon as practicable. The regulators expect it within 24 hours of deciding that a threshold is met | SUP 15.18.6R and 15.18.7G; PRA 25.2, SS1/26 4.5 |
| First, payment services | payment service providers | Within 4 hours of first detecting the incident | SUP 15.14.18DD; FG26/3 7.6 |
| Update | detailed reports only | As soon as practicable after a significant change, and when the incident is resolved | SUP 15.18.8R; PRA 25.3 |
| Final | detailed reports only | Within 30 working days of the incident being resolved. Where that is impracticable, as soon as practicable and within 60 | SUP 15.18.9R; PRA 25.4 |

- **The 24 hours** run from the first confirmed decision that the incident is
  reportable, as DORA's 4 hours do. The page says that this is what the
  regulators expect, not a limit in the rule itself.
- **Before a decision** a payment firm sees the 4 hours counting from
  detection. Other firms have no legal deadline yet, so none is shown. The
  page says "decide as soon as you can", and the usual people get one
  reminder if nobody has decided 24 hours after detection. The text says that
  this is Corvin's reminder, not a legal limit.
- **An update** is owed, and blocks closing the incident, when the incident
  is resolved after the first report was sent, when a new threshold is met,
  or when its origin is found. It has no date. Anyone who may write reports can send one at any time,
  and the page lists the regulators' examples of a significant change. If the
  incident was resolved before the first report, none is owed.
- **The final report** is due at the end of the 30th working day after the
  day it was resolved, London time. The 60-day limit is shown next to it.
  Going past 30 days takes a written reason and an expected date, and a
  second person agrees, as for every other change that makes a deadline
  later. The firm should tell the regulators both (FG26/3 7.13, SS1/26 4.16).
  The form has no field for it, so the page says so.
- **A working day** is any day except Saturday, Sunday, Christmas Day, Good
  Friday and a bank holiday in any part of the UK, so Scottish and Northern
  Irish holidays count too (FCA Glossary, "working day" (3)).
- **Withdrawing a report.** If a reported incident turns out not to meet a
  threshold, a detailed report is withdrawn by finishing it, so its final
  report stays owed. A firm with the short report contacts its supervisor or
  the FCA's contact centre instead, and the page says so (PS26/2 chapter 2,
  "Incident escalation").

### The report

A "UK report" page works like the DORA form page. It has the official fields:
43 in the detailed report, 16 in the short one, plus the firm's own details.
What Corvin knows is filled in: times, duration, figures, the regulators to
tick and what triggered the report. The person answers the rest once, and
each phase picks it up. The page says what the next phase still lacks.
Several affected services can be listed. Files are added in Connect.

The printable forms for when Corvin is down get UK versions too.

### UK GDPR

The same questions, breach register, notices and 72 hours as today, but the
page says "UK GDPR" and names the UK's data protection authority.

### Start date

The rules carry their start date like every other rule in Corvin. A firm can
try them before 18 March 2027, with a clear notice on the incident: these
rules have not started, the older ones still apply, and Corvin does not cover
those. Neither regulator's text gives a transition rule for incidents that
straddle the date, so the day the firm became aware decides, as in decision 5
of `decisions.md`.

## For the owner to decide

**Which limit applies when a bank's incident does not touch payments?** The
4-hour rule covers any payment service provider with a "major" incident, and
does not say that payments must be affected. The form asks each time whether the
report is also a payment services notification, which suggests that not every
incident at such a firm is one.
*Recommended:* show the 4 hours unless a person answers that payment services
are not affected. If nobody has answered, the earlier limit stands.

## Choices made in this plan

Say so if any of these is wrong:

- "Resolved" is its own time, because the UK defines it differently from
  DORA's return to normal activities.
- If an incident only later turns out to be reportable, a payment firm's
  4 hours still run from first detection. That is the earlier reading.
- The reminder 24 hours after detection when nobody has decided.
- The demo stays a Finnish bank.

## To check before it ships

- The UK GDPR text (Articles 33 and 34) and regulation 2 of the Payment
  Services Regulations 2017, which says who counts as a payment service
  provider. The official site, legislation.gov.uk, was down for maintenance
  on 31 December 2026. The UK GDPR part is not built before this is done.
- The authority's current name. A secondary source says that the
  Information Commissioner's Office became the Information Commission in
  September 2026.
- Whether the PRA defines "working day" differently from the FCA. If it does,
  the earlier date is used for firms that report to both.
- The December 2026 version of the form. The PRA says only the order of its
  annexes and some service categories changed.

## For the builder

- **Law:** add `uk_incident` to `REGIMES` (`app/schemas/config.py`). About 25
  files name the laws; `grep -rlE "[\"'](dora|nis2|gdpr)[\"']" app` lists them.
- **Country:** `GB` joins the countries in `app/clocks/start_dates.py` with
  `Europe/London`, kept apart from the EU and EEA list because that list also
  decides which weekend rule applies. `applicability_service` offers laws by
  country; `gdpr` stays one key with UK limits, names and sources by country.
- **Firm types:** a UK list next to `ENTITY_TYPES`, each with its report type
  and whether the PRA regulates it.
- **Facts:** two for the incident test, five for the thresholds, one for
  payment services and one for the time of resolution, all in
  `app/schemas/facts.py`. They show only for UK firms.
- **Rules:** `uk_incident_v1.yaml`, `applies_from: 2027-03-18`, two rules
  combined with `all`, so an incident that meets only the first one triggers
  the second-person check by itself. A threshold that is not asked of this
  firm must count as "no", not as unknown.
- **Clock:** `app/clocks/uk.py`, pure like the others. Working days from the
  `holidays` package: the union of England, Wales, Scotland and Northern
  Ireland. Provisional deadlines only for payment service providers.
- **Stages:** `uk_initial`, `uk_intermediate`, `uk_final`. The update on
  resolution is a duty without a date (`duty_service.py`).
- **Form:** `app/drafting/uk_form.py` and its service, after the DORA pair;
  answers in a new JSON column on the incident, erased with the rest.
- **Migrations** for the new settings, the form answers and the stages.
- **Audit trail:** no format change; existing events are not touched.

### Order

Each step is its own pull request, starts with failing tests and leaves the
EU tests unchanged and passing on SQLite and Postgres.

1. UK as a country: settings, firm types, which laws apply.
2. The questions and the rule file.
3. Deadlines, reminders and what blocks closing.
4. The report form, exports and printable forms.
5. UK GDPR, once its text has been read.
6. Guides (`rules.md` with a source and a test for each rule,
   `limitations.md`, `roadmap.md`, README) and a browser walkthrough as a UK
   bank, a UK payment firm and a small FCA firm.

UK choices stay hidden in Settings until steps 1 to 4 are in, so main never
offers half a law.

### Tests that must exist

- The first report for a bank decided at a known time; for a payment firm
  detected at a known time; and for a bank that answered that payments are
  not affected.
- 30 and 60 working days across Easter, across 12 July (Northern Ireland
  only) and across the turn of the year with Scotland's 2 January, checked
  against dates counted by hand.
- The clock change in March and October, London time.
- A small firm is never asked for an update or a final report.
- A reported incident later found not reportable still owes its final report
  at a bank, and nothing at a small firm.
- A Finnish bank's pages, deadlines and reports are the same before and after.

## Sources

Read on 31 December 2026 unless noted.

- FCA, [PS26/2](https://www.fca.org.uk/publication/policy/ps26-2.pdf), with
  the rules (FCA 2026/6): SUP 15.14 and 15.18, SUP 15 Annex 15
- FCA, [FG26/3](https://www.fca.org.uk/publication/finalised-guidance/fg26-3.pdf),
  guidance on incident reports
- PRA, [PRA2026/7](https://www.bankofengland.co.uk/-/media/boe/files/prudential-regulation/policy-statement/2026/march/ps726app1.pdf),
  Regulatory Reporting chapter 25
- PRA, [SS1/26](https://www.bankofengland.co.uk/-/media/boe/files/prudential-regulation/supervisory-statement/2026/ss126-march-2026.pdf),
  its expectations. It cites the rule as chapter 24; the rule text says 25
- PRA, [LIAF03/26](https://www.bankofengland.co.uk/prudential-regulation/publication/2026/december/low-impact-amendments-finalisation-december-2026),
  the December 2026 changes to the form
