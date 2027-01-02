# Plan: Corvin for Singapore firms

Status: approved on 1 January 2027, with both recommendations under "Decided by
the owner", and built in the six steps below. Insurers, payment firms and
capital markets firms followed on 2 January 2027. What is under "To check before it
ships" is still open and stands in [limitations](../limitations.md).

## Why

Financial firms in Singapore have one hour to tell their regulator, the
Monetary Authority of Singapore (MAS), about a serious IT incident. A first
report follows within 24 hours and a final one within 14 days. A leak of
customer data goes to a second authority, the Personal Data Protection
Commission (PDPC), with its own deadline. All of this is in force today.
Corvin does the same job for EU and UK firms already.

## What a Singapore firm gets

- It chooses "Singapore" in Settings and sees only Singapore rules.
- From the first minute, the incident page shows the one-hour limit, who to
  phone and what to say.
- Corvin asks the questions the rules ask, and a person decides.
- Corvin shows every deadline, what it runs from and which rule sets it, and
  sends the usual reminders.
- It prepares the answers for MAS's official form, in the form's own order,
  ready to copy.
- For a personal data breach it works out from the answers whether the PDPC
  and the people affected must be told, and prepares both texts.

Approvals, the audit trail, reminders, exports, erasure and alerts from a
SIEM work as they do now.

## Left out

- Serious fraud and suspicious activity. They have a form of their own, due
  within 5 working days under separate notices.
- The extra duties of owners of critical information infrastructure (to the
  Cyber Security Agency) and the circular on publicly noticeable incidents,
  which MAS's form marks as only for the largest banks and those owners. The
  form's boxes for both stay, for a person to tick.
- Part C of the form, the technical traces such as IP addresses and malicious
  files. Security tools hold them. Corvin reminds people to add it after a
  cyber incident.
- The notice's limit of 4 hours of downtime a year for a critical system, and
  its recovery tests. Monitoring tools measure those.
- Filling in MAS's Excel file itself. The file changes (version 1.1 came within
  four months of 1.0), and a broken copy would be worse than copying answers.
- Firms that only process data for someone else. Corvin has no such mode for
  the GDPR either.
- Sending anything, or making the call. A person does that.

Each of these goes into `limitations.md`.

## What must not happen

- An EU or UK user notices any change.
- Corvin gets in the way of the phone call.
- Corvin gives a firm more time than the strictest reading of the rules,
  unless a second person agreed.
- The MAS decision looks automatic. The rule has no figures, so a person
  judges.

## Ways to build it

1. **Two more laws, chosen by country, after a small tidy-up (picked).** The
   UK works this way. Singapore needs the same four things: a list of firm
   types, laws that follow from the type, questions shown only to those
   firms, and a form page. The first step lets the two share them, with no
   visible change.
2. **Rebuild Corvin around "country packs" first.** The UK plan said to look
   at this again now. The two countries differ in their questions, deadlines
   and forms, which a pack would not make simpler. What they share is small
   enough for option 1.
3. **A separate Singapore copy.** Every fix would have to be made twice.

## How it works

### Settings

    Country            [ Singapore                 v ]
    Firm type          [ Bank                      v ]
    MAS firm code      [            ]   (the form requires it)
    Review officer     [ name, phone, email        ]

    Laws that apply    MAS incident reporting
                       Personal Data Protection Act (PDPA)

The firm types come from MAS's own list of twelve, each with its notice
number. A type is offered once its notice has been read.
"Not regulated by MAS" is offered too, and brings the PDPA only.

### Must MAS be told?

| Question | Needed |
|---|---|
| Did a critical system fail, or was there a security breach, such as hacking or a denial of service attack on one, or a breach that compromises customer information? | yes |
| Does it have a severe and widespread impact on the firm's operations? | one of |
| Does it materially affect the firm's service to customers? | these two |

MAS's own examples appear with the questions: a single cash machine that is
down is unlikely to count, a backup that took over without disruption does
not, a failed attempt does not, and the time of day makes no difference.

"No" after a yes to the first question needs a written reason and a second
person. That is Corvin's existing rule.

Sources: Notice FSM-N05 paragraph 2; MAS FAQ A6, A7, A9 and A16 to A19.

### MAS deadlines

| What | When | Source |
|---|---|---|
| Phone call | As soon as possible, within 1 hour of discovery | Notice, paragraph 7; circular, paragraphs 4 to 6 |
| Initial report | Within 24 hours of discovery. MAS's guidance, not the notice, and the page says so | Circular, paragraph 8 |
| Final report | Within 14 days of discovery, or a later day that MAS allowed | Notice, paragraph 8; circular, paragraph 8 |

- **Before a decision** all three are shown as provisional: they count if the
  incident turns out to be one that MAS must be told about.
- **The call sheet** lists what MAS wants to hear: who is calling, what
  happened, when, where, and the impact on services and customers. What
  Corvin knows is filled in. It shows the review officer for office hours
  (Monday to Friday, 8.30am to 6pm) and MAS's 24-hour line.
- **A later day for the final report** needs MAS's permission. Corvin records
  the day and the reason, and a second person agrees, as today.
- No weekend or holiday moves a deadline. None of the texts gives one.

### The MAS form

A "MAS report" page works like the DORA and UK form pages. Part A is the
initial report. Part B completes it for the final one: timeline, affected
systems and customers, financial loss, root cause (from MAS's list of 27),
lessons, and fixes with target dates. What Corvin knows is filled in, and the
page says what is still missing. The printable forms for when Corvin is down
get Singapore versions too.

### Personal data breaches

The PDPC must be told when personal data was involved, it was more than a
mix-up inside one organisation, and one of these is true:

| Question | Who answers |
|---|---|
| Are 500 or more people affected? An estimate is enough | Corvin, from the number |
| Did it include a name or ID number together with something on the official list, or an account together with its password? | a person; the page shows the list |
| Could it cause significant harm in another way? | a person |

The official list covers most of what a financial firm holds: account and
card numbers, deposits, loans, debts, investments and policies. So one
person's data can be enough.

| What | When | Source |
|---|---|---|
| Decide | Without delay. The PDPC's guidelines say generally within 30 days; shown as a guideline with a reminder, not as a legal limit | PDPA s. 26C(2); guidelines 20.4 |
| Tell the PDPC | As soon as practicable, by the end of the third calendar day after the day of the decision | PDPA s. 26D(1) |
| Tell the people affected | At the same time or after, no fixed day. Only for significant harm, not for numbers alone | PDPA s. 26D(2) |

- **Not telling people** is right in four cases: the harm was averted, the
  data was protected, law enforcement or the PDPC forbids it, or the PDPC
  waived it. It works like the GDPR's exceptions today: a written reason and
  a second person. The text to the PDPC then states the grounds.
- **A late report** must give reasons and evidence. Corvin asks for both.
- **The breach register** keeps listing every breach. Singapore asks for the
  steps of the assessment to be documented, and the register shows them.
- Telling the PDPC does not replace telling MAS. Both are tracked.

Sources: PDPA ss. 26A to 26D; Notification of Data Breaches Regulations 2021,
regs. 3 to 6 and the Schedule; PDPC guidelines chapter 20.

## Decided by the owner

Both as recommended.

**1. When does MAS's hour start?** MAS's answers can be read in two ways. One
says that "upon discovery" means after the firm has established that the
incident is serious enough (A12). Another counts one hour from discovering
the malfunction (A14). They differ when an incident looks small at first and
turns serious later.
*Recommended:* count from the moment it was detected, the strict reading. If
the firm established the seriousness later, a person can record that time with
a reason, and the deadlines move once a second person agrees. This is
Corvin's rule for every change that makes a deadline later. The same time
goes on MAS's form as the time of discovery.

**2. May the call be made before anyone approves it?** Today a compliance
user approves every text before it goes out, and the decision has to be
confirmed first. An hour is too short for that.
*Recommended:* yes, for the call only. Anyone who may record a report can
record when it was made and who answered. A second person checks the record
afterwards, as for every report. The two written reports keep today's
approval.

## Choices made in this plan

Say so if any of these is wrong:

- "14 days" ends at the same time of day it started, the stricter reading.
- The 3 days for the PDPC include weekends and holidays.
- If MAS was called and the incident then turns out to be less serious, no
  further report is owed. The page advises telling the review officer. None
  of the texts says what to do.
- The demo stays a Finnish bank.

## To check before it ships

- **The other eight notices.** Those for banks (FSM-N05), insurers (FSM-N03),
  payment firms (FSM-N13) and capital markets firms (FSM-N21) have been read.
  MAS's FAQ describes the same hour and the same 14 days for all twelve, but
  that is not their own text.
- **The regulations behind the notice for capital markets firms.** For some
  incidents it points exchanges, clearing houses, trade repositories and
  benchmark firms to other regulations (paragraph 7).
- **Digital token service providers** have a newer notice (FSM-N30) that the
  FAQ does not list yet.
- **MAS's proposed changes** of June 2026 (consultation P012-2026). No final
  version was found on 2 January 2027. They are meant to start 12 months
  after they are final, and would come in as a new version with its own date.
- **The PDPC's online form.** The law says what it must contain; the form
  itself has not been seen.

## For the builder

- **Laws:** `mas_incident` and `pdpa` join `REGIMES`. The PDPA is a law of its
  own, not a variant of `gdpr`: another test, another starting point, other
  exceptions.
- **Firm types:** `SG_FIRMS` next to `UK_FIRMS` in `app/laws.py`, each with its
  notice number. `is_uk`, `uk_laws` and `mismatch` become questions about the
  firm's country.
- **Country:** `SG` with `Asia/Singapore` in `app/clocks/start_dates.py`,
  outside the list that decides the EU's weekend rule.
- **Facts:** three for MAS, three for the PDPA (on the official list, other
  significant harm, only inside the organisation) and the time of discovery.
  The people affected and "personal data involved" exist already.
- **Rules:** `mas_incident_v1.yaml` (`applies_from: 2024-05-10`, the 24 hours
  from 2026-02-01) and `pdpa_v1.yaml` (2021-02-01).
- **Clocks:** `app/clocks/mas.py` and `app/clocks/pdpa.py`, pure like the
  others. The PDPA one starts from the first confirmed decision, as the UK's
  first report does.
- **Stages:** `mas_call`, `mas_initial`, `mas_final`, `pdpa_commission`,
  `pdpa_individuals`. `mas_call` needs no confirmed run and no approved text.
- **Form:** `app/drafting/mas_form.py` and a service on `official_form.py`;
  answers in a new JSON column, erased with the rest.
- **Exceptions to telling people:** `individuals_service.CONDITIONS` by law.
- **Erasure:** a Singapore firm's legal basis is PDPA section 25.
- **Audit trail:** no format change; existing events are not touched.

### Order

Each step is its own pull request, starts with failing tests and leaves the
EU and UK tests passing on SQLite and Postgres.

1. Let the UK and Singapore share what they have in common. No visible change.
2. Singapore as a country: settings, firm types, which laws apply.
3. The MAS questions, deadlines, call sheet and reminders.
4. The MAS form, exports and printable forms.
5. Personal data breaches.
6. Guides, and a browser walkthrough as a bank and as a firm that is not
   regulated by MAS.

Singapore stays hidden in Settings until steps 2 to 5 are in.

### Tests that must exist

- The hour, the 24 hours and the 14 days from a known time of detection, and
  after a later time of discovery that a second person agreed to. Until they
  agree, the earlier limits stand.
- The call recorded before any decision, and the record checked afterwards.
- A decision at 23:30 and one at 00:30 Singapore time give PDPC deadlines one
  day apart.
- 499 and 500 people. One person with a bank account number. 500 people
  without significant harm: the PDPC is told, the people need not be.
- A breach only inside the organisation is not reported; a lost laptop is not
  covered by that exception.
- A Finnish bank's and a UK bank's pages, deadlines and reports are the same
  before and after.

## Sources

Read on 1 January 2027, the MAS and Statutes Online documents as downloaded
by the owner.

- MAS, [Notice FSM-N05](https://www.mas.gov.sg/regulation/notices/notice-fsm-n05)
  on technology risk management for banks, in force since 10 May 2024, and
  the same for [insurers](https://www.mas.gov.sg/regulation/notices/notice-fsm-n03),
  [payment firms](https://www.mas.gov.sg/regulation/notices/notice-fsm-n13) and
  [capital markets firms](https://www.mas.gov.sg/regulation/notices/notice-fsm-n21)
- MAS, [Circular MAS/TCRS/2025/08](https://www.mas.gov.sg/regulation/circulars/circular-on-financial-institution-incident-reporting)
  on incident reporting, 16 December 2025
- MAS, [Incident Reporting Template](https://www.mas.gov.sg/regulation/forms-and-templates/incident-reporting-template),
  version 1.1 of 9 April 2026
- MAS, [FAQ on the technology risk notices](https://www.mas.gov.sg/regulation/faqs/faqs---notice-on-technology-risk-management),
  13 May 2024
- [Personal Data Protection Act 2012, Part 6A](https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16A-),
  version of 1 January 2027
- [Notification of Data Breaches Regulations 2021](https://sso.agc.gov.sg/SL/PDPA2012-S64-2021),
  version of 1 January 2027
- PDPC, [Advisory Guidelines on Key Concepts](https://www.pdpc.gov.sg/assets/34058be5-ae13-4c40-89e6-1c945d19f65c),
  chapter 20, revised 29 April 2026
