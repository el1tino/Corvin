# Decision records

The big choices, why they were made and what they cost. How things work in
detail: [design-decisions.md](design-decisions.md).

## 1. Deadlines run from recorded events

*December 2026.*

**Problem.** The DORA clock ran from the first confirmation of any
classification. An incident confirmed "not reportable" and later upgraded
to major showed as a day overdue when it was not.

**Decision.** Each clock runs from the event its law names, taken from the
record: DORA from the first confirmed decision that called the incident
major, follow-up reports from the report actually sent, NIS2 from the event
the country's law names, GDPR from awareness. Until a person decides, a
provisional deadline shows for every regime that may apply. The regulatory
profile (entity type, country, regimes) is frozen when a classification is
first confirmed, so a later change to Settings moves no running deadline.

**What it costs.** Someone has to record the events: a report sent and not
recorded keeps its deadline open. A correction to a frozen profile takes a
reason, and one that would move a deadline later waits for a second person.

## 2. Personal data is erased by destroying keys

*December 2026.*

**Problem.** An audit trail must never change, and personal data must be
erasable. Rewriting old events would break the chain that makes the trail
worth having.

**Decision.** The text of an incident's audit events is encrypted under a
key of that incident, and the chain holds only a keyed hash of it. Erasing
the incident destroys its keys and its text. The chain still verifies, and
the text can no longer be read or guessed. Erasing takes a legal basis, a
note and a second person, and nothing is erased automatically.

**What it costs.** Backups made before an erasure still hold the keys until
they expire. Events from before this format keep their text; the owner
confirmed that they are demo data. Who did what stays: staff names are part
of the evidence.

## 3. Corvin does not contain or fix incidents

*December 2026.*

**Problem.** Tools beside Corvin isolate machines and block accounts. Adding
that here was an obvious next step.

**Decision.** Corvin records, decides, counts down and drafts. It has no
connection that changes another system, and it sends nothing to an
authority by itself.

**Why.** Acting on machines and accounts risks destroying evidence, needs
far more rights than listening does, and is a different product. What the
team did elsewhere is recorded here as facts, with its time.

**What it costs.** People move between two tools, and a person submits each
report and records it.

## 4. No AI writes or rewords a report

*22 December 2026.*

**Problem.** Corvin could send a finished draft to an AI model to make its
prose read better. A report is mostly fixed fields the model was not allowed
to touch, so there was little to improve. In return, the text of an incident
that might still be going on left the company, and a person had to compare
two versions while a deadline was running.

**Decision.** The feature is gone, with its settings and packages. Drafts
come from templates and the incident's own data only.

**What it costs.** Someone fixes an awkward paragraph by hand. Drafts an AI
reworded before this keep their text and who accepted it. One that nobody
accepted cannot be approved or exported; a new version replaces it.

## 5. A rule applies from its start date

*22 December 2026.*

**Problem.** The highest version of a rule took over the moment it was
installed, and deadline lengths had no version at all. A law change could
only be installed on the day it started, and it would have moved the
deadlines of incidents that began before it.

**Decision.** Every rule version and every deadline length has the day it
applies from, in the entity's own country. The version in force when the
organisation became aware of an incident governs it, because that is what
the laws' own time limits run from; Finland's NIS2 law counts from
detection, so there detection decides. A law with a transition rule of its
own gets that rule instead; none of today's has one. If someone corrects the
time so that other rules apply, Corvin runs them and asks a person to
confirm again.

**What it costs.** Someone has to notice that a law changes and add the new
version. Corvin downloads no rules by itself: a rule that changed without a
person reading it would be worse than one that is a few days late. The Rules
page asks a person to compare the rules with the law every three months, and
lets them warn everyone until the new version is in.

## 6. Another country is one more law, not a second Corvin

*1 January 2027.*

**Problem.** The UK's rules for financial firms work differently from
DORA's: no figures, a deadline that runs from a decision, a final report
counted in working days, and another form. More countries may follow.

**Decision.** The UK's incident rules are a fourth law beside DORA, NIS2 and
GDPR, in the same rule files, clocks, reminders, approvals and audit trail.
The firm type in Settings decides which laws apply, and a UK firm never sees
DORA or NIS2. Each country's own form is its own list of fields behind one
shared form page.

**What it costs.** One deployment is under the law of one place, which
follows from one legal entity per deployment. Some places name the laws one
by one and get one more name for each country.

**Since then.** Singapore came in the same way, with two laws of its own.
What it shares with the UK is a list of firm types, laws that follow from the
type, questions and settings that only its firms see, and a form page. That is
one small table in `app/laws.py`, so "country packs" were not built.

## What the owner decided

The numbers are the ones the code refers to.

| No. | Question | Answer |
|---|---|---|
| 1 | One legal entity per deployment, or a group? | One legal entity |
| 2 | Second-person check with one person on duty? | An emergency path: one person goes ahead with a reason, and it is flagged and reviewed afterwards |
| 3 | Does any database hold real personal data? | No |
| 4 | Who is the demo for? | A Finnish bank under DORA and GDPR |
| 8 | Does malicious access alone make a DORA incident major? | Yes, also when no data loss is known (2024/1772 Articles 8(1) and 9(5)(b), ESA Q&A 2026_7779) |
| 10 | Who approves the final text of a report? | One compliance user; a second person then checks the recorded submission |
| 11 | Who gets a reminder nobody acknowledges? | A deputy, then management, set in the environment |
| 12 | Who confirms when the entity became aware? | Anyone who edits facts, by name; moving it later needs a second person |
| 13 | How are alert sources recognised? | A secret per source; the shared token is gone |
| 15 | How long are records kept? | An admin sets a period per kind of record; what is past it is listed, never erased automatically |
| 16 | Who may erase an incident? | A compliance user asks and a different person agrees; no emergency path |
| 17 | Which legal bases can an erasure name? | Retention period ended, erasure request upheld, data entered by mistake, plus a note |
| 18 | Do staff names stay after an erasure? | Yes |
| | Does the authority's reference stay after an erasure? | Yes: it proves that the incident was reported, and names nobody |
| | Who may reopen a closed incident? | A compliance user or an admin, with a written reason and no second person; until then it takes no changes, and its open deadlines keep running |
| | Is a root cause required to close an incident? | Yes, from Corvin's own short list, which names no country's law and allows "not established" |
| | How are DORA repeat incidents handled? | Corvin checks every month and proposes a combined incident; a person confirms it, or a compliance user or an admin closes it as not a repeat, with a written reason. Awareness is when the last of them was detected, as 2025/302 Annex II field 2.2 says, so the first report is due 4 hours after the confirmation |
| | Which rules govern an incident when a law changes? | Those in force when the organisation became aware of it, or detected it where the law counts from detection; the law's own transition rule comes first. The owner asked for the safest option; this was picked for them |
| | Who says Corvin's rules match the law, and who warns when they don't? | A compliance user, on the Rules page. Admins can too, as for everything else compliance does. The audit trail keeps every check and every warning |
| | Should Corvin keep a GDPR breach register? | Yes, because Article 33(5) requires one. It is read from the incidents, with two short texts added; everyone signed in sees it, and compliance and admins can export it, as with the other exports (this last part was chosen for the owner) |
| | Who decides that people at high risk need not be told of a breach one by one? | A compliance user or an admin names the condition of GDPR Article 34(3) and writes why, and a second one agrees; the emergency path applies as for the other checks |
| | May Corvin show a UK payment firm the 4 hours when payments may not be affected? | Yes, unless a person answers that payment services are not affected (SUP 15.14.18DD does not say that they must be) |
| | Should Corvin record the review after a major incident? | Yes, because DORA Article 13(2) requires one: short answers, or only the day and where the review is kept when the team writes it in another tool. An incident without it is closed only by compliance, with a reason. A UK firm writes it once, on the regulators' form |
| | When does MAS's hour start? | When the incident was detected, the stricter reading of MAS's FAQ (answers 12 and 14). A later time of discovery is recorded with a reason and counts once a second person agrees |
| | Must the phone call to MAS wait for an approval? | No. Anyone who may record a report as sent makes and records it, before any decision, and a second person checks the record afterwards. The written reports keep their approval |
| | Which timestamp authority? | Sectigo as the documented example; off until a deployment sets one |
| | May production run on SQLite? | No: only Postgres refuses changes to the audit trail |

## Still open

- **Closing undecided.** An incident may be closed while nobody has confirmed
  its classification, which ends its provisional deadlines.
- **A rejected report.** When an authority rejects a DORA initial
  notification, the next deadline keeps running from the rejected one, the
  stricter reading.
- **Sign-in.** Two-factor sign-in and CSRF tokens were set aside.
