# Scope and honest limitations

What Corvin does not do, or does not do yet. The short list is in the [README](../README.md#known-limits).

What is done and what is planned next: [`docs/roadmap.md`](roadmap.md).

- The shipped thresholds are a **starting point** modelled on the DORA
  classification RTS, NIS2 Art. 23 and GDPR Art. 33; each YAML file carries a
  disclaimer and must be reviewed against the primary texts and the customer's
  national transposition before live use. That review is a legal task, not a
  code task, which is exactly why the rules are editable data.
- Single tenant by design. Multi-tenant/MSSP mode, native SIEM connectors,
  the DORA Register of Information (xBRL-CSV), and any direct submission to an
  authority portal are out of scope.
- The DORA reports have the fields, names and formats of the official form,
  but Corvin does not write the authority's own file: each country takes the
  form its own way, as a spreadsheet or in a portal, so a person copies the
  answers over. They cover one entity reporting for itself, in euros. One
  report for several entities (2025/302 Art. 7), a report sent by a third
  party (Art. 6) and the voluntary notice of a cyber threat (Annex III) are
  not covered.
- The reports to the FCA and the PRA have the fields of their online form,
  but a person copies them over, and attaches any documents there. Ten
  affected business services fit in one report.
- The UK rules in Corvin start on 18 March 2027. What applied before, and the
  older form for payment services, is not covered. Neither the rules nor the
  guidance say what counts for an incident that straddles the day. Corvin
  goes by the day the firm became aware of it.
- For a UK firm Corvin covers incident reports and personal data breaches. It
  does not cover the register of important outside suppliers, the Bank of
  England's rules for payment systems and clearing houses, Lloyd's special
  arrangements, or the general duty to tell the regulators what they would
  expect to hear (FCA Principle 11, PRA Fundamental Rule 7).
- Corvin sees two of the significant changes that call for an update to the
  UK regulators: the incident is resolved, or it meets another threshold. A
  person has to notice the others, which the incident page lists.
- A UK firm is under the UK's own GDPR. Corvin works from the EU's text and
  links to it, and the UK's has not been compared with it yet.
- One Corvin follows EU or UK law, not both. A group with a firm in each
  runs two.
- Repeat incidents (2024/1772 Art. 8(2)) are found by the kind of root cause
  chosen at closure, so an incident still open, without one or "not
  established" is not compared. The law asks for the same specific cause, so a
  person has to judge that. Their figures are added up, which counts a client
  hit twice twice; a person corrects them before confirming. An incident
  counts in one combined incident at a time.
- An authority can decide that a significant entity gets no weekend or holiday
  relief (2025/301 Art. 5(6)). Corvin has no setting for that decision.
- NIS2 intermediate reports on request and progress reports for ongoing
  incidents (Art. 23(4)(c) and (e)) are not tracked.
- Deadline lengths (4h, 24h, 72h, one month) are in code
  ([`app/clocks/`](../app/clocks)), not in the YAML rules. A new length is one
  entry with a start date; a law that works in a different way is a code
  change with tests.
- Corvin does not notice by itself that a law changed. The Rules page asks a
  person to compare every three months, and a warning posted there is only
  text: deadlines follow the old rule until the new version is installed.
- The breach register is as good as the incidents behind it. It lists what
  was entered in Corvin with "personal data involved" answered yes, and marks
  a missing text without blocking closure; a closed incident has to be
  reopened to add one. An erased incident keeps its place with the counts,
  the dates and the decision, but not its texts, so erase one only when its
  documentation is no longer needed.
- Corvin's GDPR part is for a controller, the organisation that decides why
  and how the data is used. A processor's duty to tell its controller
  (Art. 33(2)) and its own records are not covered.
- Corvin drafts the notice to the people affected and records that it went
  out. It does not send it, and holds no list of who they are. It also does
  not check for national laws that limit telling them (Art. 23).
- DORA leaves out some small entities, such as small insurance intermediaries
  (Art. 2(3)). Corvin does not ask about that: they choose "Other organisation".
- National rules may differ from the EU texts. Only Finland's NIS2 rule is
  encoded (Cybersecurity Act 124/2025 runs both clocks from detection); any
  other country follows the Directive text and the incident page says its
  national law is not encoded. Finnish guidance on what counts as detection
  has not been reviewed. The weekend rule uses national bank
  holidays from the `holidays` package and the capital's time zone, so
  regional holidays are not included. A half day, such as a Swedish bank's
  Maundy Thursday, counts as a working day.
- Who exported an audit trail is recorded, and so is every draft export. Who
  only looked at an incident's page is not.
- Sign-in is email and password only; there is no two-factor
  authentication or single sign-on yet.
- The audit trail is tamper-evident, not tamper-proof. Anyone holding the
  database and the signing key can rewrite events after the last checkpoint
  stored elsewhere, so store checkpoints often and keep the key on a separate
  signer ([`docs/audit-signer.md`](audit-signer.md)). Whoever runs both
  the signer and the checkpoint store can still re-sign history. With an
  outside timestamp authority ([`docs/timestamps.md`](timestamps.md)) they
  cannot date it back without that showing. That is off by default, and the revocation of the
  authority's certificate is not checked. The `audit.transition`
  record that starts hash format 4 is signed only by a key in the app's
  environment, not through the signer. On Postgres the app's role cannot switch off the
  audit triggers, but the role that owns the tables, and the database's
  administrators, can ([`docs/database-roles.md`](database-roles.md)). The incidents' audit keys
  live in the same database, so a backup holds them until it expires, and
  erasing an incident does not reach backups taken before. Events written
  before hash format 4 keep their text in the chain and cannot be erased
  (they are demo data only). An incident's export carries a signed manifest,
  which shows events taken out of the file after Corvin made it. It does not
  prove that Corvin itself put every event in: that takes the full trail, or
  proofs of inclusion, which are not built. With signed checkpoints off the
  manifest is unsigned and shows accidents only. Other incidents' hash format 1
  events are checked by linkage only.
- Form posts rely on `SameSite=Lax` cookies rather than CSRF tokens, which
  is adequate for a single-instance MVP and called out in code.
- The webhook's per-source limit counts in the database without a lock, so
  a burst arriving at once on several workers can overshoot it slightly.
  Calls that fail the signature check are logged but not limited: put a
  reverse proxy limit in front of the endpoint if it faces the internet.
