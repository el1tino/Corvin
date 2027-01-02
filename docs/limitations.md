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
- Corvin sees three of the significant changes that call for an update to the
  UK regulators: the incident is resolved, it meets another threshold, or
  someone fills in its origin on the form. A person has to notice the others,
  which the incident page lists.
- A UK firm is under the UK's own GDPR. Corvin works from the EU's text and
  links to it, and the UK's has not been compared with it yet.
- In Singapore Corvin has four of MAS's twelve notices: for insurers
  (FSM-N03), banks (FSM-N05), payment systems and digital payment tokens
  (FSM-N13) and capital markets firms (FSM-N21). The others have not been
  read, so for example a finance company, a money broker or a financial
  adviser gets no MAS deadlines.
- The notice for payment firms covers designated payment systems and digital
  payment token services. MAS's FAQ says that it covers all licensees; the
  notice itself does not say so, and Corvin follows the notice. Another firm
  with a payment licence should ask MAS which rules it is under.
- Exchanges, clearing houses, trade repositories and benchmark firms are under
  the notice for capital markets firms, but for some incidents it points to
  other regulations (paragraph 7), which have not been read. Corvin doesn't
  offer them as a kind of firm.
- The changes that MAS proposed in June 2026 (consultation P012-2026) are not
  in: no final version was found on 2 January 2027.
- For a firm in Singapore Corvin does not cover MAS's separate form for fraud
  and suspicious activity (due within 5 working days), the duties of owners
  of critical information infrastructure to the Cyber Security Agency, or the
  circular on publicly noticeable incidents. MAS's form has boxes for the
  last two, which a person ticks.
- Corvin does not measure the 4 hours that MAS lets a critical system be down
  in a year, or test how fast one recovers. Monitoring tools do.
- The MAS report is text to copy into MAS's Excel file. Corvin does not fill
  in the file, and leaves out its part C, the technical traces such as IP
  addresses, which security tools hold.
- Nobody has compared Corvin's text for the PDPC with the PDPC's online form:
  it follows what the law says the form must contain.
- One Corvin follows the law of one place: the EU, the UK or Singapore. A
  group with firms in more than one runs one for each.
- Repeat incidents (2024/1772 Art. 8(2)) are found by the kind of root cause
  chosen at closure, so an incident still open, without one or "not
  established" is not compared. The law asks for the same specific cause, so a
  person has to judge that. Their figures are added up, which counts a client
  hit twice twice; a person corrects them before confirming. An incident
  counts in one combined incident at a time.
- An authority can decide that a significant entity gets no weekend or holiday
  relief (2025/301 Art. 5(6)). Corvin has no setting for that decision.
- Cloud, hosting, managed IT and other digital providers have NIS2 limits of
  their own (Implementing Regulation 2024/2690, Articles 3 to 14). Corvin
  says so at the question but does not check them, nor whether repeated
  smaller incidents count together as one (Article 4).
- NIS2 intermediate reports on request and progress reports for ongoing
  incidents (Art. 23(4)(c) and (e)) are not tracked, and notices to the
  recipients of an affected service (Art. 23(1)) are not drafted.
- One confirmation covers every law an incident falls under. They can't be
  confirmed one at a time.
- DORA lets a firm send two or all three of its reports together once the
  incident is over or its cause is known (2025/302 Art. 2). In Corvin each is
  made and recorded on its own.
- Deadline lengths (4h, 24h, 72h, one month) are in code
  ([`app/clocks/`](../app/clocks)), not in the YAML rules. A new length is one
  entry with a start date; a law that works in a different way is a code
  change with tests.
- Corvin does not notice by itself that a law changed. The Rules page asks a
  person to compare every three months, and a warning posted there is only
  text: deadlines follow the old rule until the new version is installed.
- The breach register is as good as the incidents behind it. It lists what
  was entered in Corvin with "personal data breach" answered yes, and marks a
  missing text without blocking closure; a closed incident has to be
  reopened to add one. An erased incident keeps its place with the counts,
  the dates and the decision, but not its texts, so erase one only when its
  documentation is no longer needed.
- Corvin's part on data breaches is for a controller, the organisation that
  decides why and how the data is used. A processor's duty to tell its
  controller (GDPR Art. 33(2), PDPA section 26C(3)) and its own records are
  not covered.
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
  Calls without a good signature or key are logged but not limited: put a
  reverse proxy limit in front of the endpoint if it faces the internet.
- Elastic and Microsoft Sentinel can't sign their alerts, so they send a key.
  That shows who sent an alert, not that nobody changed it on the way, so it is
  only as safe as the https connection and the place the key is kept.
