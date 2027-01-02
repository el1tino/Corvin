# Roadmap

This is where the improvement brief stands, item by item. The big choices
and the owner's decisions are in [`decisions.md`](decisions.md), the legal
rules in [`rules.md`](rules.md). Updated 2 January 2027.

## Done

- **Phase 0, baseline:** status table and reproduction tests for problems
  A to L.
- **Phase 1, correct and safe:** C1 to C8 and M11.
- **Phase 2, trustworthy inputs and outputs:** H1, H2, H3 and M8.
- **Phase 3, defensible evidence:**
  - M1: canonical format and cross-language vectors.
  - H4: the records behind decisions committed to the chain.
  - H5: erasable incident content, erasure with a second person, retention
    periods.
  - M2: separate signer, key rotation, checkpoints after key events,
    https-only destinations.
  - M4: the app's database role cannot switch off the audit triggers;
    migrations run as a separate owner.
  - M6: a daily check of the trail from another host, with alerts and a
    readable report; every export of the trail is logged.
  - M5: a signed manifest in every export, so events taken out of the file
    show.
  - M3: checkpoints timestamped by an outside authority (RFC 3161), so
    history cannot be dated back.

- **Polish (section 9 and the gaps after it):**
  - the README, the licence, SECURITY.md, the threat model, the backup guide,
    decision records and a table from each rule to its article and test;
  - type checks, a secret scan and the verifier run on a frozen sample trail
    in CI;
  - failure drills as tests, and fixes for what they found;
  - alert text treated as plain text in pages, drafts, exports, Slack and
    email, and old incidents' filled-in profiles marked as such;
  - the incident page opens with what is due next, what it is based on and
    what is missing;
  - printable fallback forms with the authority contacts.

- **After the polish:** AI rewording removed; reopening a closed incident is
  its own recorded step; M10, part: a root cause required at closure;
  section 6, item 1: a monthly check for DORA repeat incidents; a start date
  on every rule version and deadline length; a Rules page with a
  three-monthly check against the law and warnings on affected incidents
  (Phase 5, item 5); a GDPR breach register with every breach, reported or
  not (section 6, item 6, part); what DORA asks for besides the reports: the
  notice to clients, taking back "major", the updated intermediate report
  and the notice of a delay (section 6, part); a sender script, a
  connection test and a guide for connecting a SIEM.

## Next, up to the brief's cut line

Everything up to the cut line is done. The brief says to stop adding
features here and make Corvin presentable.

*Ask the owner before building:* multi-factor login was set aside earlier
("do not add now"), and page views of incident data are not logged (exports
are).

## Later: other countries

The United Kingdom is in: the FCA's and the PRA's incident reporting rules,
which start on 18 March 2027. Comparing the UK's own GDPR with the EU's text
is next.

Singapore is in for banks, insurers, capital markets firms, payment systems and
digital payment token services, and for firms that MAS does not regulate
([plan](plans/singapore-incident-reporting.md)). MAS's other eight notices
follow when a firm needs one.

Nothing is built for the others yet. In the order they fit best: the United
States, then the United Arab Emirates once its rules are clearer. Each one
needs its official texts read first.

## Maybe later

On 2 January 2027 the owner went through what was left of the brief's Phase 4.
Two items stay, each only if a firm asks for it:

- **Combined DORA reports.** Sending two or all three reports together, as
  Implementing Regulation 2025/302 Article 2 allows. Until then each is made and
  recorded on its own.
- **A mode for data processors.** A company that handles data for others has to
  tell its client about a breach (GDPR Art. 33(2), PDPA section 26C(3)).

Each needs its source article checked against the official text, an effective
date and a test.

## Dropped

Because they go beyond what Corvin is for, or nobody needs them:

- **On 1 January 2027:** fact provenance (M7), links, merge and split of related
  incidents (the rest of M10), an exercise mode, a regulator inquiry pack and an
  impact simulator.
- **On 2 January 2027:** one obligation record per regime (the rest of H6), NIS2
  intermediate and progress reports and notices to service recipients, resumable
  multi-step operations (M9), and early-warning drafts limited to facts and
  marked suspicions (M12).

## Done from Phases 4 and 5

- **GDPR:** phased follow-ups, and an Article 34 task with its exemptions.
- **DORA template fields:** the DORA form page, which names what the next
  report still lacks.
- **Rule freshness check:** the Rules page. A person does the checking.
- **Post-incident review:** a section of the incident page, with what DORA
  Article 13(2) asks for, or only where the review is kept.
