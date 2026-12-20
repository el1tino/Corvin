# Roadmap

This is where the improvement brief stands, item by item. Each item's details
and the Phase 0 findings are in [`phase0-status.md`](phase0-status.md).
Updated 20 December 2026.

## Done

- **Phase 0, baseline:** status table and reproduction tests for problems
  A to L.
- **Phase 1, correct and safe:** C1 to C8 and M11.
- **Phase 2, trustworthy inputs and outputs:** H1, H2, H3 and M8.
- **Phase 3, defensible evidence (part):**
  - M1: canonical format and cross-language vectors.
  - H4: the records behind decisions committed to the chain.
  - H5: erasable incident content, erasure with a second person, retention
    periods.
  - M2: separate signer, key rotation, checkpoints after key events,
    https-only destinations.

## Next: the rest of Phase 3

In the brief's order:

1. **M4, database roles.** The running app must not own the tables or be
   able to turn off the audit triggers. Migrations run as a separate role.
2. **M6, routine verification.** Run the verifier daily from another host,
   alert on failure, produce a report a non-engineer can read, and log who
   exported what and when.
3. **M3, independent time proof.** Timestamp checkpoints through an RFC 3161
   authority. *Needs the owner:* which authority to use, and network access
   to it from this environment.
4. **M5, export completeness.** A signed manifest on exports with scope,
   event count and highest sequence number.

## Then, up to the brief's cut line

The brief says to stop adding features here and make Corvin presentable.

- **Polish (section 9).** Already in place:
  - the README, with its new opening (positioning, five-minute start, known
    limits), cut to about 250 lines, with the detail on its own pages
    (features, design decisions, webhook contract, configuration, tests,
    limitations);
  - the licence, SECURITY.md and a one-page threat model
    ([threat-model.md](threat-model.md));
  - the backup and restore guide;
  - CI with tests, lint and dependency audit;
  - the browser security headers.

  Still to do:
  - short decision records (anchors, crypto-shredding, no containment);
  - a table mapping each rule to its article and test;
  - type checks and secret scanning in CI;
  - the Python verifier run against a sample chain in CI (the JavaScript
    check of the hash vectors already runs there);
  - failure drills as tests (database down at a deadline, email and Slack
    down, clock drift, daylight saving inside a 24-hour window, a webhook
    storm, a signer outage);
  - on the incident page, what is due next, what it is based on and what
    is missing, with times in local time and UTC;
  - printable fallback templates and authority contacts;
  - *check first:* escaping of hostile alert text in CSV exports, and the
    backfill marking of incidents from before C1 and C2.
- **M10, part:** a root-cause category required at closure. The DORA
  recurring-incident check depends on it.
- **DORA recurring incidents (section 6, item 1):** a monthly check of two
  or more incidents in six calendar months with the same root cause.
- **GDPR breach register (section 6, item 6, part):** every breach,
  including those not notified, and why.

*Ask the owner before building:* multi-factor login was set aside earlier
("do not add now").

## Postponed: Phases 4 and 5

The owner decided on 20 December 2026 to postpone these until the work up
to the cut line is done. Nearly every item is a legal rule, so each one
needs its source article checked against the official text, an effective
date, a test and often an owner decision.

**Phase 4, complete the law**

- **H6, rest.** One obligation record per regime, each with its own anchor,
  profile and lifecycle. Today one confirmation covers all regimes.
- **Section 6 flows:**
  - DORA client notification;
  - DORA reclassification from major to non-major;
  - DORA updates after the first intermediate report, including the
    monthly rhythm;
  - NIS2 intermediate, progress and final reports, and notices to service
    recipients;
  - the rest of GDPR: phased follow-ups, an Article 34 task with its
    exemptions, and a processor mode;
  - structured DORA template fields;
  - the DORA delay notice;
  - combined submissions.
- **Remaining Medium items:**
  - M7: fact provenance;
  - M9: resumable multi-step operations;
  - M10: links, merge and split of related incidents;
  - M12: early-warning drafts limited to facts and marked suspicions.

**Phase 5, what sets it apart**

1. **Exercise mode:** synthetic incidents on a fast clock.
2. **DORA template checker.**
3. **Regulator inquiry pack.**
4. **Impact simulator.**
5. **Rule freshness check.**
6. **Post-incident review.**
