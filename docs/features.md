# What Corvin does

The full tour, feature by feature. The [README](../README.md) has the short version.

1. **Intake.** One documented JSON webhook any SIEM/EDR/scanner can post to, plus a manual form.
   Each sending system signs its calls with its own secret, or sends its own
   key if it can't sign (Elastic, Microsoft Sentinel), and the source is
   whoever's secret or key it was, never what the payload says. The same
   alert sent twice (same source and `source_reference`) returns the
   existing incident and logs the repeat delivery without touching its
   facts, also when the two arrive at the same moment. If that incident is
   closed by then, the alert opens a new one and the two name each other. One file a SIEM can
   run turns its alert into this format, signs it and sends it, with a test
   call that opens no incident ([Connect a SIEM](connect-a-siem.md)).
2. **Classification.** A transparent, versioned, *rules-as-data* engine returns
   `reportable` / `not_reportable` / `needs_human_input` per framework, with
   which rules fired and which facts are still missing, in plain language.
   DORA follows Delegated Regulation 2024/1772 Articles 6, 8(1) and 9 (ruleset
   version 2; incidents classified under version 1 keep it). Every version
   says from which day it applies, so a law change can be installed early and
   an older incident keeps the rules it started under. Only the regimes
   that apply to the entity are evaluated: for a financial entity under DORA,
   NIS2 shows as "not applicable, DORA applies instead" unless an admin records
   an override for national rules. With no entity type set, all three are
   evaluated and a warning says so.
3. **Sign-off.** Nothing downstream is authoritative until a named user confirms
   the classification. Editing facts after a run invalidates it.
4. **Clocks.** Statutory deadlines per framework, computed in UTC from the
   correct start moment for each regime, displayed in the customer's timezone.
   Each length has a start date too, chosen the same way.
   A DORA deadline on a weekend or bank holiday in the entity's member state
   moves to noon of the next working day (2025/301 Art. 5(4)), except the
   initial and intermediate reports of the entities Art. 5(5) excludes; the
   reason is shown next to the deadline. NIS2 clocks follow the country's
   law: Finland's Cybersecurity Act 124/2025 runs both from detection, other
   countries follow the Directive (from awareness) and the page says their
   national law is not encoded, and with no country set the clock runs from
   the earlier of the two and says so. Changing the detection or awareness
   time is recorded with the old and new value.
5. **Drafts.** Authority-specific notifications filled verbatim from the
   incident's own data; anything unknown is a visible `[PLACEHOLDER]`. Exported
   as DOCX/PDF. A named compliance user approves the final text once no
   placeholder is left; recording it as sent anchors the follow-up clocks and
   locks that draft: a correction is a new version. No AI is involved. The
   DORA reports are the official form (item 26).
6. **Audit trail.** Every write, run, sign-off, draft, export and submission is
   an append-only, hash-chained event that keeps a tamper-evident record of
   decisions and actions, with a SHA-256 of every draft text and exported
   file. An Audit page shows the whole trail,
   account and settings changes included, with search and filters; one click
   recomputes every hash and records who checked and what they found. The full
   trail, or one incident's, downloads as a JSON file an auditor can check
   without Corvin using `scripts/verify_audit_export.py`, and signed
   checkpoints kept outside the database show whether events were deleted.
   An outside authority can timestamp each checkpoint, so its date does not
   rest on Corvin's own clock.
   A signed manifest in the file shows whether events were taken out of it
   after the download. Each download is recorded, and a daily check from
   another host verifies the trail and writes a report for non-engineers.
7. **A dashboard that answers "what needs me?"** One row of tabs counts what's
   overdue, due within 24 hours, awaiting sign-off and not yet classified, and
   each one filters the list. Incidents are ordered by urgency, each starts
   with its next deadline as "Overdue by 3h" or "In 3h 59m", and each names the
   one next action ("Confirm classification", "Submit DORA initial
   notification"). A deadline met by a recorded submission stops counting. An
   incident's page opens with the time left, the next action and one line that
   puts every report under every law in order of time, with now marked on it.
   On a phone, rows become blocks with the deadline first. A search box finds
   incidents by title, description, source or ID, and long lists are paged:
   closed incidents are counted and paged in the database, so the page stays
   fast as history builds up.
8. **Settings for admins.** Authorities, entity, entity type, the regimes that
   apply, and display timezone are edited in the app, validated (an unknown
   timezone is rejected instead of breaking every page) and audited field by
   field.
9. **Reminders, so nobody has to be watching.** As a statutory deadline
   approaches (halfway through its time limit, 2 hours and 30 minutes before,
   by default) and if it passes, Corvin posts to Slack (or any
   Slack-compatible webhook) and/or sends an email, once per stage, and
   records each delivery in the audit trail. While a classification is not
   confirmed no deadline reminder goes out; instead Corvin escalates
   "classification not confirmed" 12 hours and 4 hours (by default) before the
   earliest provisional deadline, and when it passes, and flags an open
   incident with no awareness time. A law that a confirmed classification
   leaves undecided, or whose "not reportable" a second person has not agreed
   with, gets the same reminders. Messages leave out the incident title by
   default, since a chat or mail provider may sit outside the EU. Item 19
   covers what happens when a channel fails or nobody reacts.
10. **Accounts managed in the app.** Admins add people, change roles, reset
    passwords and deactivate accounts from a Users page, every change audited
    (never the password itself). A password an admin sets is one-time: its
    owner must choose their own before anything else opens. The
    last active admin can't be demoted or deactivated, so an organisation can't
    lock itself out, and a production deployment gets its first admin from
    `scripts/create_admin.py`.
11. **Closing never drops a live deadline.** An incident with open statutory
    deadlines, or something else the law still asks for (items 25, 27 and 29), can't be closed
    (the API answers 409 with the list). A compliance
    user can close it anyway with a reason from a fixed list and a written
    justification; it then appears under "Closed with exceptions" and its
    deadline reminders keep running. A reportable incident without an
    awareness time can't be closed either, because its deadlines can't be
    worked out until someone gives that time. Closing takes a root cause from a short
    fixed list; incidents closed before Corvin asked for one are shown as
    having none. While an incident is closed its facts, times, classification
    and profile can't change (409); a compliance user or an admin reopens it
    with a written reason, on the record. One permission policy
    (`app/services/permissions.py`) covers the API, the dashboard and the
    services, and a test walks every route for every role.
    **Repeat incidents.** Once a month Corvin compares incidents that were
    not major on their own. At least two with the same root cause within six
    calendar months, whose figures together meet the DORA criteria, become
    one proposed combined incident with links to its parts, waiting for a
    named person like any other. A compliance user can close it as not a
    repeat, with a written reason. The dashboard says when it last looked and
    which incidents it could not judge because facts are missing. An admin
    turns it off, with a second admin's check, for a microenterprise or a
    DORA Article 16(1) entity.
12. **Deadlines run from recorded events, under a frozen profile.** The DORA
    initial clock starts at the first confirmed run that called the incident
    major, not at whichever run is newest, and the page shows how long that
    call took after awareness. The regulatory profile (member state, entity
    type, frameworks) is frozen when a classification is first confirmed, so
    changing the settings later doesn't move a live deadline. A compliance
    user can correct an incident's profile with a written reason; the
    correction is versioned in the trail. Every clock says what it runs from,
    under which rule and profile version, and each change to a computed
    deadline is kept as a numbered version with its trigger.
13. **New facts reopen a confirmed decision when they matter.** After
    confirmation, a change to the facts is compared with the confirmed
    decision. If a regime's result changes, a criterion becomes met or stops
    being met, or the EU Member States affected, malicious access or GDPR
    high risk change, the rules run again on the new facts, the incident goes
    back to awaiting sign-off with a review due in 4 hours, and an alert
    naming the owner of the decision goes out. The confirmed decision keeps
    governing the deadlines until someone confirms a run again; the trail
    says whether they re-confirmed or replaced it. A repeat alert never
    overwrites the facts: what it sent waits as a proposal to accept or to
    reject with a reason. An incident under review can't be closed.
14. **A provisional deadline before anyone decides.** Until a person confirms
    a classification, the incident page, the dashboard and the API show
    provisional deadlines: the earliest each first report can fall if the
    incident is reportable (DORA's initial notification 24 hours after
    awareness, NIS2's by its country's rule, GDPR's 72 hours), in local time
    and UTC, for every regime the settings say applies, whatever an
    unconfirmed run found. They are marked "provisional", never "overdue",
    and sort the dashboard without counting as statutory deadlines. The page
    lists the facts still missing that could change an open outcome, and
    reminders escalate 12 hours after awareness, again at 20 hours and when
    the 24 hours pass (for DORA; from detection for Finnish NIS2).
15. **A second person checks a "not reportable" that could hide a
    deadline.** Confirming that a regime is not reportable although one of
    its criteria is met, or dropping a regime the confirmed decision found
    reportable, needs a written reason and a check by someone else: not the
    person who decided, nor whoever created the incident. The decision
    applies at once, so no clock ever waits for the check; until it is done
    that regime keeps its provisional deadline, the incident can't be closed,
    and the team gets an alert (who decided and which regime, never the
    reason). If the checker disagrees, they say why and the decision goes
    back under review. When nobody else is on duty, one person can settle the
    check alone with a reason: it is flagged and alerted, no longer blocks
    closing, and waits for someone else's review afterwards. Recording a
    notification as submitted works the same way: the clocks that run from
    it start at once, but its milestone stays open (reminders, dashboard,
    closing) until someone who neither recorded it nor confirmed the
    classification checks that it reached the authority. If they disagree,
    it stops counting and a correction can be recorded.
16. **A second person checks a change that would loosen a deadline.**
    Correcting an incident's regulatory profile, or its detection or
    awareness time once the classification is confirmed, in a way that
    would make a deadline still to meet fall later or disappear, or stop a
    regime applying, needs a reason and waits for someone else's check
    before it applies. So does a Settings change that stops a regime
    applying, once applicability has been set up (another admin checks it).
    The page shows what the change would do ("GDPR supervisory authority
    notification: due 2026-03-13 08:15 UTC, would be 2026-03-13 20:00
    UTC"). Until the
    check, the current values and their earlier deadlines stay, so the check
    can never cause a late filing; a change that only brings deadlines
    forward applies at once. Agreeing applies it. Disagreeing discards it.
    The emergency path applies it at once, flagged for review; a
    disagreement after that undoes it. A held change whose starting values
    changed meanwhile lapses instead of applying.
17. **A recorded submission is evidence.** A draft goes from drafted to
    approved, sent, and accepted or rejected by the authority. Only approved
    text with no placeholder can be recorded as sent, with the time the
    authority shows (not the time of the click, never in the future), the
    SHA-256 of the exact file sent (the export Corvin made, or an uploaded
    file; only the hash is kept) and the authority's reference or receipt.
    A time more than 15 minutes before it is recorded, or a missing
    reference where Settings say the authority always gives one, is still
    recorded but marked unverified until the authority's answer brings a
    reference or receipt. The follow-up clocks run from the authority's
    time. A rejection opens that deadline again until a correction is sent;
    the clocks that run from the rejected report keep running from it.
    Starting a correction of an older DORA report points to the latest one,
    which is the one to correct.
18. **A sender only claims its times.** The detection and awareness times an
    alert carries are kept as the sender's claims next to the moment it
    arrived. The awareness time starts at receipt until a named person
    confirms it or gives the right one on the incident page (taking the
    sender's time is one click); moving it later on a confirmed incident
    still waits for a second person. Every webhook call, refused or not, is
    logged with its source, time and body hash, and an invalid payload from
    a known source is kept for a person to look at, on the Audit page.
19. **A reminder cannot fail silently.** Each channel is delivered and
    retried on its own (after 1, 2, 4... minutes); one that keeps failing
    tells the other channels and management, and the dashboard says so.
    Anyone signed in acknowledges reminders on the incident page; nobody
    did within 15 minutes, and they go to the deputy contact, then
    management. A separate worker sends them while the web app restarts, a
    lease in the database keeps two processes from sending the same one,
    and each run calls a heartbeat URL so an outside monitor notices when
    runs stop, or when a reminder has reached nobody on any channel.
20. **A double click records once.** Confirming a classification, recording
    a submission or closing an incident a second time, from a double click,
    a retried request or two people on the same page, records nothing more.
    The second request waits for the first and then finds the work done;
    a second submission of the same draft is refused with a notice. Every
    change to an incident waits its turn like this, so two drafts never get
    the same version and one check is never both approved and rejected. A page
    left open can't undo a colleague's newer change: saving facts or draft
    text, or approving a draft, is refused when what the page showed has
    changed since, and the page asks before unsaved edits are left behind. The
    API offers the same to a caller who sends back the version they read.
21. **Personal data can be erased, and records past their time are listed.**
    An admin sets a retention period per kind of record in Settings (closed
    incidents, quarantined webhook payloads); none is set until someone fills
    it in. Records past their period are listed on the Audit page for a
    person to erase: nothing is erased automatically. A compliance user asks
    for a closed incident to be erased, naming one of three legal bases (the
    retention period ended, GDPR Art. 5(1)(e); an erasure request was upheld,
    Art. 17(1); personal data entered by mistake, Art. 5(1)(c)) and writing a
    note, and a different person must agree; there is no emergency path. For
    a firm in Singapore the first and the last rest on PDPA section 25; that
    law gives no right to have data erased.
    Any other check still open on the incident comes first, because nobody
    could answer it afterwards. Erasing clears the incident's text, facts,
    drafts and checks, destroys its audit keys, ends its reminders, and is
    itself an audit event with its basis. Staff names, the deadlines, who did
    what and the authority's reference (the proof that it was reported) stay,
    and the chain still verifies.

22. **Forms to print before you need them.** The foot of every page links to
    the fallback forms, as PDF or Word: the authority contacts from Settings,
    what to do when Corvin or a portal is down, and a blank copy of each
    report the entity may owe, with what its deadline runs from. They hold
    nothing about any incident.

23. **A Rules page.** Each law with its versions, the day each one applies
    from, a link to the official text, and who last compared Corvin's rules
    with it. A compliance user or an admin records that check, and the audit
    trail keeps who, when and which versions. After three months without one,
    or when Corvin's rules change, the dashboard says a check is due and the
    reminder channels tell the team, at most once a month. When the rules no
    longer match the law, or soon won't, the same people can post a warning:
    every incident under that law shows it, with its author, until someone
    removes it. A warning changes no deadline and no result.

24. **A breach register.** GDPR Article 33(5) has every personal data breach
    documented, reported or not. The Breaches page lists each incident where
    personal data was involved: when it became known, how many people, what
    was decided, when the authority was told and whether that was late. The
    incident form asks for two short texts the law wants and nothing else
    recorded: the effects, and what was done about it. The register marks
    them until they are written, and the GDPR report draft uses them. It also
    names the incidents where nobody has said yet whether personal data was
    involved. A compliance user or an admin can download it as PDF or Word,
    with what happened, by whom it was decided and the root cause; the audit
    trail keeps who took a copy. The two texts change no result and no
    deadline.

25. **What DORA asks for besides the reports.** Four messages have no number
    of hours of their own, so they are easy to forget. When clients'
    financial interests are affected, Corvin says the clients must be told
    and drafts a notice with nothing internal in it. When an incident was
    reported as major and never was, it drafts the notice that says so. When
    regular activities are back, it asks for the intermediate report at once,
    or for an updated one.
    And when a report can't be sent in time, it drafts the notice of the
    delay; the report itself stays due. Each is approved, exported and
    recorded as sent like any report, and a second person checks it.

26. **DORA reports are the official form.** The law sets 76 numbered fields
    in four sections (Implementing Regulation 2025/302). A DORA draft lists
    the ones its report needs, in that order, with their official names and
    in the format the law asks for, ready to copy into the authority's portal
    or spreadsheet. Corvin fills in what it knows from the incident, the
    classification and Settings. The DORA form page asks for the rest once,
    says which answers the next report still lacks, and shows a field only
    when it applies. Answers can be given early and changed later: every
    later report starts from them, and the audit trail keeps each change.
    The form changes no decision and no deadline.

27. **The rest of the GDPR duties.** When the risk to people is likely high,
    the people affected must be told (Article 34). Corvin says so, drafts the
    notice with nothing internal in it, and keeps the incident open until it
    is recorded as sent. The law names three cases where they need not be
    told one by one: the data was unreadable, later steps removed the risk,
    or it would take disproportionate effort, and then a public notice is
    due. A compliance user or an admin names the case and writes why, and it
    counts only once a second one agrees. When something is not known within
    the 72 hours, the notification can go out saying that the rest will
    follow, and Corvin asks for the rest until it is sent (Article 33(4)). A
    notification after the 72 hours asks for the reasons (Article 33(1)). The
    breach register shows when the people were told, or why not and who
    agreed.

28. **UK firms.** An admin picks a UK firm type in Settings, and Corvin
    follows the FCA's and the PRA's rules that start on 18 March 2027 in the
    place of DORA and NIS2. They have no figures, so Corvin asks a person
    whether the incident risks intolerable harm to consumers, or the firm's
    soundness or the market. A reportable incident has its first report due 24 hours after
    that decision, as the regulators expect, or 4 hours after detection for
    payment services. When it is resolved, meets another threshold, or its
    origin is found, an update is owed. The final report is due 30 working days after the day it was
    resolved; a later day takes a reason and a second person. A small firm
    sends one short report. Each report is the regulators' own form, asked
    once and filled in as far as Corvin knows, and the page says which of
    the two regulators gets it.

29. **The review after the incident.** DORA has a major incident reviewed
    afterwards when it disrupted core activities (Article 13(2)). Once
    regular activities are back, Corvin asks whether it did. If so, it takes
    short answers on how alerts, forensics, escalation and communication
    went, and what was changed. A team that writes its reviews in another
    tool gives only the day and where the review is. Until then the incident
    can't be closed without a compliance user's reason. A UK firm that sends
    the detailed report writes the same on the regulators' form, and Corvin
    reminds it once the incident is resolved.

30. **A financial firm in Singapore.** For banks, insurers, capital markets
    firms, designated payment systems and digital payment token services: MAS
    wants to hear of a serious incident by phone within an hour of its
    discovery, so the incident page opens with the time left, whom to call at
    that hour of the day and what to say. The call waits for no decision and no
    approval: a compliance user records it, and a second person checks the
    record. Three questions settle whether MAS must be told. They have no
    figures, so a person answers them, next to MAS's own examples. The initial
    report is due 24 hours after discovery, which is MAS's guidance, and the
    final one after 14 days; a later day that MAS allowed takes a reason and a
    second person. Discovery is the time of detection. When it only became
    clear later how serious the incident was, that time counts once a second
    person agrees. Both reports follow MAS's Incident Reporting Template, with
    the answers in its order and wording, ready to copy into its Excel file.

31. **Data breaches in Singapore.** The questions are the PDPA's: whether the
    breach stayed inside the organisation, whether the data is on the
    official list, which Corvin shows, and whether significant harm is
    likely for another reason. It is notifiable when such harm is likely or
    500 people are affected. No deadline runs before that decision, so
    Corvin asks for it without delay and names the 30 days that the PDPC's
    guidelines give for it. The PDPC is then told within three calendar
    days, and the people affected at the same time or later. Four reasons
    allow or order a firm not to tell them (section 26D(5) to (7)); one
    counts once a second person agrees. The breach register also shows each
    step of the assessment.

## More screenshots

<p align="center"><img src="screenshots/classification.png" width="80%" alt="Classification reasoning per framework"><br>
<sub>Classification: which rules fired per framework, and which facts are still missing</sub></p>

<p align="center"><img src="screenshots/audit.png" width="80%" alt="An incident's audit trail"><br>
<sub>An incident's own audit trail</sub></p>

<p align="center"><img src="screenshots/dashboard-phone.png" width="30%" alt="Dashboard on a phone"><br>
<sub>The dashboard on a phone</sub></p>
