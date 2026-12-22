# Design decisions

The choices behind Corvin, and why. What it does: [features.md](features.md).

- **Rules are data.** Thresholds live in [`app/rules_engine/rules/*.yaml`](../app/rules_engine/rules)
  with a `version`; each classification run records which version it used and a
  snapshot of the facts it saw, so tuning a rule never rewrites history. The
  engine is three-valued: a missing fact is an *unanswered question*, not a `False`.
- **Three timestamps, not one.** `detected_at`, `awareness_at`, and
  `classification_confirmed_at` are separate columns because the regimes
  disagree on which one starts the clock. All arithmetic is done in UTC, so a
  4-hour window that spans a DST change is still exactly 4 hours, and only
  display is localized ([`app/clocks/utils.py`](../app/clocks/utils.py)).
- **DORA's 24h cap, and what happens after it.** Initial notification is due
  4h after classification as major (the first confirmed run that called it
  major) *but* no later than 24h after awareness; the clock
  takes the earlier and says so. Classified as major more than 24h after
  awareness, it is due 4h after classification (2025/301 Art. 5(2)), so a
  deadline is never one that had already passed. Intermediate reports run from
  the initial notification actually sent and the final report from the latest
  intermediate report sent, so a human "records as submitted" and the
  provisional projection becomes the real deadline. NIS2's final report runs
  from the incident notification actually submitted (Art. 23(4)(d)).
- **Weekends and bank holidays, with the reason on screen.** A DORA deadline
  on a Saturday, Sunday or national bank holiday in the entity's member state
  moves to noon the next working day in that state's time zone. Credit
  institutions, central counterparties, trading venues and entities
  identified under NIS2 Art. 3 don't get this for initial and intermediate
  reports (2025/301 Art. 5(5)); everyone gets it for the final report. With no
  entity type set, Corvin assumes the stricter rule and says why.
- **Deterministic-first drafting.** The LLM never decides what the facts are.
  Jinja2 fills every field from the incident and marks gaps as `[PLACEHOLDER]`;
  the model may only polish prose. Its output is rejected if the placeholder
  set or any field line changes, or if the prose loses or alters a number,
  date, name, identifier or negation ([`app/drafting/polish_guard.py`](../app/drafting/polish_guard.py)).
  Accepted polish still needs a named person to accept the diff before export.
  No API key configured? Drafting still works. That is a supported mode, not a fallback.
- **EU data residency is decided by the endpoint, not a label.** A provider
  counts as EU only when the endpoint the SDK client really connects to
  guarantees EU processing; today that is Claude on Google Vertex AI with
  `VERTEX_REGION=eu`. The Claude API has no EU-only option, so it, and any
  other endpoint, gets incident data only when the deployment permits it
  (`ALLOW_NON_EU_LLM=true`) *and* an admin confirms it in Settings, a change
  recorded in the audit trail. Either key alone keeps drafting on the
  templates. Each external call is logged with provider, endpoint, model and a
  SHA-256 of what was sent and received, never the content, and the same
  record goes into the draft's audit event
  ([`app/drafting/llm_client.py`](../app/drafting/llm_client.py)).
- **Tamper evidence in five layers.**
  - *The chain.* Each event gets a random salt and a body hash over all its
    fields (who, what, when, sequence number, payload). Its chain hash covers
    the previous hash, the sequence number and that body hash. So an
    incident's export can carry the whole chain, as hashes only, and still
    reveal nothing about other incidents; `scripts/verify_audit_export.py`
    (standard library only) checks it on its own. Both hashes are SHA-256
    over RFC 8785 canonical JSON (hash formats 3 and 4), and every event records
    its format and algorithm (`hash_alg`), so another implementation can
    recompute them: `scripts/check_audit_vectors.mjs` does it in JavaScript
    against the test vectors in `tests/fixtures/`, and CI runs it. Values
    RFC 8785 cannot represent exactly (a non-finite number, an integer above
    2^53 - 1) are refused: facts at intake, naming the field, and any other
    payload before anything is written. Events written in the
    older formats (hash format 1, and format 2's sorted-key JSON) keep their
    hashes and still verify, and no event may use an older format than the
    one before it.
  - *The records behind decisions.* Every insert or change of an incident
    (facts, raw alert, detection and awareness times included), a
    classification run (the facts it saw and its results), a draft or an
    incident's second-person check is committed to the chain in the same
    transaction: a `records.committed` event holds an HMAC-SHA-256 of each
    field, keyed with the incident's own secret, never the values. A session
    hook does it for every write through the app
    ([`app/audit/records.py`](../app/audit/records.py)), so a raw SQL edit,
    insert or delete is the only kind that is not committed, and
    verification recomputes the hashes from the database and names the
    record and the field that differ. Exports carry the records and the
    incident's key, so the standalone script checks them too. Records that
    existed before this are committed once at the first start.
  - *Content that can be erased.* From hash format 4 on, an event about an
    incident keeps no text in the chain. Its summary and payload are
    encrypted with AES-256-GCM under the incident's own content key, in a
    separate table, and the chain holds only a keyed hash of them
    (`content_mac`, HMAC-SHA-256 under the incident's hash key).
    Verification decrypts each event and checks it against that hash, so a
    changed, swapped or deleted content row is named. Erasing an incident
    destroys both keys and the encrypted rows: the chain still verifies, and
    the content, and the per-field hashes of its records, can no longer be
    read or guessed. The first format 4 event after older ones follows an
    `audit.transition` event naming the last older event, signed when
    `AUDIT_SIGNING_KEY` is set, which the verifiers require. Older events keep
    their content in the chain, unchanged
    ([`app/audit/content.py`](../app/audit/content.py)).
  - *Signed checkpoints.* With `AUDIT_SIGNING_KEY` set, a checkpoint signs the
    current end of the chain with Ed25519. Kept outside the database, it
    shows when the newest events were deleted or history was rewritten,
    which a shorter but intact chain would hide. Set `AUDIT_CHECKPOINT_FILE`
    (a file on a volume the database host cannot write) and/or
    `AUDIT_CHECKPOINT_WEBHOOK_URL`, and the app signs one every 15 minutes
    and stores it there itself, skipping passes while nothing has happened
    and logging an error when the trail does not verify or a copy cannot be
    stored ([`app/services/checkpoint_job.py`](../app/services/checkpoint_job.py)).
    The Audit page's download and `python -m scripts.audit_checkpoint --out FILE`
    (for cron) still work. A checkpoint is also signed right after a decision
    is confirmed, a submission recorded or an incident closed. The key can
    live on another host: a small signer ([`scripts/audit_signer.py`](../scripts/audit_signer.py))
    holds it, keeps its own log and refuses to sign a chain that moved back
    or whose signed history changed, and the app checks each answer against
    the signer's pinned public key. Every checkpoint names its key, the trail
    records a key change, and the verifier takes one `--public-key` per key.
    Checkpoints go only to https addresses (plain http only to this machine),
    never to link-local, multicast or reserved addresses, and redirects are
    not followed. Setup and key rotation: [`docs/audit-signer.md`](audit-signer.md).
  - *Independent time.* The date on a checkpoint is Corvin's own, so an outside
    timestamp authority (RFC 3161) can sign each checkpoint's hash with the
    time on its clock. The stamp is stored next to the signed fields, so the
    checkpoint format did not change. A checkpoint is never held back for want
    of a stamp: the authority being down must not stop the evidence that does
    not depend on it. The authority's certificate is pinned by the owner, not
    taken from a list of public ones. Setup: [`docs/timestamps.md`](timestamps.md).
  - *A manifest in every export.* A chain link does not say which incident its
    event is about, so an event taken out of one incident's export used to go
    unnoticed. Every export now states its scope, how many events it holds,
    the highest sequence number among them and where the chain ended
    ([`app/audit/manifest.py`](../app/audit/manifest.py)), signed with the
    checkpoint key. The verifier checks that each event is in the chain, about
    that incident and listed once, so the right number means none is missing.
    An export is never refused for want of a signature: without a key, with
    the signer down or with a trail that does not verify, the manifest is
    unsigned and says why, and the verifier says what that leaves open. The
    signature is Corvin's statement of what it handed over. It does not prove
    that Corvin itself counted right; proofs of inclusion (a Merkle tree log)
    are a later project.
    Backups, restores and how to check a restored
    trail against the checkpoints: [`docs/backup-and-restore.md`](backup-and-restore.md).
  - *Checked daily from outside.* A script on another host
    ([`scripts/daily_verify.py`](../scripts/daily_verify.py)) collects the
    trail with a token that opens nothing else, verifies it, and compares it
    with what it saw the day before. It writes a report for non-engineers and
    raises the alarm on a failure, and also when it could not check. Corvin
    records every copy of the trail that leaves it: who, what and when, with
    the file's hash ([`docs/routine-verification.md`](routine-verification.md)).
  - *The database.* On Postgres, triggers raise an error on `UPDATE`,
    `DELETE` and `TRUNCATE` of the audit table (migration 0010). The rules
    used before ignored the first two silently and never saw `TRUNCATE`,
    which emptied the table. The app cannot switch the triggers off: it signs
    in as a role that owns nothing and has only the privileges it needs, and
    production refuses to start otherwise. Migrations run as the owner, in a
    separate step ([`docs/database-roles.md`](database-roles.md)).
- **Sign-in resists password guessing.** After 5 failed attempts an account is
  locked for 15 minutes, even for the right password; one IP is capped across
  all accounts too. Unknown email addresses lock the same way, so the response
  never reveals which accounts exist. Both sign-in forms share the throttle
  ([`app/auth/throttle.py`](../app/auth/throttle.py)).
- **Forged cross-site requests are refused.** Beyond the `SameSite=Lax` session
  cookie, any form post or API write that a browser marks as coming from
  another site is rejected before a handler runs, the login form included
  ([`app/auth/origin.py`](../app/auth/origin.py)). Bearer-token API calls and the
  SIEM webhook are unaffected.
- **Pages cannot be framed or injected into.** Every response carries a strict
  Content-Security-Policy (scripts, styles, images and fonts from Corvin only;
  no inline script or style attributes), `frame-ancestors 'none'` against
  clickjacking, `nosniff`, a same-origin referrer policy, `no-store` outside
  `/static`, and HSTS in production
  ([`app/security_headers.py`](../app/security_headers.py)). A test keeps inline
  scripts and `style=""` out of the templates. The interactive API docs
  (`/docs`, `/redoc`) load from a CDN, so they get a wider policy of their own.
- **Signing out means everywhere.** Each token carries the user's session
  version; logging out, changing or resetting a password, a role change and a
  deactivation all bump it, so every earlier token stops working at once,
  copied ones included. The browser that changed its own password gets a fresh
  session and stays signed in ([`app/auth/deps.py`](../app/auth/deps.py)).
- **One service layer, two front doors.** The JSON API and the HTML dashboard
  call identical `services.*` functions, so a webhook and a human click produce
  the same audit events.
