# Webhook contract

How a SIEM, EDR or scanner sends alerts to Corvin: the exact format. For the
short way, with a ready script, see [Connect a SIEM](connect-a-siem.md).

```
POST /webhook/incidents
Content-Type: application/json
webhook-id: msg_2KWPBgLlAfxdpx2AI54pPJ85f4W
webhook-timestamp: 1773130500
webhook-signature: v1,<base64 HMAC-SHA256>
```
```json
{
  "schema_version": 1,
  "title": "Phishing-borne data exfiltration",
  "source_reference": "alert-12345",
  "detected_at": "2026-03-10T08:00:00Z",
  "awareness_at": "2026-03-10T08:15:00Z",
  "facts": {
    "personal_data_involved": true,
    "breach_likely_risk_to_individuals": true,
    "critical_services_affected": true,
    "malicious_unauthorised_access": true,
    "affected_clients_pct": 12,
    "downtime_minutes": 45
  }
}
```

Each sending system is listed in `WEBHOOK_SOURCES` with its own secret (two
while one is being replaced) and calls-per-minute limit. A call is signed the
[Standard Webhooks](https://www.standardwebhooks.com/) way: HMAC-SHA256, keyed
with the base64 bytes after `whsec_`, over `{webhook-id}.{webhook-timestamp}.{body}`
(the raw body as sent), base64 in `webhook-signature` after `v1,`; the
reference libraries for most languages do this. The incident's source is the
source whose secret verified. `source_system` may be left out; if given, it
must name that source (`422` otherwise). A timestamp more than five minutes
from the server's clock is refused (`401`), and the same `webhook-id` again
answers `200` with the incident it led to and changes nothing, so a sender
can retry safely. Bodies over `WEBHOOK_MAX_BODY_BYTES` (256 KiB) get `413`; a
source over its limit gets `429` with `Retry-After: 60`, and the limit is
counted in the database, so it holds across restarts and workers.

A sender that can't sign is given `api_keys` (`whkey_` and at least 32 random
letters, digits, `-` or `_`; two while one is being replaced) instead of
`secrets`, and sends HTTP Basic sign-in in place of the three `webhook-`
headers: its name in `WEBHOOK_SOURCES` as the user name, the key as the
password. Such a call has no message ID, so `source_reference` is required and
does its work: the same one again is the same incident. A key proves who calls,
not that the content is unchanged or the call new, so sign if you can. A call
with any `webhook-` header is judged by its signature alone.

`detected_at` and `awareness_at` are the sender's claims, kept as
`claimed_detected_at` and `claimed_awareness_at` next to `received_at`. The
incident's `awareness_at` starts at `received_at`; `detected_at` is the claim,
never later than receipt, and a claim in the future or with a year before 2000
is refused. A person
confirms the awareness time with `POST /api/incidents/{id}/awareness` (no body:
as it stands; or `awareness_at`, and a `reason` if it moves a deadline later on
a confirmed incident, which then answers `202` and waits for a second person).
The incident shows `awareness_confirmed_by` and `awareness_confirmed_at`.
Singapore's laws don't ask when a firm became aware, so there `awareness_at`
stays empty, and `detected_at` is the earliest of the two claims and receipt.

With `"test": true` a call is checked like any other and answers `200` with
the `source` it came from, and no incident is opened. `unknown_facts` in
an answer names the facts Corvin does not have, such as a misspelled one: they
are kept, but decide nothing.

Every call is logged with its outcome (`accepted`, `duplicate`, `test`,
`unauthorized`, `invalid`, `too_large`, `rate_limited`), the source it came
from (none when it proved none), whether that source signed it (`signed`), the
time and the SHA-256 of the body. An invalid payload from a known source is kept for a person to look at;
nothing else of a call is kept beyond its hash. Compliance and admins read the
log on the Audit page and with `GET /api/webhook-deliveries` (`outcome`,
`source`, `limit`).

A new incident answers `201` with `"repeat_delivery": false`. Sending an alert
with the same source and `source_reference` again answers `200` with
the existing incident and `"repeat_delivery": true`; the repeat is in the audit
trail with a hash of its payload and the names of any facts that differed, and
the incident's facts are not changed. On a confirmed incident, a repeat whose
facts would change the classification puts them in `fact_proposal` and opens a
review (`review` in the response); accept them with
`POST /api/incidents/{id}/proposal/accept` or reject them with
`POST /api/incidents/{id}/proposal/reject` and a `reason`. Once the incident is
closed, the same alert opens a new one (`201`), and the audit trail of each
names the other. An alert without `source_reference` always creates a new
incident.

Confirming a decision that needs a second person's check answers `422` until
the request carries a `reason`; the open check is in `approvals` on the
incident. Another person answers it with `POST /api/approvals/{id}/approve`
or `POST /api/approvals/{id}/reject` (a `note`, required to disagree), and
`POST /api/approvals/{id}/emergency` with a `reason` settles it alone.
A profile correction, a facts update with a new detection or awareness time,
or a Settings change that would loosen a deadline or stop a regime applying
answers `422` until it carries a `reason`, and then `202`: the change is held
(in `approvals` on the incident, or `held_changes` in `GET /api/config`), with
`from`, `to` and its `effects` on the deadlines, until someone approves it.

A draft is approved with `POST /api/incidents/{id}/drafts/{draft_id}/approve`
(`409` while a placeholder is left). `POST .../submitted` records it as sent
and takes `submitted_at` (the authority's time), `sent_file_sha256` (by
default the latest export of the approved text), `authority_reference` and
`receipt_sha256`; the draft comes back with `submission_verified`.
`POST .../authority-answer` takes `outcome` (`accepted`, `rejected` with a
`note`, or `receipt`), and optionally `authority_reference` and
`receipt_sha256`.

Four facts are text, at most 5,000 characters each: `gdpr_likely_consequences`
(the effects of a personal data breach), `gdpr_measures_taken` (what was done
about it), `gdpr_data_subject_categories` (whose data it is) and
`gdpr_data_record_categories` (what data, and roughly how many records). They
fill the GDPR report draft, and the first two the breach register.
`clients_financial_interests_affected` (true or false) and
`regular_activities_recovered_at` (a time) fill the DORA reports and tell
Corvin what else must be sent. None of the six changes a result.

An incident lists what DORA and GDPR ask for besides the reports with a time
limit in `duties`, each with `what`, `why` and the `stage` to draft
(`dora_clients`, `dora_withdrawal`, `dora_intermediate`, `gdpr_individuals`,
`gdpr_article_33` or `pdpa_individuals`; `null` when a question has to be answered first). While any is open, closing answers `409` with them in
`open_duties`, like `open_deadlines`.

A GDPR notification may leave out what is not known yet: make the draft with
`"rest_to_follow": true`, and the rest stays in `duties` until a later one is
sent. People at high risk need not be told one by one in three cases: send
`POST /api/incidents/{id}/individuals-exemption` with `condition`
(`protected`, `risk_removed` or `disproportionate`) and a `reason`. It answers
`202`, and `gdpr_individuals` stays in `duties` until a second person approves
the check in `approvals`. Under the PDPA the conditions are `pdpa_averted`,
`pdpa_protected`, `pdpa_forbidden` and `pdpa_waived`.

The official DORA form of a major incident is at
`GET /api/incidents/{id}/dora-form`: every field with its number, its name
and what it says so far, and in `missing` what the next report lacks. `PATCH` it with
`{"answers": {"2.7": "staff"}}` to answer fields by number (`null` takes an
answer back). One wrong answer answers `422` and saves nothing; an incident
that is not major answers `409`. The form of the FCA and the PRA is at
`/api/incidents/{id}/uk-form` and works the same way, with a `key` such as
`severity` or `service1.name` where DORA has a number. So does MAS's at
`/api/incidents/{id}/mas-form`.

`POST /api/incidents/{id}/mas-call` records the phone call to MAS: `called_at`,
`caller`, `answered_by` and a `note` (optional). It needs no confirmed
classification and counts once a second person checked it.
`POST /api/incidents/{id}/later-discovery` takes `discovered_at` and a `reason`
when it only became clear later how serious the incident is. It answers `202`,
and MAS's deadlines move once a second person agrees.

`PUT /api/incidents/{id}/post-incident-review` records the review after a
major DORA incident, in full each time: `disrupted` (`yes`, `no` or `exempt`),
`reviewed_on`, and either `kept_at` or `alerts`, `forensics` (optional),
`escalation`, `communication` and `changes`. Without a `yes` only `disrupted`
is kept. While something is missing the
review stays in `duties`.

`PATCH /api/incidents/{id}/facts` replaces all the facts with the ones you
send. If people may be working on the incident too, send the `facts_version` you
read as `seen`: when the facts changed since, it answers `409` and saves
nothing, so read them again and send your change anew. Editing or approving a
draft takes the draft's `content_version` as `seen` in the same way. Without
`seen`, the last one to save wins.

Only `schema_version` (`1`) and `title` are required. Every `facts` field is
optional; what the sender doesn't know comes back as *needs human input*
rather than a guess. The full field list is
[`app/schemas/facts.py`](../app/schemas/facts.py) and the payload is
[`app/schemas/webhook.py`](../app/schemas/webhook.py). The OpenAPI spec is at
`/docs` when running.

`GET /api/incidents` lists newest first and takes `q` (search), `status`
(`open` or `closed`), `limit` (default 100, at most 500) and `offset`; the total
number of matches is in the `X-Total-Count` header.

Admins manage accounts with `GET`/`POST /api/users`, `PATCH /api/users/{id}`
(any of `full_name`, `role`, `is_active`; all or nothing) and
`POST /api/users/{id}/password`. Anyone can change their own password with
`POST /auth/password`, which returns a fresh token, and `POST /auth/logout`
ends every session of the caller. While a password set by an admin is still
in use, `/auth/token` says `"must_change_password": true` and every other call
answers 403 until `POST /auth/password`.

Compliance and admins read the whole trail with `GET /api/audit` (`kind`:
`incidents`, `accounts`, `settings`, `verifications`, `exports` or `records`; `q`, `limit`, `offset`;
total in `X-Total-Count`), check it with `POST /api/audit/verify` (recorded as
an event) and download it with `GET /api/audit/export` (recorded too, like
`GET /api/incidents/{id}/audit` and `.../audit/export`).
`POST /api/audit/checkpoint` signs and returns a checkpoint (409 when
neither `AUDIT_SIGNING_KEY` nor `AUDIT_SIGNER_URL` is set, the chain does not
verify or the signer refuses). Check any export offline (after a key
rotation, pass `--public-key` once per key):

```bash
python scripts/verify_audit_export.py export.json --checkpoints corvin.jsonl --public-key <base64 key>
# exit 0: verified · 1: a check failed (the first problem is printed) · 2: unreadable file
```

`GET /healthz` answers 200 with the schema's migration revision when the
database responds and 503 when it doesn't; the Docker image uses it as its
health check.
