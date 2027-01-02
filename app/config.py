from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_DEFAULT_JWT_SECRET = "dev-only-placeholder-jwt-secret-not-for-production"

# The demo sending system (scripts/phishing_scanner_webhook_client.py) and
# its secret. Published here on purpose so the demo runs as cloned; the
# production startup check refuses it like any other published secret.
DEMO_WEBHOOK_SOURCE = "phishing-scanner"
DEMO_WEBHOOK_SECRET = "whsec_Y29ydmluLWRlbW8tb25seS13ZWJob29rLXNlY3JldCE="

# Every secret value the repository itself publishes: the built-in defaults
# above and the ones in .env.example. The quick start is `cp .env.example
# .env`, so its values are exactly what an unedited deployment runs on.
PUBLISHED_PLACEHOLDERS = {
    "JWT_SECRET_KEY": {INSECURE_DEFAULT_JWT_SECRET, "change-me-to-a-long-random-value"},
    "WEBHOOK_SOURCES": {DEMO_WEBHOOK_SECRET},
    # The password only. Checked by scripts/migrate.py, the one place that
    # may hold the owner's login.
    "MIGRATION_DATABASE_URL": {"corvin"},
}

# RFC 7518 section 3.2: an HS256 key must be at least as long as the hash
# output (32 bytes); a shorter one is open to offline brute force.
MIN_JWT_SECRET_BYTES = 32

# Standard Webhooks: a symmetric signing secret is 24 to 64 random bytes,
# base64-encoded after "whsec_". A source name is what the incident's
# source_system shows, so it is short, lower case and has no spaces.
WEBHOOK_SECRET_PREFIX = "whsec_"
_API_KEY = re.compile(r"whkey_[A-Za-z0-9_-]{32,200}")
_SOURCE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")


_STAGE_BEFORE = re.compile(r"^(\d{1,5})([mh])$")
MAX_STAGE_BEFORE = timedelta(days=7)


@dataclass(frozen=True)
class ReminderStage:
    """One point at which a statutory deadline is reminded about."""

    token: str  # "half", "2h", "30m" or "overdue"
    before: timedelta | None = None  # how long before the deadline; None for half and overdue

    @property
    def kind(self) -> str:
        return "overdue" if self.token == "overdue" else f"due_{self.token}"

    def fires_at(self, starts_at: datetime | None, due_at: datetime) -> datetime | None:
        """When this stage is reached; None when it cannot be worked out
        (halfway needs the time the limit runs from)."""
        if self.token == "overdue":
            return due_at
        if self.token == "half":
            return starts_at + (due_at - starts_at) / 2 if starts_at is not None else None
        return due_at - self.before if self.before is not None else None


def parse_reminder_stages(text: str) -> tuple[ReminderStage, ...]:
    """REMINDER_STAGES, e.g. "half,2h,30m,overdue"; ValueError if malformed."""
    tokens = [t.strip().lower() for t in text.split(",") if t.strip()]
    stages = []
    for token in tokens:
        if token in ("half", "overdue"):
            stages.append(ReminderStage(token))
            continue
        match = _STAGE_BEFORE.match(token)
        if not match or int(match.group(1)) == 0:
            raise ValueError(
                f"REMINDER_STAGES: {token!r} is not a stage; use half, overdue, or a time before the "
                "deadline such as 2h or 30m"
            )
        amount = int(match.group(1))
        before = timedelta(hours=amount) if match.group(2) == "h" else timedelta(minutes=amount)
        if before > MAX_STAGE_BEFORE:
            raise ValueError(f"REMINDER_STAGES: {token!r} is more than 7 days before the deadline")
        stages.append(ReminderStage(token, before))
    if len({s.token for s in stages}) != len(stages):
        raise ValueError("REMINDER_STAGES names a stage twice")
    if "overdue" not in {s.token for s in stages}:
        raise ValueError(
            "REMINDER_STAGES must include overdue: a deadline that passes is always reminded about"
        )
    return tuple(stages)


def webhook_key(secret: str) -> bytes:
    """The HMAC key in a whsec_ secret; ValueError if it is not one."""
    if not secret.startswith(WEBHOOK_SECRET_PREFIX):
        raise ValueError("a webhook secret starts with whsec_")
    try:
        key = base64.b64decode(secret.removeprefix(WEBHOOK_SECRET_PREFIX), validate=True)
    except binascii.Error as exc:
        raise ValueError("a webhook secret is base64 after whsec_") from exc
    if not 24 <= len(key) <= 64:
        raise ValueError("a webhook secret holds 24 to 64 random bytes")
    return key


class WebhookSource(BaseModel):
    """One sending system (brief item H2): its signing secrets, or the API
    keys of one that can't sign (two while one is being replaced), and how
    many calls a minute it may make."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    secrets: list[str] = Field(default=[], min_length=1, max_length=2)
    api_keys: list[str] = Field(default=[], min_length=1, max_length=2)
    rate_limit_per_minute: int = Field(default=30, ge=1, le=6000)

    @field_validator("secrets")
    @classmethod
    def _real_secrets(cls, secrets: list[str]) -> list[str]:
        for secret in secrets:
            webhook_key(secret)
        return secrets

    @field_validator("api_keys")
    @classmethod
    def _real_keys(cls, keys: list[str]) -> list[str]:
        if not all(_API_KEY.fullmatch(key) for key in keys):
            raise ValueError("a webhook API key is whkey_ and 32 to 200 random letters, digits, '-' or '_'")
        return keys

    @model_validator(mode="after")
    def _one_way_to_prove_itself(self) -> WebhookSource:
        # With both, whoever reads the key off a call could skip the signature.
        if bool(self.secrets) == bool(self.api_keys):
            raise ValueError("give a webhook source either secrets or api_keys")
        return self


class Settings(BaseSettings):
    # A setting that is wrong stops startup with a message in the log; the
    # value may be a secret, so the message leaves it out.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    app_env: str = "development"
    database_url: str = "postgresql+psycopg://corvin:corvin@localhost:5432/corvin"
    # The role that owns the tables, for `python -m scripts.migrate` only
    # (brief item M4). The running app must not have it: see app/db_roles.py.
    migration_database_url: str = ""

    jwt_secret_key: str = INSECURE_DEFAULT_JWT_SECRET
    access_token_expire_minutes: int = 480

    # The systems allowed to post alerts, as JSON: {"name": {"secrets":
    # ["whsec_..."], "rate_limit_per_minute": 30}}. A call is accepted only
    # when one of a source's secrets signed it, and that source is the
    # incident's source_system. A system that can't sign has "api_keys":
    # ["whkey_..."] instead. Every attempt is logged (webhook_deliveries).
    webhook_sources: dict[str, WebhookSource] = {
        DEMO_WEBHOOK_SOURCE: WebhookSource(secrets=[DEMO_WEBHOOK_SECRET])
    }
    webhook_max_body_bytes: int = 262_144

    @field_validator("webhook_sources")
    @classmethod
    def _source_names(cls, sources: dict[str, WebhookSource]) -> dict[str, WebhookSource]:
        for name in sources:
            if not _SOURCE_NAME.match(name):
                raise ValueError(
                    f"webhook source name {name!r}: use 1 to 100 lower-case letters, digits, '.', '_' or '-'"
                )
        # The source of an alert is whoever's secret signed it, so one secret
        # under two names would credit every alert to the first of them.
        owner: dict[bytes, str] = {}
        for name, source in sources.items():
            for proof in [*map(webhook_key, source.secrets), *map(str.encode, source.api_keys)]:
                if owner.setdefault(proof, name) != name:
                    raise ValueError(
                        f"webhook sources {owner[proof]!r} and {name!r} have the same secret: "
                        "give each its own"
                    )
        return sources

    # Sign-in brute-force protection: failed attempts per account and per
    # client IP within the window. The IP limit is generous because users
    # behind one office NAT or proxy share an address.
    login_max_failures_per_account: int = 5
    login_max_failures_per_ip: int = 50
    login_lockout_minutes: int = 15

    # Extra origins (comma-separated, e.g. "https://corvin.example.eu") whose
    # form posts are accepted. Only needed when a reverse proxy rewrites the
    # Host header; same-host requests are always accepted.
    trusted_origins: str = ""

    # Deadline reminders. Off until a channel is configured. Messages leave
    # out the incident title unless REMINDER_INCLUDE_TITLE is set, because a
    # chat or mail provider may sit outside the EU.
    #
    # When a statutory deadline is reminded about (brief item H3): "half"
    # is halfway through the time limit, "2h" or "30m" that long before the
    # deadline, "overdue" when it passes. Only the latest stage reached is
    # sent, so a late run does not send them all.
    reminder_stages: str = "half,2h,30m,overdue"
    # Replaced by REMINDER_STAGES; set, it stops startup instead of being
    # ignored without a word.
    reminder_lead_minutes: int | None = None
    # Before sign-off: how long before the earliest provisional deadline to
    # say "classification not confirmed" (and again when it passes).
    reminder_signoff_lead_minutes: int = 240
    # After a material change to the facts of a confirmed incident (brief
    # item C3): how long the team has to re-confirm or replace the decision
    # before the review is reported overdue.
    review_window_minutes: int = 240
    reminder_interval_seconds: int = Field(default=60, ge=0)  # 0: no loop (use the CLI from cron)
    reminder_include_title: bool = False
    reminder_webhook_url: str = ""  # Slack-compatible incoming webhook
    reminder_email_to: str = ""  # comma-separated
    reminder_email_from: str = "corvin@localhost"
    # Each channel is tried this many times, waiting 1, 2, 4, 8... minutes
    # (at most 30) between tries, before it counts as failed for good and
    # the other channels and the management contact are told.
    reminder_max_attempts: int = Field(default=6, ge=1, le=20)
    # Nobody acknowledged a reminder on the incident page within this many
    # minutes: it goes to the deputy contact, and after twice as long to
    # management. A contact with no channel is skipped.
    reminder_escalate_after_minutes: int = Field(default=15, ge=1, le=1440)
    reminder_deputy_email: str = ""  # comma-separated; sent through SMTP_HOST
    reminder_deputy_webhook_url: str = ""
    reminder_management_email: str = ""
    reminder_management_webhook_url: str = ""
    # Called after every completed reminder run, e.g. a healthchecks.io or
    # Uptime Kuma push URL, so that service raises the alarm by its own
    # channel (SMS, phone) when the runs stop.
    reminder_heartbeat_url: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    # Used to put a full link in reminders, e.g. https://corvin.example.eu
    app_base_url: str = ""

    @field_validator("reminder_stages")
    @classmethod
    def _valid_reminder_stages(cls, value: str) -> str:
        parse_reminder_stages(value)
        return value

    @field_validator("reminder_lead_minutes")
    @classmethod
    def _lead_minutes_replaced(cls, value: int | None) -> int | None:
        if value is not None:
            raise ValueError(
                "REMINDER_LEAD_MINUTES was replaced by REMINDER_STAGES, "
                "e.g. REMINDER_STAGES=half,2h,30m,overdue"
            )
        return value

    @property
    def trusted_origin_list(self) -> list[str]:
        return [o.strip() for o in self.trusted_origins.split(",") if o.strip()]

    default_timezone: str = "Europe/Brussels"

    # Signed audit checkpoints (app/audit/checkpoint.py): the Ed25519 private
    # key, base64. Empty turns checkpoints off. Keep it out of the database
    # and its backups; make one with `python -m scripts.audit_checkpoint --generate-key`.
    audit_signing_key: str = ""
    # Or a separate signer on another host (scripts/audit_signer.py, brief
    # item M2): its https URL, the token it expects, and its public key,
    # pinned so every answer is checked. Not together with AUDIT_SIGNING_KEY.
    audit_signer_url: str = ""
    audit_signer_token: str = ""
    audit_signer_public_key: str = ""
    # After a key rotation: the earlier public keys, newest first,
    # comma-separated, so exports carry every key their checkpoints need.
    audit_previous_public_keys: str = ""
    # Scheduled checkpoints (app/services/checkpoint_job.py): where the app
    # stores each one outside the database, a file it appends to (put it on
    # a volume the database host cannot write) and/or a URL it POSTs to.
    # Either one, or the signer, whose own log is a store, turns the schedule
    # on. A checkpoint also follows each confirmation, submission and closure.
    audit_checkpoint_file: str = ""
    audit_checkpoint_webhook_url: str = ""  # a secret if it carries a token
    audit_checkpoint_interval_seconds: int = 900  # 0: no in-app loop (use the CLI from cron)
    # An RFC 3161 timestamp authority that stamps every checkpoint with its own
    # clock (app/audit/timestamp.py, brief item M3), and the PEM file with the
    # certificate its stamps must lead to. Both or neither.
    audit_timestamp_url: str = ""
    audit_timestamp_ca_file: str = ""
    # The token of the daily check on another host (scripts/daily_verify.py,
    # brief item M6). It opens the full audit export and nothing else; empty
    # turns that off.
    audit_verifier_token: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    def weak_secrets(self) -> list[str]:
        """Secrets that must not reach production, each with the reason."""
        found = []
        if self.jwt_secret_key in PUBLISHED_PLACEHOLDERS["JWT_SECRET_KEY"]:
            found.append("JWT_SECRET_KEY (a placeholder published in this repository)")
        elif len(self.jwt_secret_key.encode()) < MIN_JWT_SECRET_BYTES:
            found.append(f"JWT_SECRET_KEY (shorter than {MIN_JWT_SECRET_BYTES} bytes)")
        for name, source in self.webhook_sources.items():
            if set(source.secrets) & PUBLISHED_PLACEHOLDERS["WEBHOOK_SOURCES"]:
                found.append(f"WEBHOOK_SOURCES ({name}: a secret published in this repository)")
        if self.audit_signer_url and len(self.audit_signer_token.encode()) < MIN_JWT_SECRET_BYTES:
            found.append(f"AUDIT_SIGNER_TOKEN (shorter than {MIN_JWT_SECRET_BYTES} bytes)")
        if self.audit_verifier_token and len(self.audit_verifier_token.encode()) < MIN_JWT_SECRET_BYTES:
            found.append(f"AUDIT_VERIFIER_TOKEN (shorter than {MIN_JWT_SECRET_BYTES} bytes)")
        return found


@lru_cache
def get_settings() -> Settings:
    return Settings()
