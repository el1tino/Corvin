from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_DEFAULT_JWT_SECRET = "dev-only-placeholder-jwt-secret-not-for-production"
INSECURE_DEFAULT_WEBHOOK_TOKEN = "dev-only-webhook-token"

# Every secret value the repository itself publishes: the built-in defaults
# above and the ones in .env.example. The quick start is `cp .env.example
# .env`, so its values are exactly what an unedited deployment runs on.
PUBLISHED_PLACEHOLDERS = {
    "JWT_SECRET_KEY": {INSECURE_DEFAULT_JWT_SECRET, "change-me-to-a-long-random-value"},
    "WEBHOOK_TOKEN": {INSECURE_DEFAULT_WEBHOOK_TOKEN, "change-me-webhook-shared-secret"},
}

# RFC 7518 section 3.2: an HS256 key must be at least as long as the hash
# output (32 bytes); a shorter one is open to offline brute force.
MIN_JWT_SECRET_BYTES = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    database_url: str = "postgresql+psycopg://corvin:corvin@localhost:5432/corvin"

    jwt_secret_key: str = INSECURE_DEFAULT_JWT_SECRET
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 480

    webhook_token: str = INSECURE_DEFAULT_WEBHOOK_TOKEN
    webhook_rate_limit_per_minute: int = 30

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
    reminder_lead_minutes: int = 120
    # Before sign-off: how long before the 24-hour mark after awareness to
    # say "classification not confirmed" (and again when the mark passes).
    reminder_signoff_lead_minutes: int = 240
    # After a material change to the facts of a confirmed incident (brief
    # item C3): how long the team has to re-confirm or replace the decision
    # before the review is reported overdue.
    review_window_minutes: int = 240
    reminder_interval_seconds: int = 300  # 0: no in-app loop (use the CLI from cron)
    reminder_include_title: bool = False
    reminder_webhook_url: str = ""  # Slack-compatible incoming webhook
    reminder_email_to: str = ""  # comma-separated
    reminder_email_from: str = "corvin@localhost"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    # Used to put a full link in reminders, e.g. https://corvin.example.eu
    app_base_url: str = ""

    @property
    def trusted_origin_list(self) -> list[str]:
        return [o.strip() for o in self.trusted_origins.split(",") if o.strip()]

    # Data-residency guard: the build spec requires that incident data is
    # never sent to a non-EU-hosted LLM provider unless this is explicitly
    # flipped on. Default is the safe, restrictive choice.
    allow_non_eu_llm: bool = False
    # Which service drafting calls: "anthropic" (the Claude API) or "vertex"
    # (Claude on Google Vertex AI). Only an endpoint that guarantees EU
    # processing (today: Vertex AI with VERTEX_REGION=eu) counts as EU; any
    # other endpoint needs both consent keys, ALLOW_NON_EU_LLM and the admin's.
    llm_provider: Literal["anthropic", "vertex"] = "anthropic"
    vertex_project_id: str = ""
    vertex_region: str = ""
    # Kept so an existing .env still loads, but only shown, never trusted:
    # declaring "eu" does not make an endpoint EU-hosted.
    llm_provider_region: str = "non-eu"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5-5"
    # low | medium | high | xhigh | max. Polishing prose is light work, so
    # "medium" (the model's own default) is the starting point; raise it only
    # where a measured quality gain justifies the extra tokens.
    anthropic_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"

    default_timezone: str = "Europe/Brussels"
    hosting_region: str = "EU"

    # Signed audit checkpoints (app/audit/checkpoint.py): the Ed25519 private
    # key, base64. Empty turns checkpoints off. Keep it out of the database
    # and its backups; make one with `python -m scripts.audit_checkpoint --generate-key`.
    audit_signing_key: str = ""
    # Scheduled checkpoints (app/services/checkpoint_job.py): where the app
    # stores each one outside the database, a file it appends to (put it on
    # a volume the database host cannot write) and/or a URL it POSTs to.
    # Either one turns the schedule on; both need AUDIT_SIGNING_KEY.
    audit_checkpoint_file: str = ""
    audit_checkpoint_webhook_url: str = ""  # a secret if it carries a token
    audit_checkpoint_interval_seconds: int = 900  # 0: no in-app loop (use the CLI from cron)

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
        if self.webhook_token in PUBLISHED_PLACEHOLDERS["WEBHOOK_TOKEN"]:
            found.append("WEBHOOK_TOKEN (a placeholder published in this repository)")
        return found


@lru_cache
def get_settings() -> Settings:
    return Settings()
