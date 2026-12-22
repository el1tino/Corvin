"""Delivery channels for deadline reminders: a Slack-compatible incoming
webhook and SMTP email, for the team and the escalation contacts, and the
heartbeat ping. Standard library only.

A channel raises NotificationFailed instead of letting transport errors
escape, and never puts its secret (the webhook URL, the SMTP password) in an
error message, since those end up in logs.
"""

from __future__ import annotations

import html
import json
import smtplib
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import urlsplit

from .config import Settings
from .plain_text import one_line


class NotificationFailed(Exception):
    """A channel could not deliver a message."""


class Notifier(Protocol):
    name: str

    def send(self, subject: str, text: str) -> None: ...


@dataclass
class WebhookNotifier:
    """POSTs {"text": ...}, the format Slack, Mattermost and Rocket.Chat accept."""

    url: str
    timeout: float = 10.0
    name: str = "webhook"

    def __post_init__(self) -> None:
        # urllib would also open file:// and other schemes; a webhook is HTTP(S).
        if urlsplit(self.url).scheme not in ("https", "http"):
            raise ValueError("A reminder webhook URL must be an http(s) URL")

    def send(self, subject: str, text: str) -> None:
        # Slack reads <...> as a link or a mention (<!channel>), so & < > are
        # sent as entities: docs.slack.dev/messaging/formatting-message-text
        shown = html.escape(f"*{subject}*\n{text}", quote=False)
        body = json.dumps({"text": shown}).encode()
        request = urllib.request.Request(
            self.url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            exc.close()  # an HTTPError holds the open response; don't leak its socket
            raise NotificationFailed(f"webhook answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise NotificationFailed(f"webhook unreachable ({type(exc).__name__})") from None
        if status >= 300:
            raise NotificationFailed(f"webhook answered HTTP {status}")


@dataclass
class EmailNotifier:
    host: str
    recipients: list[str]
    sender: str
    port: int = 587
    username: str = ""
    password: str = field(default="", repr=False)
    starttls: bool = True
    timeout: float = 15.0
    name: str = "email"

    def send(self, subject: str, text: str) -> None:
        message = EmailMessage()
        message["Subject"] = one_line(subject)  # a header holds no line break
        message["From"] = self.sender
        message["To"] = ", ".join(self.recipients)
        message.set_content(text)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                if self.starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(message)
        except smtplib.SMTPException as exc:
            raise NotificationFailed(f"SMTP error ({type(exc).__name__})") from None
        except OSError as exc:
            raise NotificationFailed(f"SMTP server unreachable ({type(exc).__name__})") from None


# Who a reminder goes to (brief item H3): the team first; the deputy and
# then management when nobody acknowledges it in time.
TEAM = "team"
DEPUTY = "deputy"
MANAGEMENT = "management"
ESCALATION = (DEPUTY, MANAGEMENT)


def _channels(settings: Settings, webhook_url: str, emails: str, *, setting: str) -> list[Notifier]:
    notifiers: list[Notifier] = []
    if webhook_url:
        notifiers.append(WebhookNotifier(webhook_url))
    recipients = [r.strip() for r in emails.split(",") if r.strip()]
    if recipients and settings.smtp_host:
        notifiers.append(
            EmailNotifier(
                host=settings.smtp_host,
                port=settings.smtp_port,
                username=settings.smtp_username,
                password=settings.smtp_password,
                starttls=settings.smtp_starttls,
                sender=settings.reminder_email_from,
                recipients=recipients,
            )
        )
    elif recipients and setting != "REMINDER_EMAIL_TO":
        # An escalation contact that could never be reached is the silent
        # failure this exists to prevent, so it stops startup.
        raise ValueError(f"{setting} needs SMTP_HOST to send email")
    return notifiers


def build_notifiers(settings: Settings) -> list[Notifier]:
    """The team's channels; empty means reminders are off."""
    return _channels(
        settings, settings.reminder_webhook_url, settings.reminder_email_to, setting="REMINDER_EMAIL_TO"
    )


def build_audiences(settings: Settings) -> dict[str, list[Notifier]]:
    """The channels for each audience. ValueError on a setting that cannot work."""
    return {
        TEAM: build_notifiers(settings),
        DEPUTY: _channels(
            settings,
            settings.reminder_deputy_webhook_url,
            settings.reminder_deputy_email,
            setting="REMINDER_DEPUTY_EMAIL",
        ),
        MANAGEMENT: _channels(
            settings,
            settings.reminder_management_webhook_url,
            settings.reminder_management_email,
            setting="REMINDER_MANAGEMENT_EMAIL",
        ),
    }


def check_heartbeat_url(url: str) -> None:
    if url and urlsplit(url).scheme not in ("https", "http"):
        raise ValueError("REMINDER_HEARTBEAT_URL must be an http(s) URL")


def ping_heartbeat(url: str, timeout: float = 10.0) -> None:
    """Tell an outside monitor that a reminder run completed. A failure is
    raised as NotificationFailed, without the URL (it can carry a token)."""
    check_heartbeat_url(url)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 (scheme checked)
            status = response.status
    except urllib.error.HTTPError as exc:
        exc.close()
        raise NotificationFailed(f"heartbeat answered HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise NotificationFailed(f"heartbeat unreachable ({type(exc).__name__})") from None
    if status >= 300:
        raise NotificationFailed(f"heartbeat answered HTTP {status}")
