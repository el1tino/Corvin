"""Send any deadline reminders that are due, once, and exit.

For deployments that prefer cron to the in-app loop (set
REMINDER_INTERVAL_SECONDS=0), e.g. every five minutes:

    */5 * * * *  cd /app && python -m scripts.send_reminders
"""

from __future__ import annotations

import logging
import sys

from app.config import get_settings
from app.notifications import build_notifiers
from app.services.reminder_service import run_once


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if not build_notifiers(get_settings()):
        print(
            "No reminder channel configured: set REMINDER_WEBHOOK_URL, or SMTP_HOST and REMINDER_EMAIL_TO.",
            file=sys.stderr,
        )
        return 1
    sent = run_once()
    print(f"Sent {sent} reminder(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
