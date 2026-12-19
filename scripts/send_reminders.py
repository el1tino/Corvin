"""Send the deadline reminders that are due, once or as a worker.

Once and exit, for deployments that prefer cron (e.g. every five minutes):

    */5 * * * *  cd /app && python -m scripts.send_reminders

As a separate worker process (brief item H3), so reminders keep going while
the web app is down or restarting; docker-compose.yml runs it as `worker`:

    python -m scripts.send_reminders --loop

The worker runs a pass every REMINDER_INTERVAL_SECONDS (60 when that is 0).
It may run next to the web app's own loop and other workers: a lease in the
database lets one process run a pass at a time, and each delivery is claimed
before it is sent, so nothing goes out twice.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time

from app.config import get_settings
from app.notifications import build_notifiers
from app.services.reminder_service import check_settings, run_once

logger = logging.getLogger("corvin.reminders")


def loop(every: float, passes: int | None = None) -> None:
    """Run a pass every `every` seconds; one failed pass is logged, not fatal.
    `passes` stops it after that many (for tests)."""
    done = 0
    while passes is None or done < passes:
        try:
            run_once()
        except Exception:
            logger.exception("Reminder pass failed")
        done += 1
        if passes is None or done < passes:
            time.sleep(every)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--loop", action="store_true", help="keep running as a worker")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    settings = get_settings()
    configured = bool(build_notifiers(settings))
    if not configured:
        print(
            "No reminder channel configured: set REMINDER_WEBHOOK_URL, or SMTP_HOST and REMINDER_EMAIL_TO.",
            file=sys.stderr,
        )
        if not args.loop:
            return 1
    check_settings(settings)
    if args.loop:
        # With no channel the passes do nothing; the worker keeps running
        # rather than restarting over and over under `restart: unless-stopped`.
        every = settings.reminder_interval_seconds or 60
        logger.info(
            "Reminder worker started, a pass every %ss%s", every, "" if configured else " (reminders off)"
        )
        loop(every)
        return 0
    sent = run_once()
    print(f"Sent {sent} reminder message(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
