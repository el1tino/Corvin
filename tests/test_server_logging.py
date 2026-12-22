"""Corvin's own INFO lines reach the server's output. uvicorn sets up only
its own loggers, so without app.main's setup they were dropped."""

import logging
import subprocess
import sys
from pathlib import Path

# Run the way the Docker image runs it.
_SERVER_LOGGING = """
import asyncio, logging
import uvicorn
from app.main import app, lifespan

uvicorn.Config("app.main:app")  # applies uvicorn's logging config, as `uvicorn app.main:app` does

async def main():
    async with lifespan(app):
        logging.getLogger("corvin.reminders").info("Sent 1 reminder message(s)")

asyncio.run(main())
"""


def test_an_info_line_reaches_the_server_output_under_plain_uvicorn():
    # caplog catches a record whatever the handlers are, so it cannot show this.
    root = Path(__file__).resolve().parent.parent
    done = subprocess.run(
        [sys.executable, "-c", _SERVER_LOGGING], cwd=root, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert "INFO:     corvin.reminders: Sent 1 reminder message(s)" in done.stderr


def test_logging_a_deployment_sets_up_itself_is_left_alone():
    from app.main import _configure_logging

    corvin, root_logger = logging.getLogger("corvin"), logging.getLogger()
    own = logging.NullHandler()
    root_logger.addHandler(own)
    try:
        before = (list(corvin.handlers), corvin.level)
        _configure_logging()
        assert (list(corvin.handlers), corvin.level) == before
    finally:
        root_logger.removeHandler(own)
