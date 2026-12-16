"""Create an admin account from the command line, e.g. the first one in a
production deployment (where the demo seed refuses to run):

    docker compose exec web python -m scripts.create_admin --email ada@example.eu --name "Ada Admin"

The password is read from CORVIN_ADMIN_PASSWORD if set (for automation),
otherwise asked for twice without echoing, so it never lands in shell
history. The account is recorded in the audit trail as created from the
command line.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from app.database import get_session_factory
from app.models import Role
from app.services.user_service import UserError, create_user


def read_password() -> str:
    if password := os.environ.get("CORVIN_ADMIN_PASSWORD"):
        return password
    first = getpass.getpass("Password for the new admin: ")
    if getpass.getpass("Same password again: ") != first:
        raise UserError("The two passwords don't match.")
    return first


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create a Corvin admin account.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True, help="Full name, shown on everything they do")
    args = parser.parse_args(argv)

    db = get_session_factory()()
    try:
        user = create_user(
            db, email=args.email, full_name=args.name, role=Role.ADMIN, password=read_password(), actor=None
        )
        print(f"Created admin {user.email}. They can sign in now and add everyone else under Users.")
        return 0
    except UserError as exc:
        print(f"Not created: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
