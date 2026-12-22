"""Two database roles (brief item M4): one owns the tables and migrates them,
the other is what the running app signs in as.

The triggers that make the audit tables append-only (migrations 0010 and
0020) bind everyone except the role that owns them and superusers, who can
drop them. So the app must be neither. `python -m scripts.migrate` runs the
migrations as the owner and gives the app's role exactly APP_PRIVILEGES;
the app checks its own role when it starts (app/main.py).

Only Postgres has roles. Setup: docs/database-roles.md.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Connection, inspect, text

_WORK = ("SELECT", "INSERT", "UPDATE")

# Every table, and all the app may do to it. A test fails when a table is
# missing here, so a new one gets a decision rather than a default.
APP_PRIVILEGES: dict[str, tuple[str, ...]] = {
    # Appended to, never changed.
    "audit_events": ("SELECT", "INSERT"),
    # Rows go when their incident is erased (brief item H5).
    "audit_content": ("SELECT", "INSERT", "DELETE"),
    "incident_keys": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    # One row, made by the migration and rebuilt if it is ever missing; a
    # trigger only lets it move forward.
    "audit_chain_head": ("SELECT", "INSERT", "UPDATE"),
    "alembic_version": ("SELECT",),  # /healthz reports it
    "approvals": _WORK,
    "classification_runs": _WORK,
    "customer_config": _WORK,
    "deadline_reminders": _WORK,
    "drafts": _WORK,
    "incidents": _WORK,
    "job_leases": _WORK,
    "notification_deliveries": _WORK,
    "users": _WORK,
    "webhook_deliveries": _WORK,
}

_ROLE = "SELECT rolsuper, rolcreaterole FROM pg_roles WHERE rolname = current_user"

# What the role owns, itself or through a role it is a member of. Whoever
# owns a table, the function its trigger calls, the schema or the database
# can remove the protection.
_OWNED = """
WITH audit AS (
    SELECT oid, relowner FROM pg_class
    WHERE oid IN (to_regclass('audit_events'), to_regclass('audit_content'), to_regclass('audit_chain_head'))
), owned (what, owner) AS (
    SELECT 'the audit tables', relowner FROM audit
    UNION SELECT 'the functions their triggers call', p.proowner
        FROM pg_trigger t JOIN audit ON audit.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE NOT t.tgisinternal
    UNION SELECT 'the schema', nspowner FROM pg_namespace WHERE nspname = current_schema()
    UNION SELECT 'the database', datdba FROM pg_database WHERE datname = current_database()
)
SELECT DISTINCT what FROM owned WHERE pg_has_role(current_user, owner, 'MEMBER') ORDER BY what
"""

_MAY_CREATE = """
SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')
    OR has_database_privilege(current_user, current_database(), 'CREATE')
"""

_MAY_SKIP_TRIGGERS = "SELECT has_parameter_privilege(current_user, 'session_replication_role', 'SET')"


def powers_over_audit_trail(conn: Connection) -> list[str]:
    """Why the signed-in role could switch off the audit trail's protection,
    each to read after "the role"; empty when it could not. Always empty on
    SQLite, which has no roles."""
    if conn.dialect.name != "postgresql":
        return []
    superuser, creates_roles = conn.execute(text(_ROLE)).one()
    if superuser:
        return ["is a superuser"]
    powers = [f"owns {what}" for what in conn.scalars(text(_OWNED))]
    if creates_roles:
        # Before Postgres 16, enough to join the owner's role.
        powers.append("may create roles")
    if conn.scalar(text(_MAY_CREATE)):
        powers.append("may create tables and functions")
    if (conn.dialect.server_version_info or ()) >= (15,) and conn.scalar(text(_MAY_SKIP_TRIGGERS)):
        powers.append("may set session_replication_role, which skips triggers")
    return powers


def may_change_schema(conn: Connection) -> bool:
    if conn.dialect.name != "postgresql":
        return True
    return bool(conn.scalar(text("SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')")))


def create_role_if_missing(conn: Connection, role: str, password: str | None) -> bool:
    """Make the app's role, able to sign in and nothing else. The server gets
    the password hashed, so it cannot end up readable in a statement log."""
    if conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": role}):
        return False
    statement = f"CREATE ROLE {_quoted(conn, role)} LOGIN"
    if password:
        driver: Any = conn.connection.driver_connection
        pgconn = driver.pgconn
        hashed = pgconn.encrypt_password(password.encode(), role.encode()).decode()
        statement += f" PASSWORD '{hashed}'"
    conn.exec_driver_sql(statement)
    return True


def grant_app_privileges(conn: Connection, role: str) -> None:
    """Give `role` exactly APP_PRIVILEGES, taking away anything else it was
    granted here. Safe to repeat, and one transaction, so a running app
    never sees the moment in between."""
    name = _quoted(conn, role)
    schema = _quoted(conn, conn.scalar(text("SELECT current_schema()")))
    # Postgres before 15 lets every role create objects in the public schema.
    conn.exec_driver_sql(f"REVOKE CREATE ON SCHEMA {schema} FROM PUBLIC")
    conn.exec_driver_sql(f"REVOKE ALL ON SCHEMA {schema} FROM {name}")
    conn.exec_driver_sql(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {name}")
    conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA {schema} TO {name}")
    for table in sorted(set(inspect(conn).get_table_names()) & APP_PRIVILEGES.keys()):
        conn.exec_driver_sql(f"GRANT {', '.join(APP_PRIVILEGES[table])} ON {table} TO {name}")


def _quoted(conn: Connection, name: str) -> str:
    return conn.dialect.identifier_preparer.quote(name)
