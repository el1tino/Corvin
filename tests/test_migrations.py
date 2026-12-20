"""The Alembic migrations and the ORM must describe the same schema, so a
model change without a migration (or vice versa) fails here rather than in
production."""

from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext

ROOT = Path(__file__).resolve().parent.parent


def test_migrations_apply_cleanly_and_match_the_models(app_env):
    from app.database import Base, get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")

    engine = get_engine()
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"Models and migrations have drifted: {diff}"

    command.downgrade(cfg, "base")
    with engine.connect() as conn:
        remaining = [t for t in conn.dialect.get_table_names(conn) if t != "alembic_version"]
    assert remaining == []


def test_existing_polished_drafts_wait_for_acceptance_after_upgrade(app_env):
    """Migration 0006 on existing data: a model-polished draft not yet
    submitted needs a person to accept it; template-only and submitted
    drafts are left alone and can be exported as before."""
    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0005_user_must_change_password")

    engine = get_engine()
    now = "2026-03-10 08:00:00+00:00"
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, facts, status) "
                "VALUES ('i1', :now, 'Outage', 'manual', '{}', 'new')"
            ),
            {"now": now},
        )
        for draft_id, model, submitted in [
            ("polished", "claude-opus-5-5", None),
            ("template", "deterministic-template", None),
            ("sent", "claude-opus-5-5", now),
        ]:
            conn.execute(
                text(
                    "INSERT INTO drafts (id, created_at, incident_id, framework, stage, content, placeholders,"
                    " model_used, status, submitted_at) VALUES (:id, :now, 'i1', 'dora', 'dora_initial', 'x',"
                    " '[]', :model, 'generated', :submitted)"
                ),
                {"id": draft_id, "now": now, "model": model, "submitted": submitted},
            )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        review = dict(conn.execute(text("SELECT id, polish_review FROM drafts")).all())
    assert review == {"polished": "pending", "template": None, "sent": None}
    command.downgrade(cfg, "base")


def test_existing_config_and_runs_still_work_after_the_applicability_upgrade(app_env):
    """Migration 0007 on existing data: the stored configuration reads as
    "applicability not set" (evaluate everything, with a warning) and old
    classification runs keep no applicability record."""
    from sqlalchemy import text

    from app.database import get_engine
    from app.services.applicability_service import assess

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0006_draft_polish_review")

    engine = get_engine()
    now = "2026-03-10 08:00:00+00:00"
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO customer_config (id, entity_name) VALUES ('default', 'Acme')"))
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, facts, status) "
                "VALUES ('i1', :now, 'Outage', 'manual', '{}', 'new')"
            ),
            {"now": now},
        )
        conn.execute(
            text(
                "INSERT INTO classification_runs (id, created_at, incident_id, ruleset_versions, results,"
                " facts_snapshot, is_confirmed) VALUES ('r1', :now, 'i1', '{}', '{}', '{}', :no)"
            ),
            {"now": now, "no": False},
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        entity_type, regimes, override = conn.execute(
            text("SELECT entity_type, regimes, nis2_override_reason FROM customer_config")
        ).one()
        run_applicability = conn.execute(text("SELECT applicability FROM classification_runs")).scalar_one()
    assert (entity_type, override, run_applicability) == ("", "", None)
    if isinstance(regimes, str):  # SQLite hands JSON back as text
        import json

        regimes = json.loads(regimes)
    assert regimes == []
    assessed = assess(entity_type, regimes, override)
    assert not assessed.configured and all(assessed.applies(fw) for fw in ("dora", "nis2", "gdpr"))
    command.downgrade(cfg, "base")


def test_existing_duplicate_alerts_survive_the_source_key_upgrade(app_env):
    """Migration 0009 on existing data: where one alert already made two
    incidents, both stay; only the earliest gets the key, so the unique
    index builds and a later repeat delivery finds that one."""
    from sqlalchemy import text

    from app.database import get_engine
    from app.services.incident_service import source_key

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0008_nis2_identified_entity")

    engine = get_engine()
    with engine.begin() as conn:
        for incident_id, created, system, reference in [
            ("first", "2026-03-10 08:00:00+00:00", "siem", "A-1"),
            ("second", "2026-03-10 09:00:00+00:00", "siem", "A-1"),
            ("other", "2026-03-10 09:30:00+00:00", "siem", "A-2"),
            ("manual", "2026-03-10 10:00:00+00:00", "", None),
        ]:
            conn.execute(
                text(
                    "INSERT INTO incidents (id, created_at, title, source, source_system, source_reference,"
                    " facts, status) VALUES (:id, :created, 'x', 'webhook', :system, :reference, '{}', 'new')"
                ),
                {"id": incident_id, "created": created, "system": system, "reference": reference},
            )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        keys = dict(conn.execute(text("SELECT id, source_key FROM incidents")).all())
    assert keys == {
        "first": source_key("siem", "A-1"),
        "second": None,
        "other": source_key("siem", "A-2"),
        "manual": None,
    }
    command.downgrade(cfg, "base")


def test_format_1_audit_events_survive_the_v2_upgrade(app_env):
    """Migration 0010 on an existing trail: events written in hash format 1
    keep their hashes and still verify, the chain head starts at the newest
    of them, new events are format 2 and chain on, and the downgrade puts
    the table back as it was."""
    from datetime import UTC, datetime

    from sqlalchemy import text

    from app.audit.hashing import GENESIS_HASH, compute_event_hash
    from app.audit.service import append_event, verify_full_trail
    from app.database import get_engine, get_session_factory

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0009_incident_source_key")

    engine = get_engine()
    prev = GENESIS_HASH
    with engine.begin() as conn:
        for seq in (1, 2):
            created = datetime(2026, 3, 10, 8, seq, tzinfo=UTC)
            digest = compute_event_hash(
                prev_hash=prev,
                event_type="incident.note",
                created_at=created,
                incident_id=None,
                actor_id=None,
                summary=f"old event {seq}",
                payload={"n": seq},
            )
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, created_at, seq, actor_label, event_type, summary, payload,"
                    " prev_hash, hash) VALUES (:id, :created, :seq, 'system', 'incident.note', :summary,"
                    " :payload, :prev, :hash)"
                ),
                {
                    "id": f"old-{seq}",
                    # Bound as text: sqlite3's implicit datetime adapter is
                    # deprecated; this is the same text it produced.
                    "created": created.isoformat(" "),
                    "seq": seq,
                    "summary": f"old event {seq}",
                    "payload": f'{{"n": {seq}}}',
                    "prev": prev,
                    "hash": digest,
                },
            )
            prev = digest

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT seq, hash FROM audit_chain_head")).one() == (2, prev)
        assert conn.execute(text("SELECT hash_version FROM audit_events ORDER BY seq")).scalars().all() == [
            1,
            1,
        ]

    db = get_session_factory()()
    try:
        assert verify_full_trail(db).ok
        new = append_event(db, event_type="incident.note", summary="new event")
        db.commit()
        # Event 3 is the transition record that starts format 4 (brief item H5).
        assert (new.seq, new.hash_version) == (4, 4)
        result = verify_full_trail(db)
        assert result.ok and result.events_checked == 4
    finally:
        db.close()

    command.downgrade(cfg, "0009_incident_source_key")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == 4
    command.downgrade(cfg, "base")


def test_existing_closed_incidents_get_who_and_when_from_the_trail(app_env):
    """Migration 0011 on existing data: an incident closed before it gets
    closed_at and closed_by_id from its first `incident.closed` event, the
    trail itself is untouched, and nothing is marked as an exception."""
    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0010_audit_v2")

    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, created_at, email, full_name, hashed_password, role)"
                " VALUES ('u1', '2026-03-10 07:00:00+00:00', 'a@example.test', 'Ann', 'x', 'analyst')"
            )
        )
        for incident_id, status in [("closed-one", "closed"), ("open-one", "confirmed")]:
            conn.execute(
                text(
                    "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status)"
                    " VALUES (:id, '2026-03-10 08:00:00+00:00', 'x', 'manual', '', '{}', :status)"
                ),
                {"id": incident_id, "status": status},
            )
        for seq, created in [(1, "2026-03-11 09:30:00+00:00"), (2, "2026-03-12 10:00:00+00:00")]:
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, created_at, seq, incident_id, actor_id, actor_label,"
                    " event_type, summary, payload, prev_hash, hash)"
                    " VALUES (:id, :created, :seq, 'closed-one', 'u1', 'Ann', 'incident.closed', 'closed',"
                    " '{}', :prev, :hash)"
                ),
                {
                    "id": f"e{seq}",
                    "created": created,
                    "seq": seq,
                    "prev": f"{seq - 1}" * 64,
                    "hash": f"{seq}" * 64,
                },
            )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        rows = {
            r.id: r
            for r in conn.execute(
                text(
                    "SELECT id, closed_at, closed_by_id, closure_exception, closure_justification FROM incidents"
                )
            )
        }
        events = conn.execute(text("SELECT count(*) FROM audit_events")).scalar_one()
    closed = rows["closed-one"]
    assert str(closed.closed_at).startswith("2026-03-11 09:30:00")
    assert (closed.closed_by_id, closed.closure_exception, closed.closure_justification) == ("u1", None, None)
    assert tuple(rows["open-one"])[1:] == (None, None, None, None)
    assert events == 2
    command.downgrade(cfg, "base")


def test_confirmed_incidents_get_a_backfilled_profile(app_env):
    """Migration 0012 on existing data: a confirmed incident gets today's
    settings as its frozen profile, version 1, marked backfilled, so its
    deadlines stay where they are; an unconfirmed one and old runs get none."""
    import json

    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0011_incident_closure")

    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO customer_config (id, member_state, entity_type, regimes, nis2_identified_entity)"
                " VALUES ('singleton', 'fi', 'credit_institution', '[\"gdpr\", \"dora\"]', false)"
            )
        )
        for incident_id, confirmed in [("confirmed", "2026-03-10 09:00:00+00:00"), ("pending", None)]:
            conn.execute(
                text(
                    "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status,"
                    " classification_confirmed_at) VALUES (:id, '2026-03-10 08:00:00+00:00', 'x', 'manual', '',"
                    " '{}', 'confirmed', :confirmed)"
                ),
                {"id": incident_id, "confirmed": confirmed},
            )
        conn.execute(
            text(
                "INSERT INTO classification_runs (id, created_at, incident_id, ruleset_versions, results,"
                " facts_snapshot, is_confirmed) VALUES ('run', '2026-03-10 08:30:00+00:00', 'confirmed', '{}',"
                " '{}', '{}', true)"
            )
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        profiles = dict(conn.execute(text("SELECT id, regulatory_profile FROM incidents")).all())
        run_profile = conn.execute(text("SELECT profile FROM classification_runs")).scalar_one()
    profile = profiles["confirmed"]
    profile = json.loads(profile) if isinstance(profile, str) else profile
    assert {k: profile[k] for k in ("member_state", "entity_type", "regimes", "version", "source")} == {
        "member_state": "FI",
        "entity_type": "credit_institution",
        "regimes": ["dora", "gdpr"],
        "version": 1,
        "source": "backfilled",
    }
    assert profiles["pending"] is None and run_profile is None
    command.downgrade(cfg, "base")


def test_existing_incidents_start_with_no_review(app_env):
    """Migration 0013 on existing data: the review and proposal columns
    start empty, a confirmed incident stays confirmed, and the downgrade
    removes them again."""
    from sqlalchemy import inspect, text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0012_regulatory_profile")
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status,"
                " classification_confirmed_at) VALUES ('old', '2026-03-10 08:00:00+00:00', 'x', 'manual', '',"
                " '{}', 'confirmed', '2026-03-10 09:00:00+00:00')"
            )
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT status, review_opened_at, review_due_at, review_reasons, fact_proposal FROM incidents"
            )
        ).one()
    assert tuple(row) == ("confirmed", None, None, None, None)

    command.downgrade(cfg, "0012_regulatory_profile")
    columns = {c["name"] for c in inspect(get_engine()).get_columns("incidents")}
    assert not columns & {"review_opened_at", "review_due_at", "review_reasons", "fact_proposal"}
    command.downgrade(cfg, "base")


def test_existing_incidents_have_no_checks(app_env):
    """Migration 0014 on existing data: decisions made before it stand as
    they were made, with no second-person check, and the downgrade removes
    the table again."""
    from sqlalchemy import inspect, text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0013_decision_review")
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status,"
                " classification_confirmed_at) VALUES ('old', '2026-03-10 08:00:00+00:00', 'x', 'manual', '',"
                " '{}', 'confirmed', '2026-03-10 09:00:00+00:00')"
            )
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM approvals")).scalar() == 0
        assert conn.execute(text("SELECT status FROM incidents")).scalar() == "confirmed"
    indexes = {i["name"] for i in inspect(get_engine()).get_indexes("approvals")}
    assert "ix_approvals_incident_id" in indexes

    command.downgrade(cfg, "0013_decision_review")
    assert not inspect(get_engine()).has_table("approvals")
    command.downgrade(cfg, "base")


def test_existing_submissions_keep_their_time_after_the_evidence_upgrade(app_env):
    """Migration 0015 on existing data: a draft already recorded as sent
    keeps its time and status with no evidence (shown as recorded before
    evidence was kept); a draft not yet sent needs an approval; every
    authority starts with the reference required. Downgrading maps the new
    statuses back to ones the older code knows."""
    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0014_approvals")

    engine = get_engine()
    now = "2026-03-10 08:00:00+00:00"
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO customer_config (id, entity_name) VALUES ('default', 'Acme')"))
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, facts, status) "
                "VALUES ('i1', :now, 'Outage', 'manual', '{}', 'new')"
            ),
            {"now": now},
        )
        for draft_id, status, submitted in [("sent", "submitted", now), ("open", "exported", None)]:
            conn.execute(
                text(
                    "INSERT INTO drafts (id, created_at, incident_id, framework, stage, version, content,"
                    " placeholders, model_used, status, submitted_at) VALUES (:id, :now, 'i1', 'dora',"
                    " 'dora_initial', 1, 'x', '[]', 'deterministic-template', :status, :submitted)"
                ),
                {"id": draft_id, "now": now, "status": status, "submitted": submitted},
            )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        rows = {
            row.id: row
            for row in conn.execute(
                text("SELECT id, status, submitted_at, submission_verified, approved_at FROM drafts")
            )
        }
        flags = conn.execute(
            text(
                "SELECT dora_reference_optional, nis2_reference_optional, gdpr_reference_optional FROM customer_config"
            )
        ).one()
    assert rows["sent"].status == "submitted" and rows["sent"].submitted_at is not None
    assert rows["sent"].submission_verified is None
    assert rows["open"].status == "exported" and rows["open"].approved_at is None
    assert not any(flags)

    with engine.begin() as conn:
        conn.execute(text("UPDATE drafts SET status = 'approved' WHERE id = 'open'"))
        conn.execute(text("UPDATE drafts SET status = 'rejected' WHERE id = 'sent'"))
    command.downgrade(cfg, "0014_approvals")
    with engine.connect() as conn:
        statuses = dict(conn.execute(text("SELECT id, status FROM drafts")).all())
    assert statuses == {"open": "edited", "sent": "submitted"}
    command.downgrade(cfg, "base")


def test_existing_incidents_keep_their_times_after_the_signed_webhook_upgrade(app_env):
    """Migration 0016 on existing data: no time an incident runs on changes.
    A webhook incident gets its receipt time and the sender's claims from its
    payload; the awareness time counts as confirmed by the last person the
    trail shows setting it, else by a manual incident's creator; a webhook
    incident nobody touched stays unconfirmed. The trail is not written."""
    import json

    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0015_submission_evidence")

    engine = get_engine()
    created = "2026-03-10 09:00:00+00:00"
    claims = {"detected_at": "2026-03-10T08:00:00Z", "awareness_at": "2026-03-10T08:15:00Z"}
    with engine.begin() as conn:
        for user_id in ("u1", "u2"):
            conn.execute(
                text(
                    "INSERT INTO users (id, created_at, email, full_name, hashed_password, role)"
                    " VALUES (:id, :at, :email, 'X', 'x', 'analyst')"
                ),
                {"id": user_id, "at": created, "email": f"{user_id}@example.test"},
            )
        for incident_id, source, creator, awareness in [
            ("hook-untouched", "webhook", None, "2026-03-10 08:15:00+00:00"),
            ("hook-edited", "webhook", None, "2026-03-10 07:50:00+00:00"),
            ("manual-set", "manual", "u1", "2026-03-10 08:30:00+00:00"),
            ("manual-unset", "manual", "u1", None),
        ]:
            conn.execute(
                text(
                    "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status,"
                    " raw_payload, created_by_id, awareness_at) VALUES (:id, :at, 'x', :source, '', '{}',"
                    " 'new', :raw, :creator, :awareness)"
                ),
                {
                    "id": incident_id,
                    "at": created,
                    "source": source,
                    "raw": json.dumps(claims) if source == "webhook" else None,
                    "creator": creator,
                    "awareness": awareness,
                },
            )
        conn.execute(
            text(
                "INSERT INTO audit_events (id, created_at, seq, incident_id, actor_id, actor_label, event_type,"
                " summary, payload, prev_hash, hash) VALUES ('e1', '2026-03-11 10:00:00+00:00', 1,"
                " 'hook-edited', 'u2', 'X', 'incident.timestamps_changed', 'changed', :payload, :prev, :hash)"
            ),
            {
                "payload": json.dumps({"awareness_at": {"from": "a", "to": "b"}}),
                "prev": "0" * 64,
                "hash": "1" * 64,
            },
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        rows = {
            r.id: r
            for r in conn.execute(
                text(
                    "SELECT id, awareness_at, received_at, claimed_detected_at, claimed_awareness_at,"
                    " awareness_confirmed_by_id, awareness_confirmed_at FROM incidents"
                )
            )
        }
        events = conn.execute(text("SELECT count(*) FROM audit_events")).scalar_one()
    untouched, edited = rows["hook-untouched"], rows["hook-edited"]
    assert str(untouched.awareness_at).startswith("2026-03-10 08:15:00")
    assert str(untouched.received_at).startswith("2026-03-10 09:00:00")
    assert str(untouched.claimed_detected_at).startswith("2026-03-10 08:00:00")
    assert str(untouched.claimed_awareness_at).startswith("2026-03-10 08:15:00")
    assert untouched.awareness_confirmed_by_id is None and untouched.awareness_confirmed_at is None
    assert str(edited.awareness_at).startswith("2026-03-10 07:50:00")
    assert edited.awareness_confirmed_by_id == "u2"
    assert str(edited.awareness_confirmed_at).startswith("2026-03-11 10:00:00")
    assert rows["manual-set"].awareness_confirmed_by_id == "u1" and rows["manual-set"].received_at is None
    assert rows["manual-unset"].awareness_confirmed_by_id is None
    assert events == 1

    command.downgrade(cfg, "0015_submission_evidence")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM incidents")).scalar_one() == 4
    command.downgrade(cfg, "base")


def test_existing_reminders_stay_delivered_history_after_the_reliable_reminder_upgrade(app_env):
    """Migration 0017 on existing data: a reminder sent before it keeps its
    row and channels, has no message or deliveries, and never counts as open,
    so it neither escalates nor asks to be acknowledged."""
    import json

    from sqlalchemy import text

    from app.database import get_engine, get_session_factory
    from app.services import reminder_service

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0016_signed_webhooks")

    engine = get_engine()
    at = "2026-03-10 09:00:00+00:00"
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, source_system, facts, status)"
                " VALUES ('i1', :at, 'x', 'manual', '', '{}', 'new')"
            ),
            {"at": at},
        )
        conn.execute(
            text(
                "INSERT INTO deadline_reminders (id, created_at, incident_id, framework, milestone, kind,"
                " due_at, channels) VALUES ('r1', :at, 'i1', 'dora', 'Initial notification', 'due_soon',"
                " :at, :channels)"
            ),
            {"at": at, "channels": json.dumps(["webhook"])},
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT kind, channels, subject, acknowledged_at, resolved_at FROM deadline_reminders")
        ).one()
        assert conn.execute(text("SELECT count(*) FROM notification_deliveries")).scalar_one() == 0
    channels = (
        row.channels if isinstance(row.channels, list) else json.loads(row.channels)
    )  # Postgres parses JSON
    assert row.kind == "due_soon" and channels == ["webhook"]
    assert row.subject is None and row.acknowledged_at is None and row.resolved_at is None

    db = get_session_factory()()
    assert reminder_service._open_reminders(db) == []
    db.close()

    command.downgrade(cfg, "0016_signed_webhooks")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM deadline_reminders")).scalar_one() == 1
    command.downgrade(cfg, "base")


def test_format_2_audit_events_survive_the_format_3_upgrade(app_env):
    """Migration 0018 on existing data (brief item M1): format 2 events are
    not rewritten, keep no algorithm name and still verify; the next event is
    format 3 with its algorithm named, chained onto them."""
    from datetime import UTC, datetime

    from sqlalchemy import text

    from app.audit.hashing import GENESIS_HASH, compute_body_hash_v2, compute_link_hash_v2
    from app.audit.service import append_event, verify_full_trail
    from app.database import get_engine, get_session_factory

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0017_reliable_reminders")

    engine = get_engine()
    prev = GENESIS_HASH
    with engine.begin() as conn:
        for seq in (1, 2):
            created_at = datetime(2026, 12, 18, 9, seq, tzinfo=UTC)
            # Non-ASCII and a float: where format 2 and RFC 8785 write differently.
            payload = {"title": "Pöytäkirja €", "share": 56.0}
            salt = f"{seq:032x}"
            body_hash = compute_body_hash_v2(
                seq=seq,
                event_type="incident.updated",
                created_at=created_at,
                incident_id=None,
                actor_id=None,
                actor_label="system",
                summary=f"old {seq}",
                payload=payload,
                salt=salt,
            )
            digest = compute_link_hash_v2(prev_hash=prev, seq=seq, body_hash=body_hash)
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, seq, created_at, event_type, actor_label, summary, payload,"
                    " prev_hash, hash, hash_version, salt, body_hash) VALUES (:id, :seq, :at,"
                    " 'incident.updated', 'system', :summary, :payload, :prev, :hash, 2, :salt, :body)"
                ),
                {
                    "id": f"e{seq}",
                    "seq": seq,
                    "at": created_at.isoformat(" "),  # as text: sqlite3's datetime adapter is deprecated
                    "summary": f"old {seq}",
                    "payload": '{"title": "P\\u00f6yt\\u00e4kirja \\u20ac", "share": 56.0}',
                    "prev": prev,
                    "hash": digest,
                    "salt": salt,
                    "body": body_hash,
                },
            )
            prev = digest
        conn.execute(text("UPDATE audit_chain_head SET seq = 2, hash = :hash"), {"hash": prev})

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT hash_version, hash_alg, hash FROM audit_events ORDER BY seq")).all()
    assert [(r.hash_version, r.hash_alg) for r in rows] == [(2, None), (2, None)] and rows[-1].hash == prev

    db = get_session_factory()()
    try:
        assert verify_full_trail(db).ok
        new = append_event(
            db, event_type="incident.note", summary="after the upgrade", payload={"share": 56.0}
        )
        db.commit()
        # Event 3 is the transition record that starts format 4 (brief item H5).
        assert (new.seq, new.hash_version, new.hash_alg) == (4, 4, "sha-256")
        result = verify_full_trail(db)
        assert result.ok and result.events_checked == 4
    finally:
        db.close()

    command.downgrade(cfg, "0017_reliable_reminders")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == 4
    command.downgrade(cfg, "base")


def test_records_written_before_commitments_are_committed_once_at_the_first_start(app_env):
    """Migration 0019 on existing data (brief item H4): it changes no record;
    the first start commits every existing record in one event, later starts
    add nothing, and from then on a raw edit fails verification."""
    from fastapi.testclient import TestClient
    from sqlalchemy import select, text

    from app.audit.service import verify_full_trail
    from app.database import get_engine, get_session_factory
    from app.main import app
    from app.models import AuditEvent

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0018_audit_format_3")
    with get_engine().begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, title, description, source, source_system, facts, status,"
                " created_at) VALUES ('old-incident', 'Logged before H4', '', 'MANUAL', '',"
                " '{\"downtime_minutes\": 90}', 'NEW', '2026-12-01 09:00:00+00:00')"
            )
        )
    command.upgrade(cfg, "head")

    def commitments():
        with get_session_factory()() as db:
            return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == "records.committed")))

    assert commitments() == []
    for _ in range(2):
        with TestClient(app):
            pass
    [event] = commitments()
    assert event.incident_id == "old-incident"
    assert [r["type"] for r in event.payload["records"]] == ["incident"]
    with get_session_factory()() as db:
        assert verify_full_trail(db).ok
    with get_engine().begin() as conn:
        conn.execute(text("UPDATE incidents SET facts = '{}' WHERE id = 'old-incident'"))
    with get_session_factory()() as db:
        result = verify_full_trail(db)
    assert not result.ok and "incident old-incident: facts" in result.detail
    command.downgrade(cfg, "base")


def test_audit_content_starts_with_a_transition_on_existing_data(app_env):
    """Migration 0020 on existing data (brief item H5): it rewrites no event
    and no key. The first event afterwards is the transition record naming
    the last format 3 event; an incident key made before it gets a content
    key with the incident's first format 4 event; the whole trail verifies."""
    from datetime import UTC, datetime

    from fastapi.testclient import TestClient
    from sqlalchemy import select, text

    from app.audit.hashing import compute_body_hash_v3, compute_link_hash_v3
    from app.audit.service import append_event, verify_full_trail
    from app.database import get_engine, get_session_factory
    from app.main import app
    from app.models import AuditEvent, IncidentKey

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0019_record_commitments")
    fields = dict(
        seq=1,
        event_type="config.updated",
        created_at=datetime(2026, 12, 10, 9, 0, tzinfo=UTC),
        incident_id=None,
        actor_id=None,
        actor_label="system",
        summary="Settings changed before format 4",
        payload={"entity_name": "Demo Pankki"},
        salt="ab" * 16,
    )
    body = compute_body_hash_v3(**fields)
    digest = compute_link_hash_v3(prev_hash="0" * 64, seq=1, body_hash=body)
    with get_engine().begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, title, description, source, source_system, facts, status,"
                " created_at) VALUES ('old-incident', 'Logged before H5', '', 'MANUAL', '', '{}', 'NEW',"
                " '2026-12-01 09:00:00+00:00')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO incident_keys (incident_id, hash_key, created_at)"
                " VALUES ('old-incident', :key, '2026-12-01 09:00:00+00:00')"
            ),
            {"key": "cd" * 32},
        )
        conn.execute(
            text(
                "INSERT INTO audit_events (id, seq, event_type, created_at, incident_id, actor_id, actor_label,"
                " summary, payload, prev_hash, hash, hash_version, salt, body_hash, hash_alg)"
                " VALUES ('old-event', 1, :event_type, :created_at, NULL, NULL, 'system', :summary,"
                " :payload, :prev, :hash, 3, :salt, :body, 'sha-256')"
            ),
            {
                "event_type": fields["event_type"],
                "created_at": fields["created_at"].isoformat(" "),
                "summary": fields["summary"],
                "payload": '{"entity_name": "Demo Pankki"}',
                "prev": "0" * 64,
                "hash": digest,
                "salt": fields["salt"],
                "body": body,
            },
        )
        conn.execute(text("UPDATE audit_chain_head SET seq = 1, hash = :hash"), {"hash": digest})
    command.upgrade(cfg, "head")
    with get_engine().connect() as conn:
        assert conn.execute(text("SELECT hash_version, hash FROM audit_events")).all() == [(3, digest)]
        assert conn.execute(text("SELECT content_key FROM incident_keys")).scalar_one() is None

    with TestClient(app):  # commits the existing incident: the first new event
        pass
    with get_session_factory()() as db:
        append_event(
            db, event_type="incident.note", summary="A note on Logged before H5", incident_id="old-incident"
        )
        db.commit()
        events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.seq)))
        assert [(e.hash_version, e.event_type) for e in events] == [
            (3, "config.updated"),
            (4, "audit.transition"),
            (4, "records.committed"),
            (4, "incident.note"),
        ]
        assert events[1].payload["previous_hash"] == digest
        assert events[3].summary_text == "" and events[3].summary == "A note on Logged before H5"
        keys = db.get(IncidentKey, "old-incident")
        assert keys.hash_key == "cd" * 32 and len(keys.content_key) == 64
        assert verify_full_trail(db).ok
    command.downgrade(cfg, "base")
