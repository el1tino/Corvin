from __future__ import annotations

from collections.abc import Generator
from functools import lru_cache
from typing import cast

from sqlalchemy import CursorResult, Engine, Result, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


@lru_cache
def get_engine() -> Engine:
    """Lazily construct the SQLAlchemy engine.

    Deliberately not created at import time: importing app.models (e.g. to
    register mappers in a test that only needs SQLite) must not require the
    production Postgres driver to be installed or a database to be reachable.

    `hide_parameters` keeps the values of a failed statement, which can be
    incident content, out of the error text and so out of the server's log.
    """
    settings = get_settings()
    return create_engine(settings.database_url, pool_pre_ping=True, future=True, hide_parameters=True)


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), autoflush=False, autocommit=False, future=True)


def get_db() -> Generator[Session, None, None]:
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


def rows_changed(result: Result) -> int:
    """How many rows an UPDATE or DELETE changed. Session.execute is typed
    for any statement; for these two it returns a CursorResult."""
    return cast(CursorResult, result).rowcount
