from __future__ import annotations

import enum

from sqlalchemy import Boolean, Enum, Integer, String, false
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .base import Timestamped, UUIDPk


class Role(enum.StrEnum):
    ANALYST = "analyst"  # SOC analyst / security lead: confirms incidents
    COMPLIANCE = "compliance"  # GRC lead / DPO: owns regulatory filings
    ADMIN = "admin"  # tunes rules, manages users and customer config


class User(Base, UUIDPk, Timestamped):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[Role] = mapped_column(Enum(Role, native_enum=False, length=20), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Every token carries the version it was issued with. Bumping it (logout,
    # password change, role change, deactivation) ends all of the user's
    # sessions at once, without a token blocklist.
    session_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    # Set when an admin chose the password (a new account or a reset): the
    # user must replace it before doing anything else, so a password the
    # admin knows never stays in use.
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )

    def display_label(self) -> str:
        return f"{self.full_name} ({self.role.value})"
