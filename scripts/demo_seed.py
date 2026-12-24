"""Idempotent demo seed: creates the three role accounts and a plausible
customer configuration for a fictional Finnish bank (a credit institution
under DORA and GDPR, the owner's demo case), so a fresh `docker compose up`
has something to log into immediately. The authority names are real; the
contact addresses use the reserved .example domain, so nothing can be sent
to a real mailbox.

Safe to run repeatedly (e.g. on every container start); it only inserts
rows that don't already exist.

Refuses to run when APP_ENV=production: the demo password is published in
the README, so seeding it into a real deployment would hand out a known
admin login.

Usage: python -m scripts.demo_seed
"""

from __future__ import annotations

import sys

from app.auth.security import hash_password
from app.config import get_settings
from app.database import Base, get_engine, get_session_factory
from app.models import CustomerConfig, Role, User
from app.models.customer_config import SINGLETON_ID

DEMO_USERS = [
    ("analyst@corvin.demo", "Alice Analyst", Role.ANALYST),
    ("compliance@corvin.demo", "Cara Compliance", Role.COMPLIANCE),
    ("admin@corvin.demo", "Adil Admin", Role.ADMIN),
]
DEMO_PASSWORD = "CorvinDemo!2026"


class DemoSeedRefused(RuntimeError):
    """Raised when the demo seed is asked to run in production."""


def main() -> None:
    if get_settings().is_production:
        raise DemoSeedRefused(
            "Refusing to seed demo accounts with APP_ENV=production: their password is public. "
            "Create real users instead."
        )
    Base.metadata.create_all(get_engine())
    db = get_session_factory()()
    try:
        for email, full_name, role in DEMO_USERS:
            existing = db.query(User).filter(User.email == email).one_or_none()
            if existing is None:
                db.add(
                    User(
                        email=email,
                        full_name=full_name,
                        role=role,
                        hashed_password=hash_password(DEMO_PASSWORD),
                    )
                )
                print(f"Created demo user: {email} / {DEMO_PASSWORD} ({role.value})")

        config = db.get(CustomerConfig, SINGLETON_ID)
        if config is None:
            config = CustomerConfig(
                id=SINGLETON_ID,
                entity_name="Korppi Bank Oyj",
                member_state="FI",
                default_timezone="Europe/Helsinki",
                # A bank is a DORA financial entity: DORA replaces NIS2
                # incident reporting (NIS2 Article 4(1)), so NIS2 is not selected.
                entity_type="credit_institution",
                regimes=["dora", "gdpr"],
                dora_authority_name="Finanssivalvonta (FIN-FSA)",
                dora_authority_contact="ict-incidents@fin-fsa.example",
                # Made up: the code passes the LEI check but belongs to nobody.
                dora_lei="0000DEMO00KORPPI0032",
                dora_contact_name="Cara Compliance",
                dora_contact_email="compliance@corvin.demo",
                dora_contact_phone="+358 9 000 0000",
                dora_second_contact_name="Korppi Bank incident desk",
                dora_second_contact_email="incidents@korppi.example",
                dora_second_contact_phone="+358 9 000 0001",
                nis2_csirt_or_authority_name="Kyberturvallisuuskeskus (NCSC-FI, Traficom)",
                nis2_csirt_or_authority_contact="cert@ncsc-fi.example",
                gdpr_supervisory_authority_name="Tietosuojavaltuutetun toimisto (Data Protection Ombudsman)",
                gdpr_supervisory_authority_contact="breaches@tietosuoja.example",
                gdpr_dpo_contact="Korppi Bank data protection officer, dpo@korppi.example",
            )
            db.add(config)
            print("Created demo customer configuration for Korppi Bank Oyj (FI).")

        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except DemoSeedRefused as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
