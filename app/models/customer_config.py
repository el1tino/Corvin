from __future__ import annotations

from sqlalchemy import JSON, Boolean, String, false
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base

SINGLETON_ID = "default"


class CustomerConfig(Base):
    """Single-tenant configuration.

    The MVP is explicitly single-tenant (see build spec's out-of-scope
    list), so this is a one-row table rather than a per-customer table --
    multi-tenancy is a Stage 3 concern with its own migration.
    """

    __tablename__ = "customer_config"

    id: Mapped[str] = mapped_column(String(20), primary_key=True, default=SINGLETON_ID)

    entity_name: Mapped[str] = mapped_column(String(200), default="")
    member_state: Mapped[str] = mapped_column(String(2), default="")
    default_timezone: Mapped[str] = mapped_column(String(64), default="Europe/Brussels")

    dora_authority_name: Mapped[str] = mapped_column(String(200), default="")
    dora_authority_contact: Mapped[str] = mapped_column(String(200), default="")

    # The entity's own part of the official DORA form (fields 1.3 to 1.14 of
    # Implementing Regulation 2025/302, Annex I; app/drafting/dora_form.py).
    # The UK form takes the LEI, the contacts and the parent's name from here too.
    dora_lei: Mapped[str] = mapped_column(String(20), default="", server_default="")
    # Empty where the entity type below says it already.
    dora_form_entity_type: Mapped[str] = mapped_column(String(100), default="", server_default="")
    dora_contact_name: Mapped[str] = mapped_column(String(200), default="", server_default="")
    dora_contact_email: Mapped[str] = mapped_column(String(200), default="", server_default="")
    dora_contact_phone: Mapped[str] = mapped_column(String(40), default="", server_default="")
    dora_second_contact_name: Mapped[str] = mapped_column(String(200), default="", server_default="")
    dora_second_contact_email: Mapped[str] = mapped_column(String(200), default="", server_default="")
    dora_second_contact_phone: Mapped[str] = mapped_column(String(40), default="", server_default="")
    dora_parent_name: Mapped[str] = mapped_column(String(200), default="", server_default="")
    dora_parent_lei: Mapped[str] = mapped_column(String(20), default="", server_default="")

    nis2_csirt_or_authority_name: Mapped[str] = mapped_column(String(200), default="")
    nis2_csirt_or_authority_contact: Mapped[str] = mapped_column(String(200), default="")

    gdpr_supervisory_authority_name: Mapped[str] = mapped_column(String(200), default="")
    gdpr_supervisory_authority_contact: Mapped[str] = mapped_column(String(200), default="")
    # Who can be asked about a breach: on the notification (Article 33(3)(b))
    # and on the notice to the people affected (Article 34(2)).
    gdpr_dpo_contact: Mapped[str] = mapped_column(String(200), default="", server_default="")

    # Which incident-reporting regimes apply (app/services/applicability_service.py).
    # Empty entity_type or regimes means "not set": every framework is
    # evaluated and each run carries a warning. nis2_override_reason, when
    # set, has NIS2 evaluated for a DORA financial entity anyway.
    entity_type: Mapped[str] = mapped_column(String(40), default="", server_default="")
    regimes: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    nis2_override_reason: Mapped[str] = mapped_column(String(500), default="", server_default="")
    # The member state has identified this financial entity as an essential
    # or important entity under NIS2 Article 3, which takes away the weekend
    # and holiday relief for initial and intermediate DORA reports
    # (Delegated Regulation 2025/301 Article 5(5)).
    nis2_identified_entity: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # A trust service provider: 24 hours for the NIS2 incident notification
    # when those services are affected (Article 23(4), last subparagraph).
    nis2_trust_services: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    # A microenterprise, or an entity under the simplified ICT risk framework
    # (DORA Article 16(1)): Delegated Regulation 2024/1772 Article 8(2) then
    # asks for no monthly check for repeat incidents.
    repeats_exempt: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    # UK firms only (app/laws.py).
    uk_payment_services: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    uk_financial_stability: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    uk_regulator_contact: Mapped[str] = mapped_column(String(200), default="", server_default="")
    # What the UK form asks besides the above (app/drafting/uk_form.py).
    uk_frn: Mapped[str] = mapped_column(String(7), default="", server_default="")
    uk_parent_frn: Mapped[str] = mapped_column(String(7), default="", server_default="")
    uk_contact_role: Mapped[str] = mapped_column(String(200), default="", server_default="")
    uk_contact_department: Mapped[str] = mapped_column(String(200), default="", server_default="")
    uk_second_contact_role: Mapped[str] = mapped_column(String(200), default="", server_default="")
    uk_second_contact_department: Mapped[str] = mapped_column(String(200), default="", server_default="")

    # Singapore firms only: the code MAS gave the firm for its reporting
    # portal, and whom to phone there in office hours. MAS's form takes the
    # contacts, with their roles and departments, from the fields above.
    sg_fi_code: Mapped[str] = mapped_column(String(40), default="", server_default="")
    sg_review_officer: Mapped[str] = mapped_column(String(200), default="", server_default="")

    # Whether the authority may leave a report without a reference or receipt
    # (brief item H1). Off: a submission recorded without one is unverified.
    # On: it is verified when recorded within a few minutes of the time given.
    dora_reference_optional: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    nis2_reference_optional: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    gdpr_reference_optional: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    uk_incident_reference_optional: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )
    mas_incident_reference_optional: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )
    pdpa_reference_optional: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    # How long each kind of record is kept, in days (brief item H5, owner
    # answer 15): {"incidents": 3650, "webhook_payloads": 90}. A missing or
    # null entry is not set. Records past their period are listed on the
    # Audit page for a person to erase; nothing is erased automatically.
    retention_days: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")

    # Warnings a person posted about Corvin's rules, at most one per regime
    # (app/services/rules_service.py): {"gdpr": {"text": "...", "posted_by":
    # "...", "posted_at": "..."}}. Earlier ones are in the audit trail.
    rule_warnings: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
