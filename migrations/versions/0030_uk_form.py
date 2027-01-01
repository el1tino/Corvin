"""the official form of the FCA and the PRA

Revision ID: 0030_uk_form
Revises: 0029_uk_final_report
Create Date: 2027-01-01 04:00:00

What a person answers on the form (FCA SUP 15 Annex 15) about an incident,
and the firm's own details that it asks for besides those the DORA form
already has. Empty until someone fills them in.
"""

import sqlalchemy as sa
from alembic import op

revision = "0030_uk_form"
down_revision = "0029_uk_final_report"
branch_labels = None
depends_on = None

_TEXTS = {
    "uk_frn": 7,
    "uk_parent_frn": 7,
    "uk_contact_role": 200,
    "uk_contact_department": 200,
    "uk_second_contact_role": 200,
    "uk_second_contact_department": 200,
    "uk_regulator_contact": 200,
}
_FLAG = "uk_incident_reference_optional"


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("uk_form", sa.JSON(), nullable=True))
    with op.batch_alter_table("customer_config") as batch:
        for name, length in _TEXTS.items():
            batch.add_column(sa.Column(name, sa.String(length), nullable=False, server_default=""))
        batch.add_column(sa.Column(_FLAG, sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name in (*_TEXTS, _FLAG):
            batch.drop_column(name)
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("uk_form")
