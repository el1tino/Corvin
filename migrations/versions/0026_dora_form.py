"""the official DORA form: the entity's own details and each incident's answers

Revision ID: 0026_dora_form
Revises: 0025_rule_warnings
Create Date: 2026-12-23 09:00:00

`incidents.dora_form` holds what people answered on the form of Implementing
Regulation (EU) 2025/302, by field number. The new `customer_config` columns
hold the part that is the same for every incident. All start empty; reports
drafted before this stay as they are.
"""

import sqlalchemy as sa
from alembic import op

revision = "0026_dora_form"
down_revision = "0025_rule_warnings"
branch_labels = None
depends_on = None

SETTINGS = {
    "dora_lei": 20,
    "dora_form_entity_type": 100,
    "dora_contact_name": 200,
    "dora_contact_email": 200,
    "dora_contact_phone": 40,
    "dora_second_contact_name": 200,
    "dora_second_contact_email": 200,
    "dora_second_contact_phone": 40,
    "dora_parent_name": 200,
    "dora_parent_lei": 20,
}


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("dora_form", sa.JSON(), nullable=True))
    with op.batch_alter_table("customer_config") as batch:
        for name, length in SETTINGS.items():
            batch.add_column(sa.Column(name, sa.String(length), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name in reversed(SETTINGS):
            batch.drop_column(name)
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("dora_form")
