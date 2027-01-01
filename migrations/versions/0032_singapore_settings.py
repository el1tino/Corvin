"""what MAS asks a Singapore firm about itself

Revision ID: 0032_singapore_settings
Revises: 0031_post_incident_review
Create Date: 2027-01-01 17:00:00

The code MAS gave the firm for its reporting portal, whom to phone at MAS in
office hours, and whether MAS and the PDPC may leave a report without a
reference.
"""

import sqlalchemy as sa
from alembic import op

revision = "0032_singapore_settings"
down_revision = "0031_post_incident_review"
branch_labels = None
depends_on = None

TEXTS = {"sg_fi_code": 40, "sg_review_officer": 200}
FLAGS = ("mas_incident_reference_optional", "pdpa_reference_optional")


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name, length in TEXTS.items():
            batch.add_column(sa.Column(name, sa.String(length), nullable=False, server_default=""))
        for name in FLAGS:
            batch.add_column(sa.Column(name, sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name in (*FLAGS, *TEXTS):
            batch.drop_column(name)
