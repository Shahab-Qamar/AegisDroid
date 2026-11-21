"""Preserve distinct finding occurrences without rewriting historical identities."""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("findings", sa.Column("finding_key", sa.TEXT(), nullable=True))
    op.drop_index("uniq_findings_key", table_name="findings")
    op.execute("CREATE UNIQUE INDEX uniq_findings_key ON findings("
               "scan_id, IFNULL(rule_id, ''), IFNULL(file_path, ''), IFNULL(line_number, 0), "
               "IFNULL(title, ''), IFNULL(finding_key, ''), IFNULL(snippet, ''))")


def downgrade():
    raise RuntimeError("Occurrence-preserving schema requires a reviewed data migration before downgrade")
