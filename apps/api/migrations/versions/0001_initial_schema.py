"""Initial SENTINEL schema (repositories, scans, findings, git_exposures, settings).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-20
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "repositories",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("path", sa.String(length=1024), nullable=False),
        sa.Column("is_git_repo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.Column("last_scanned_at", sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("path"),
    )

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("repository_id", sa.String(length=32), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("started_at", sa.String(length=64), nullable=False),
        sa.Column("completed_at", sa.String(length=64), nullable=True),
        sa.Column("files_discovered", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("files_scanned", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("files_skipped_binary", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("files_skipped_size", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("files_skipped_excluded", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("findings_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("findings_by_severity_json", sa.Text(), nullable=False),
        sa.Column("errors_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("elapsed_seconds", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column("cancelled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scans_repository_id", "scans", ["repository_id"], unique=False)

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=32), nullable=False),
        sa.Column("repository_id", sa.String(length=32), nullable=False),
        sa.Column("finding_code", sa.String(length=32), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("redacted_value", sa.String(length=256), nullable=False),
        sa.Column("file_path", sa.String(length=1024), nullable=False),
        sa.Column("line_number", sa.Integer(), nullable=False),
        sa.Column("column_start", sa.Integer(), nullable=False),
        sa.Column("column_end", sa.Integer(), nullable=False),
        sa.Column("variable_name", sa.String(length=128), nullable=True),
        sa.Column("context_snippet", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("signals_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("first_seen_commit", sa.String(length=64), nullable=True),
        sa.Column("latest_seen_commit", sa.String(length=64), nullable=True),
        sa.Column("in_working_tree", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("suppressed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("suppression_reason", sa.Text(), nullable=True),
        sa.Column("reviewed_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_findings_finding_code", "findings", ["finding_code"], unique=False)
    op.create_index("ix_findings_fingerprint", "findings", ["fingerprint"], unique=False)
    op.create_index("ix_findings_repository_id", "findings", ["repository_id"], unique=False)
    op.create_index("ix_findings_rule_id", "findings", ["rule_id"], unique=False)
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"], unique=False)
    op.create_index("ix_findings_severity", "findings", ["severity"], unique=False)
    op.create_index("ix_findings_status", "findings", ["status"], unique=False)

    op.create_table(
        "git_exposures",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.String(length=32), nullable=False),
        sa.Column("repository_id", sa.String(length=32), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("first_seen_commit", sa.String(length=64), nullable=False),
        sa.Column("first_seen_date", sa.String(length=64), nullable=False),
        sa.Column("first_seen_author", sa.String(length=200), nullable=False),
        sa.Column("latest_seen_commit", sa.String(length=64), nullable=False),
        sa.Column("latest_seen_date", sa.String(length=64), nullable=False),
        sa.Column("affected_commits_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("affected_branches_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("file_paths_json", sa.Text(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("in_working_tree", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("was_deleted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reappeared", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("exposure_note", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_git_exposures_fingerprint", "git_exposures", ["fingerprint"], unique=False)
    op.create_index("ix_git_exposures_repository_id", "git_exposures", ["repository_id"], unique=False)
    op.create_index("ix_git_exposures_scan_id", "git_exposures", ["scan_id"], unique=False)

    op.create_table(
        "settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_json", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )


def downgrade() -> None:
    op.drop_table("settings")
    op.drop_index("ix_git_exposures_scan_id", table_name="git_exposures")
    op.drop_index("ix_git_exposures_repository_id", table_name="git_exposures")
    op.drop_index("ix_git_exposures_fingerprint", table_name="git_exposures")
    op.drop_table("git_exposures")
    op.drop_index("ix_findings_status", table_name="findings")
    op.drop_index("ix_findings_severity", table_name="findings")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_index("ix_findings_rule_id", table_name="findings")
    op.drop_index("ix_findings_repository_id", table_name="findings")
    op.drop_index("ix_findings_fingerprint", table_name="findings")
    op.drop_index("ix_findings_finding_code", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_scans_repository_id", table_name="scans")
    op.drop_table("scans")
    op.drop_table("repositories")
