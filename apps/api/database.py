"""SQLAlchemy 2.x database models and local SQLite session management.

Privacy note: No table stores raw credential values. Findings persist only
redacted previews, redacted context snippets, and keyed HMAC fingerprints.
"""

from pathlib import Path
from typing import Optional

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Base(DeclarativeBase):
    """Declarative base for all SENTINEL database entities."""


class RepositoryRow(Base):
    __tablename__ = "repositories"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), unique=True, nullable=False)
    is_git_repo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_scanned_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class ScanRow(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[str] = mapped_column(String(64), nullable=False)
    completed_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    files_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_skipped_binary: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_skipped_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_skipped_excluded: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_by_severity_json: Mapped[str] = mapped_column(Text, nullable=False)
    errors_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    elapsed_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    cancelled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repository_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    redacted_value: Mapped[str] = mapped_column(String(256), nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    column_start: Mapped[int] = mapped_column(Integer, nullable=False)
    column_end: Mapped[int] = mapped_column(Integer, nullable=False)
    variable_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    context_snippet: Mapped[str] = mapped_column(Text, nullable=False, default="")
    signals_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen_commit: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    latest_seen_commit: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    in_working_tree: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suppression_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class GitExposureRow(Base):
    __tablename__ = "git_exposures"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repository_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    first_seen_commit: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_date: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_author: Mapped[str] = mapped_column(String(200), nullable=False)
    latest_seen_commit: Mapped[str] = mapped_column(String(64), nullable=False)
    latest_seen_date: Mapped[str] = mapped_column(String(64), nullable=False)
    affected_commits_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    affected_branches_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    file_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    in_working_tree: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    was_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reappeared: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    exposure_note: Mapped[str] = mapped_column(Text, nullable=False)


class SettingRow(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


def build_session_factory(db_path: Path) -> tuple[object, sessionmaker[Session]]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_conn, _conn_record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return engine, factory
