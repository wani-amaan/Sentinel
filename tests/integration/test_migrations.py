"""Integration tests ensuring Alembic migrations match SQLAlchemy models."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from sentinel_api.database import Base

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_alembic_upgrade_downgrade_matches_metadata(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("SENTINEL_DB_URL", db_url)

    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "apps" / "api" / "migrations"))

    command.upgrade(cfg, "head")

    engine = create_engine(db_url, future=True)
    inspector = inspect(engine)
    migrated_tables = set(inspector.get_table_names()) - {"alembic_version"}
    expected_tables = set(Base.metadata.tables.keys())
    assert migrated_tables == expected_tables

    for table_name, table_obj in Base.metadata.tables.items():
        migrated_cols = {col["name"] for col in inspector.get_columns(table_name)}
        expected_cols = {col.name for col in table_obj.columns}
        assert migrated_cols == expected_cols, f"Column mismatch in {table_name}"

        migrated_indexes = {idx["name"] for idx in inspector.get_indexes(table_name)}
        expected_indexes = {idx.name for idx in table_obj.indexes}
        assert migrated_indexes == expected_indexes, f"Index mismatch in {table_name}"

    engine.dispose()

    command.downgrade(cfg, "base")
    engine = create_engine(db_url, future=True)
    assert set(inspect(engine).get_table_names()) - {"alembic_version"} == set()
    engine.dispose()

    command.upgrade(cfg, "head")
    engine = create_engine(db_url, future=True)
    assert set(inspect(engine).get_table_names()) - {"alembic_version"} == expected_tables
    engine.dispose()
