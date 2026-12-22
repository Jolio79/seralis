"""Offline Alembic migration verification: upgrade head -> downgrade base -> upgrade head."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_alembic_upgrade_downgrade_roundtrip_offline(tmp_path: Path) -> None:
    db_file = tmp_path / "seralis_migration_test.sqlite"
    url = f"sqlite:///{db_file.as_posix()}"

    alembic_cfg = Config(str(REPO_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    alembic_cfg.set_main_option("sqlalchemy.url", url)

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(url)
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    expected = {
        "organizations",
        "projects",
        "artifacts",
        "audit_runs",
        "assets",
        "audit_findings",
        "crypto_findings",
        "audit_log",
    }
    assert expected.issubset(tables)

    artifact_cols = {col["name"] for col in insp.get_columns("artifacts")}
    assert "kek_version" in artifact_cols
    assert "purged_at" in artifact_cols

    log_cols = {col["name"] for col in insp.get_columns("audit_log")}
    assert {"prev_hash", "entry_hash", "sig_alg", "schema_version"}.issubset(log_cols)
    engine.dispose()

    command.downgrade(alembic_cfg, "base")

    engine2 = create_engine(url)
    tables_after_down = set(inspect(engine2).get_table_names())
    assert expected.isdisjoint(tables_after_down)
    engine2.dispose()

    command.upgrade(alembic_cfg, "head")
    engine3 = create_engine(url)
    assert expected.issubset(set(inspect(engine3).get_table_names()))
    engine3.dispose()
