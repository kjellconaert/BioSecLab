"""Programmatic Alembic migration helper."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy.engine import make_url

_PACKAGE_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = Path(__file__).resolve().parents[4]
_BUNDLED_DIR = _PACKAGE_DIR / "_bundled"


def migration_paths() -> tuple[Path, Path]:
    """Locate Alembic configuration and migration scripts.

    A source checkout uses the repository root. An installed wheel uses the
    bundled copies inside the package, so migrations work without the source
    tree.
    """
    for root in (_REPO_ROOT, _BUNDLED_DIR):
        ini = root / "alembic.ini"
        migrations_dir = root / "migrations"
        if ini.is_file() and migrations_dir.is_dir():
            return ini, migrations_dir
    raise RuntimeError(
        "Alembic configuration or migration scripts are missing from this installation."
    )


ALEMBIC_INI, MIGRATIONS_DIR = migration_paths()


def run_migrations(database_url: str) -> None:
    url = make_url(database_url)
    if url.get_backend_name() == "sqlite" and url.database and url.database != ":memory:":
        Path(url.database).expanduser().resolve().parent.mkdir(
            parents=True, exist_ok=True, mode=0o700
        )
    ini_path, migrations_dir = migration_paths()
    config = Config(str(ini_path))
    config.set_main_option("script_location", str(migrations_dir))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    config.attributes["database_url"] = database_url
    command.upgrade(config, "head")
