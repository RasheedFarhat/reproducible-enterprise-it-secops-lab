"""Test database selection.

Tests default to in-memory SQLite so the suite runs offline with no services.
Setting ``LAB_TEST_DATABASE_URL`` to a PostgreSQL DSN runs the same tests against
PostgreSQL instead, which is what the ``postgres`` CI job does.  Claiming the
application is portable across both engines is only honest if both are actually
exercised.

Each call hands back an isolated database, since several tests assert exact row
counts and would otherwise see each other's rows on a shared PostgreSQL service.
"""

from __future__ import annotations

import atexit
import os
import re
from uuid import uuid4

from lab.db import Database


_created: list[tuple[str, str]] = []


def configured_url() -> str:
    return os.environ.get("LAB_TEST_DATABASE_URL", "sqlite:///:memory:").strip()


def is_postgres() -> bool:
    return configured_url().startswith(("postgres://", "postgresql://"))


def _ephemeral_postgres(admin_url: str) -> str:
    import psycopg

    name = f"lab_test_{uuid4().hex[:12]}"
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    _created.append((admin_url, name))
    return re.sub(r"/[^/?]*(\?|$)", f"/{name}\\1", admin_url, count=1)


@atexit.register
def _drop_created_databases() -> None:
    if not _created:
        return
    import psycopg

    for admin_url, name in _created:
        # Cleanup is best effort.  A database left behind is untidy but harmless,
        # and raising here would turn tidy-up noise into a failed test run.
        try:
            with psycopg.connect(admin_url, autocommit=True) as conn:
                conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        except psycopg.Error:
            continue
    _created.clear()


def test_database() -> Database:
    """Return a fresh, isolated Database for the configured engine."""
    url = configured_url()
    if is_postgres():
        url = _ephemeral_postgres(url)
    return Database(url)
