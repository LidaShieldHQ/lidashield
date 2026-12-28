"""Database tests create their own throwaway database and never touch any other."""

import os
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

MIGRATION = ROOT / "migrations" / "001_intelligence_core.sql"
PREFIX = "lida_intel_disposable_"
ROLES = ("anon", "authenticated", "intel_probe")


@pytest.fixture(scope="session")
def test_dsn():
    """TEST_DATABASE_URL names a LOCAL server (role needs CREATEDB and CREATEROLE)."""
    admin = os.environ.get("TEST_DATABASE_URL")
    if not admin:
        pytest.skip("TEST_DATABASE_URL not set")
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from intelligence.database import is_local

    if not is_local(admin):
        pytest.fail("Refusing to run database tests against a non-local server")
    name = sql.Identifier(PREFIX + uuid.uuid4().hex[:12])
    created = []
    with psycopg.connect(admin, autocommit=True) as server:
        for role in ROLES:
            if not server.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
                server.execute(sql.SQL("CREATE ROLE {}").format(sql.Identifier(role)))
                created.append(role)
        server.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8'").format(name))
    try:
        yield make_conninfo(admin, dbname=name.as_string(None).strip('"'))
    finally:
        with psycopg.connect(admin, autocommit=True) as server:
            server.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(name))
            for role in created:  # only the ones this run made
                server.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


@pytest.fixture
def open_conn(test_dsn):
    """Opens further connections to the disposable database."""
    import psycopg

    opened = []

    def opener():
        connection = psycopg.connect(test_dsn, autocommit=True)
        opened.append(connection)
        current = connection.execute("SELECT current_database()").fetchone()[0]
        assert current.startswith(PREFIX), "not a disposable database"
        return connection

    yield opener
    for connection in opened:
        connection.close()


@pytest.fixture
def conn(open_conn):
    """A freshly migrated schema with the suffix list loaded."""
    from intelligence.suffixes import sync_public_suffixes

    connection = open_conn()
    connection.execute("DROP SCHEMA IF EXISTS intel CASCADE")
    connection.execute(MIGRATION.read_text())
    sync_public_suffixes(connection)
    connection.execute("UPDATE intel.providers SET min_entries = 1 WHERE slug = 'cert_pl'")
    return connection
