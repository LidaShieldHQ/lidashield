"""TLS enforcement, the test-database guard and the dry run. No database or network."""

import pytest

from intelligence import import_feed
from intelligence.database import ConfigurationError, connect_options, is_local
from intelligence.providers import cert_pl
from intelligence.providers.base import FeedError

REMOTE = "postgresql://user:secret@db.example.test:5432/postgres"


def certificate(tmp_path):
    path = tmp_path / "ca.crt"
    path.write_text("-----BEGIN CERTIFICATE-----\nfictional\n-----END CERTIFICATE-----\n")
    return str(path)


@pytest.mark.parametrize("dsn", [
    REMOTE, REMOTE + "?sslmode=disable", REMOTE + "?sslmode=require&sslrootcert=system",
    "host=localhost,db.example.test", "host=localhost hostaddr=203.0.113.5", "service=anything",
])
def test_remote_connections_are_always_verify_full(tmp_path, dsn):
    ca_file = certificate(tmp_path)
    options = connect_options(dsn, {"INTEL_DATABASE_CA_FILE": ca_file})
    assert options["sslmode"] == "verify-full"
    assert options["sslrootcert"] == ca_file
    assert options["gssencmode"] == "disable"


@pytest.mark.parametrize("contents", [None, "", "\n", "not a certificate"])
def test_remote_connection_without_a_ca_certificate_is_refused(tmp_path, contents):
    env = {}
    if contents is not None:
        (tmp_path / "ca.crt").write_text(contents)
        env["INTEL_DATABASE_CA_FILE"] = str(tmp_path / "ca.crt")
    with pytest.raises(ConfigurationError):
        connect_options(REMOTE, env)


@pytest.mark.parametrize("dsn, env, expected", [
    ("postgresql://u@localhost:5432/db", {}, True),
    ("postgresql://u@127.0.0.1/db", {}, True),
    ("host=/var/run/postgresql", {}, True),
    ("dbname=x", {}, True),
    ("dbname=x", {"PGHOST": "db.example.test"}, False),
    ("host=localhost", {"PGHOSTADDR": "203.0.113.5"}, False),
    ("host=localhost", {"PGSERVICE": "prod"}, False),
    (REMOTE, {}, False),
])
def test_locality_detection(dsn, env, expected):
    assert is_local(dsn, env) is expected


def names(count):
    return "".join(f"d{n}.example\n" for n in range(count)).encode()


def test_dry_run_applies_the_parser_and_minimum_entry_rules():
    minimum = cert_pl.PROVIDER.min_entries
    short = import_feed.dry_run(cert_pl.PROVIDER, lambda: names(minimum - 1))
    assert short == {"status": "failed", "error_code": "below_minimum_entries"}
    assert import_feed.dry_run(cert_pl.PROVIDER, lambda: b"<html>")["error_code"] == "unexpected_content"
    good = import_feed.dry_run(cert_pl.PROVIDER, lambda: names(minimum))
    assert good["status"] == "dry_run_ok" and good["public_suffix_rules"] > 8000
    assert "provider enabled and usage rights confirmed" in good["not_checked_without_database"]


def test_dry_run_reports_download_failures():
    def down():
        raise FeedError("provider_unreachable")

    assert import_feed.dry_run(cert_pl.PROVIDER, down)["error_code"] == "provider_unreachable"


def test_command_line_refuses_a_remote_database_without_a_certificate(monkeypatch, capsys):
    monkeypatch.setenv("INTEL_DATABASE_URL", REMOTE)
    monkeypatch.delenv("INTEL_DATABASE_CA_FILE", raising=False)
    assert import_feed.main([]) == 1
    output = capsys.readouterr().out
    assert "database_ca_certificate_not_configured" in output and "secret" not in output
