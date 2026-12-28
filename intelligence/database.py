"""Database connections. Anything that is not this machine must present a verified certificate."""

import os

import psycopg
from psycopg.conninfo import conninfo_to_dict

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class ConfigurationError(Exception):
    """str(exc) is a short code that is safe to log."""


def _all_loopback(value):
    return all(part in _LOOPBACK or part.startswith("/") for part in value.split(","))


def is_local(dsn, env=os.environ):
    """True only if every address libpq could use is this machine."""
    info = conninfo_to_dict(dsn)
    if info.get("service") or env.get("PGSERVICE"):
        return False  # a service file can point anywhere
    for value in (info.get("host") or env.get("PGHOST"), info.get("hostaddr") or env.get("PGHOSTADDR")):
        if value and not _all_loopback(value):
            return False
    return True


def connect_options(dsn, env=os.environ):
    options = {"autocommit": True, "connect_timeout": 15, "prepare_threshold": None}
    if is_local(dsn, env):
        return options
    ca_file = env.get("INTEL_DATABASE_CA_FILE", "")
    try:
        with open(ca_file, encoding="ascii") as handle:
            has_certificate = "-----BEGIN CERTIFICATE-----" in handle.read()
    except (OSError, UnicodeError):
        has_certificate = False
    if not has_certificate:
        raise ConfigurationError("database_ca_certificate_not_configured")
    # These override anything weaker in the connection string. GSS encryption is
    # disabled because libpq would use it in place of TLS certificate checks.
    options.update(sslmode="verify-full", sslrootcert=ca_file, gssencmode="disable")
    return options


def connect(dsn, env=os.environ):
    return psycopg.connect(dsn, **connect_options(dsn, env))
