"""Command line entry point:  python -m intelligence.import_feed [--dry-run]

Reads the database address from INTEL_DATABASE_URL (deliberately not DATABASE_URL,
so the web app's production connection is never picked up by accident). Remote servers
also need INTEL_DATABASE_CA_FILE, the path of the server's CA certificate.
Prints counts only: no domains and no connection details, because CI logs can be public.
"""

import argparse
import json
import os
import sys

import psycopg

from .database import ConfigurationError, connect
from .download import fetch
from .providers import PROVIDERS
from .providers.base import FeedError
from .store import ProviderNotAllowed, run_import
from .suffixes import load_rules

# What a dry run cannot verify, because it lives in (or needs) the database.
NOT_CHECKED_BY_DRY_RUN = [
    "database connection and TLS certificate",
    "provider enabled and usage rights confirmed",
    "minimum entries configured in intel.providers (authoritative)",
    "share of entries removed compared with the stored list",
    "whether a newer snapshot has already been applied",
    "that the schema is installed and writable",
]


def dry_run(provider, load):
    """Everything that can be checked without a database."""
    try:
        data = load()
        parsed = provider.parse(data)
        if len(parsed.indicators) < provider.min_entries:
            raise FeedError("below_minimum_entries")
        _, _, rules = load_rules()
    except FeedError as exc:
        return {"status": "failed", "error_code": exc.code}
    return {
        "status": "dry_run_ok", "bytes": len(data), "received": parsed.received,
        "accepted": len(parsed.indicators), "rejected": parsed.rejected,
        "duplicates": parsed.duplicates, "minimum_entries_applied": provider.min_entries,
        "public_suffix_rules": len(rules),
        "not_checked_without_database": NOT_CHECKED_BY_DRY_RUN,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Import one threat feed")
    parser.add_argument("--provider", default="cert_pl", choices=sorted(PROVIDERS))
    parser.add_argument("--dry-run", action="store_true", help="download and validate only; no database")
    parser.add_argument("--allow-large-removal", action="store_true",
                        help="accept a snapshot that removes more than the usual share of entries")
    args = parser.parse_args(argv)
    provider = PROVIDERS[args.provider]

    def load():
        return fetch(provider.feed_url, provider.max_bytes)

    if args.dry_run:
        return report(dry_run(provider, load))

    dsn = os.environ.get("INTEL_DATABASE_URL", "")
    if not dsn:
        return report({"status": "failed", "error_code": "INTEL_DATABASE_URL_not_set"})
    try:
        with connect(dsn) as conn:
            summary = run_import(
                conn, provider, load,
                triggered_by=os.environ.get("GITHUB_ACTOR", "manual"),
                allow_large_removal=args.allow_large_removal,
            )
    except ConfigurationError as exc:
        summary = {"status": "failed", "error_code": str(exc)}
    except ProviderNotAllowed:
        summary = {"status": "failed", "error_code": "provider_disabled_or_rights_unconfirmed"}
    except psycopg.Error as exc:
        summary = {"status": "failed", "error_code": f"database_{type(exc).__name__}"}
    return report(summary)


def report(summary):
    print(json.dumps(summary, indent=2))
    return 0 if summary["status"] in ("succeeded", "unchanged", "dry_run_ok") else 1


if __name__ == "__main__":
    sys.exit(main())
