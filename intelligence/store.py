"""Apply one provider snapshot to the database, all or nothing.

The import run row is committed first so that failures stay on record. Every change
to intelligence data then happens in a single transaction: if anything fails, the
previous valid dataset is left exactly as it was.
"""

import hashlib

from .providers.base import FeedError
from .suffixes import sync_public_suffixes

REMOVAL_FLOOR = 25  # removals up to this many never trigger the mass-removal guard

# Codes that mean "the provider's data was refused", as opposed to a technical failure.
REJECTION_CODES = {
    "empty_body", "too_many_lines", "not_utf8", "unexpected_content", "too_many_invalid_lines",
    "no_valid_entries", "below_minimum_entries", "removal_threshold", "too_large", "unverifiable_length",
    "superseded_snapshot", "provider_not_allowed",
}


class ProviderNotAllowed(Exception):
    pass


def run_import(conn, provider, load, *, triggered_by, allow_large_removal=False):
    """`load` is a zero-argument callable returning the feed bytes. Returns a summary dict.

    `conn` must be a psycopg connection in autocommit mode.
    """
    if not conn.autocommit:
        raise ValueError("run_import needs an autocommit connection")
    row = conn.execute(
        "SELECT id, enabled, commercial_use_confirmed FROM intel.providers WHERE slug = %s",
        (provider.slug,),
    ).fetchone()
    if not row or not row[1] or not row[2]:
        raise ProviderNotAllowed(provider.slug)
    provider_id = row[0]

    # Close off runs that died without reporting (kept outside the data transaction).
    conn.execute(
        "UPDATE intel.import_runs SET status = 'failed', error_code = 'interrupted', finished_at = now() "
        "WHERE provider_id = %s AND status = 'running' AND started_at < now() - interval '1 hour'",
        (provider_id,),
    )
    run_id = conn.execute(
        "INSERT INTO intel.import_runs (provider_id, triggered_by) VALUES (%s, %s) RETURNING id",
        (provider_id, triggered_by[:100]),
    ).fetchone()[0]

    summary = {"provider": provider.slug, "run_id": run_id}
    try:
        sync_public_suffixes(conn)
        # Taken from the database clock, before downloading: orders competing snapshots.
        fetched_at = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        data = load()
        digest = hashlib.sha256(data).hexdigest()
        summary.update(bytes=len(data), content_sha256=digest)
        parsed = provider.parse(data)
        summary.update(
            received=parsed.received, accepted=len(parsed.indicators),
            rejected=parsed.rejected, duplicates=parsed.duplicates,
        )
        with conn.transaction():
            summary.update(_apply(conn, provider_id, run_id, parsed, digest, fetched_at, allow_large_removal))
            _finish(conn, run_id, summary)
    except FeedError as exc:
        summary.update(status="rejected" if exc.code in REJECTION_CODES else "failed", error_code=exc.code)
        _finish(conn, run_id, summary)
    except Exception as exc:
        # Only the exception class is kept: driver messages can quote data or host names.
        summary.update(status="failed", error_code=type(exc).__name__)
        _finish(conn, run_id, summary)
    except BaseException:
        summary.update(status="failed", error_code="interrupted")
        _finish(conn, run_id, summary)
        raise
    return summary


def _finish(conn, run_id, summary):
    columns = ("status", "content_sha256", "bytes", "received", "accepted", "rejected",
               "duplicates", "added", "removed", "relisted", "error_code")
    values = [summary.get(column) for column in columns]
    assignments = ", ".join(f"{column} = %s" for column in columns)  # fixed names, not input
    conn.execute(
        f"UPDATE intel.import_runs SET {assignments}, finished_at = clock_timestamp() WHERE id = %s",
        (*values, run_id),
    )


def _apply(conn, provider_id, run_id, parsed, digest, fetched_at, allow_large_removal):
    cur = conn.cursor()
    cur.execute("SET LOCAL statement_timeout = '10min'")
    cur.execute("SELECT pg_try_advisory_xact_lock(hashtext('intel.import'), %s)", (provider_id,))
    if not cur.fetchone()[0]:
        raise FeedError("another_import_running")
    cur.execute(
        "SELECT enabled, commercial_use_confirmed, min_entries, max_removal_ratio, "
        "last_success_at, last_content_sha256 FROM intel.providers WHERE id = %s FOR NO KEY UPDATE",
        (provider_id,),
    )
    enabled, rights, minimum, max_ratio, previous_success, previous_digest = cur.fetchone()

    # Checked again under the row lock: either could have changed during the download.
    if not (enabled and rights):
        raise FeedError("provider_not_allowed")
    if previous_success is not None and previous_success >= fetched_at:
        raise FeedError("superseded_snapshot")
    if len(parsed.indicators) < minimum:
        raise FeedError("below_minimum_entries")

    if digest == previous_digest:
        # Same bytes as last time: confirming the snapshot is one row, not one per entry.
        cur.execute("UPDATE intel.providers SET last_success_at = %s WHERE id = %s", (fetched_at, provider_id))
        return {"status": "unchanged", "added": 0, "removed": 0, "relisted": 0}

    cur.execute(
        "CREATE TEMP TABLE incoming (hostname text NOT NULL, unicode_hostname text, url_key text, url text, "
        "url_sha256 bytea, category text, classification text, match_scope text) ON COMMIT DROP"
    )
    with cur.copy("COPY incoming FROM STDIN") as copy:
        for item in parsed.indicators:
            url_hash = hashlib.sha256(item.url_key.encode()).digest() if item.url_key else None
            copy.write_row((item.hostname, item.unicode_hostname, item.url_key, item.url, url_hash,
                            item.category, item.classification, item.match_scope))
    cur.execute("ANALYZE incoming")

    cur.execute(
        "INSERT INTO intel.hosts (hostname, unicode_hostname) "
        "SELECT DISTINCT ON (hostname) hostname, unicode_hostname FROM incoming ORDER BY hostname "
        "ON CONFLICT (hostname) DO NOTHING"
    )
    cur.execute(
        "INSERT INTO intel.urls (host_id, url_key, url, url_sha256) "
        "SELECT DISTINCT ON (i.url_sha256) h.id, i.url_key, i.url, i.url_sha256 "
        "FROM incoming i JOIN intel.hosts h USING (hostname) WHERE i.url_key IS NOT NULL "
        "ORDER BY i.url_sha256 ON CONFLICT (url_sha256) DO NOTHING"
    )
    cur.execute(
        "CREATE TEMP TABLE resolved ON COMMIT DROP AS "
        "SELECT CASE WHEN i.url_key IS NULL THEN h.id END AS host_id, u.id AS url_id, "
        "       i.category, i.classification, i.match_scope "
        "FROM incoming i JOIN intel.hosts h USING (hostname) "
        "LEFT JOIN intel.urls u ON u.url_sha256 = i.url_sha256"
    )
    cur.execute("ANALYZE resolved")

    missing = (
        "e.provider_id = %s AND e.removed_at IS NULL "
        "AND NOT EXISTS (SELECT 1 FROM resolved r WHERE r.host_id = e.host_id) "
        "AND NOT EXISTS (SELECT 1 FROM resolved r WHERE r.url_id = e.url_id)"
    )
    cur.execute("SELECT count(*) FROM intel.evidence WHERE provider_id = %s AND removed_at IS NULL", (provider_id,))
    active = cur.fetchone()[0]
    cur.execute(f"SELECT count(*) FROM intel.evidence e WHERE {missing}", (provider_id,))
    to_remove = cur.fetchone()[0]
    if not allow_large_removal and to_remove > max(REMOVAL_FLOOR, active * float(max_ratio)):
        raise FeedError("removal_threshold")

    cur.execute(
        "WITH gone AS ("
        "  UPDATE intel.evidence e SET removed_at = now(), removed_run_id = %s, "
        "         last_seen_at = coalesce(%s, e.first_seen_at) "
        f"  WHERE {missing} RETURNING e.id) "
        "INSERT INTO intel.evidence_events (evidence_id, run_id, event) SELECT id, %s, 'removed' FROM gone",
        (run_id, previous_success, provider_id, run_id),
    )
    removed = cur.rowcount

    relisted = 0
    for key in ("host_id", "url_id"):  # fixed column names, not input
        cur.execute(
            "WITH back AS ("
            "  UPDATE intel.evidence e SET removed_at = NULL, removed_run_id = NULL, last_seen_at = NULL, listed_at = now() "
            f"  FROM resolved r WHERE e.provider_id = %s AND e.{key} = r.{key} AND e.removed_at IS NOT NULL "
            "  RETURNING e.id) "
            "INSERT INTO intel.evidence_events (evidence_id, run_id, event) SELECT id, %s, 'relisted' FROM back",
            (provider_id, run_id),
        )
        relisted += cur.rowcount
        cur.execute(
            "UPDATE intel.evidence e SET category = r.category, classification = r.classification, "
            f"match_scope = r.match_scope, listed_at = now() FROM resolved r WHERE e.provider_id = %s AND e.{key} = r.{key} "
            "AND (e.category, e.classification, e.match_scope) "
            "IS DISTINCT FROM (r.category, r.classification, r.match_scope)",
            (provider_id,),
        )

    cur.execute(
        "INSERT INTO intel.evidence (provider_id, host_id, url_id, category, classification, match_scope, first_run_id) "
        "SELECT %s, host_id, url_id, category, classification, match_scope, %s FROM resolved "
        "ON CONFLICT DO NOTHING",
        (provider_id, run_id),
    )
    added = cur.rowcount

    cur.execute(
        "UPDATE intel.providers SET last_success_at = %s, last_content_sha256 = %s WHERE id = %s",
        (fetched_at, digest, provider_id),
    )
    # Fresh statistics so lookups use good query plans straight after a large load.
    cur.execute("ANALYZE intel.hosts, intel.urls, intel.evidence")
    return {"status": "succeeded", "added": added, "removed": removed, "relisted": relisted}
