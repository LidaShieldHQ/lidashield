"""Read side of the intelligence database, for future engines and the Flask app."""

from .normalize import InvalidIndicator, normalize_hostname, normalize_url, url_host


def _parse(text):
    try:
        return normalize_hostname(text), None
    except InvalidIndicator:
        pass
    try:
        host, url_key, _ = normalize_url(text)
    except InvalidIndicator as exc:
        if str(exc) != "url_too_long":
            raise
        return url_host(text), None  # the host can still be classified
    return host, url_key


def lookup(conn, value, *, include_internal=False):
    """Classify a hostname or URL. Anything not positively known is "unknown", never "safe"."""
    try:
        host, url_key = _parse((value or "").strip())
    except InvalidIndicator:
        return {"classification": "unknown", "basis": "invalid_input", "matched": None,
                "providers": [], "stale": False}
    row = conn.execute(
        "SELECT classification, basis, matched, providers, stale FROM intel.classify(%s, %s, %s)",
        (host, url_key, include_internal),
    ).fetchone()
    keys = ("classification", "basis", "matched", "providers", "stale")
    values = [row[key] for key in keys] if isinstance(row, dict) else row
    return dict(zip(keys, values))
