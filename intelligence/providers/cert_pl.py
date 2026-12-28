"""CERT Polska Warning List, plain-text active-domain format.

Format: one domain per line; a listed domain covers its subdomains.
"""

from ..normalize import InvalidIndicator, normalize_hostname, to_unicode
from .base import FeedError, Indicator, ParseResult, Provider

FEED_URL = "https://hole.cert.pl/domains/v2/domains.txt"
MAX_BYTES = 25 * 1024 * 1024  # the file was about 2.7 MB in December 2026
MAX_LINES = 1_000_000
MIN_ENTRIES = 10_000  # keep equal to the seed in the migration


def parse(data):
    if not data.strip():
        raise FeedError("empty_body")
    if data.count(b"\n") >= MAX_LINES:
        raise FeedError("too_many_lines")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FeedError("not_utf8") from exc
    if text.lstrip().startswith(("<", "{", "[")):
        raise FeedError("unexpected_content")

    result = ParseResult()
    seen = set()
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        result.received += 1
        try:
            host = normalize_hostname(line)
        except InvalidIndicator:
            result.rejected += 1
            continue
        if host in seen:
            result.duplicates += 1
            continue
        seen.add(host)
        result.indicators.append(
            Indicator(
                hostname=host,
                unicode_hostname=to_unicode(host),
                category="dangerous_site",
                classification="confirmed_malicious",
                match_scope="host_and_subdomains",
            )
        )

    # A handful of odd lines is tolerable; many means the file is not what we expect.
    if result.rejected > max(5, result.received // 100):
        raise FeedError("too_many_invalid_lines")
    if not result.indicators:
        raise FeedError("no_valid_entries")
    return result


PROVIDER = Provider(slug="cert_pl", feed_url=FEED_URL, max_bytes=MAX_BYTES, parse=parse,
                    min_entries=MIN_ENTRIES)
