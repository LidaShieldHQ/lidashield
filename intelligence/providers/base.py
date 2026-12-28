"""Shared types for feed adapters."""

from dataclasses import dataclass, field
from typing import Callable


class FeedError(Exception):
    """A feed could not be used. `code` is safe to log (never contains feed content)."""

    def __init__(self, code, *, retryable=False):
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True)
class Indicator:
    hostname: str
    category: str
    classification: str
    match_scope: str
    unicode_hostname: str | None = None
    url_key: str | None = None  # set only for URL indicators
    url: str | None = None


@dataclass
class ParseResult:
    indicators: list = field(default_factory=list)
    received: int = 0
    rejected: int = 0
    duplicates: int = 0


@dataclass(frozen=True)
class Provider:
    slug: str
    feed_url: str
    max_bytes: int
    parse: Callable[[bytes], ParseResult]
    min_entries: int = 1  # used by the dry run; the database value governs real imports
