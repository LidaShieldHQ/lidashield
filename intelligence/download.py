"""Bounded download of a provider's feed file. Requests only the feed URL itself."""

import time

import requests

from .providers.base import FeedError

USER_AGENT = "LidaShield-Intelligence/1.0 (+https://www.lidashield.com)"


def _attempt(session, url, max_bytes, deadline):
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    with session.get(url, headers=headers, stream=True, timeout=(10, 30), allow_redirects=False) as response:
        status = response.status_code
        if status != 200:
            raise FeedError(f"http_{status}", retryable=status == 429 or status >= 500)
        if "html" in response.headers.get("Content-Type", "").lower():
            raise FeedError("unexpected_content")

        identity = response.headers.get("Content-Encoding", "identity").lower() == "identity"
        declared = response.headers.get("Content-Length")
        # Without a length or chunked framing a cut-off body looks complete.
        if declared is None and "chunked" not in response.headers.get("Transfer-Encoding", "").lower():
            raise FeedError("unverifiable_length")
        declared = int(declared) if identity and declared and declared.isdigit() else None
        if declared is not None and declared > max_bytes:
            raise FeedError("too_large")

        body = bytearray()
        for chunk in response.iter_content(chunk_size=65536):
            body.extend(chunk)
            if len(body) > max_bytes:
                raise FeedError("too_large")
            if time.monotonic() > deadline:
                raise FeedError("download_deadline")
        if declared is not None and len(body) != declared:
            raise FeedError("incomplete_download", retryable=True)
        return bytes(body)


def fetch(url, max_bytes, *, session=None, attempts=3, total_seconds=120, sleep=time.sleep):
    if not url.startswith("https://"):
        raise FeedError("insecure_url")
    session = session or requests.Session()
    deadline = time.monotonic() + total_seconds
    for number in range(1, attempts + 1):
        try:
            return _attempt(session, url, max_bytes, deadline)
        except FeedError as exc:
            if not exc.retryable or number == attempts:
                raise
        except requests.RequestException as exc:
            if number == attempts:
                raise FeedError("provider_unreachable") from exc
        sleep(5 * number)
    raise FeedError("provider_unreachable")
