import pytest
import requests

from intelligence.download import fetch
from intelligence.providers.base import FeedError

URL = "https://feed.example/domains.txt"


class Response:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code, self.body = status, body
        self.headers = {"Content-Length": str(len(body)), **(headers or {})}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, chunk_size):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]


class Session:
    def __init__(self, *outcomes):
        self.outcomes, self.calls = list(outcomes), []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def run(session, max_bytes=1000):
    return fetch(URL, max_bytes, session=session, sleep=lambda seconds: None)


def test_requests_only_the_feed_url_without_redirects():
    session = Session(Response(body=b"bad.example\n"))
    assert run(session) == b"bad.example\n"
    assert [url for url, _ in session.calls] == [URL]
    assert session.calls[0][1]["allow_redirects"] is False


def test_outage_is_retried_then_reported():
    session = Session(*[requests.ConnectionError()] * 3)
    with pytest.raises(FeedError) as error:
        run(session)
    assert error.value.code == "provider_unreachable" and len(session.calls) == 3


def test_server_error_then_success():
    assert run(Session(Response(503), Response(body=b"ok.example"))) == b"ok.example"


@pytest.mark.parametrize("responses, code", [
    ([Response(302, headers={"Location": "https://elsewhere.example"})], "http_302"),
    ([Response(404)], "http_404"),
    ([Response(headers={"Content-Type": "text/html"})], "unexpected_content"),
    ([Response(body=b"x" * 2000)], "too_large"),
    ([Response(headers={"Content-Length": "999999"})], "too_large"),
    ([Response(body=b"abc", headers={"Content-Length": "50"})] * 3, "incomplete_download"),
])
def test_bad_responses(responses, code):
    with pytest.raises(FeedError) as error:
        run(Session(*responses))
    assert error.value.code == code


def test_a_body_that_could_be_silently_cut_off_is_refused():
    response = Response(body=b"victim.com")
    del response.headers["Content-Length"]
    with pytest.raises(FeedError) as error:
        run(Session(response))
    assert error.value.code == "unverifiable_length"


def test_plain_http_is_refused():
    with pytest.raises(FeedError):
        fetch("http://feed.example/x", 10, session=Session())
