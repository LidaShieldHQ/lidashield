import socket

import pytest

from intelligence.normalize import InvalidIndicator, normalize_hostname, normalize_url, to_unicode
from intelligence.providers import cert_pl
from intelligence.providers.base import FeedError


@pytest.mark.parametrize("raw, expected", [
    ("Bad.Example", "bad.example"),
    ("  bad.example.  ", "bad.example"),
    ("under_score.bad.test", "under_score.bad.test"),
    ("b\u00fccher.example", "xn--bcher-kva.example"),
    ("B\u00dcCHER\u3002example", "xn--bcher-kva.example"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
])
def test_hostnames_are_canonical(raw, expected):
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "192.0.2.1", "bad..example", "bad.example/path", "*.bad.example",
    "user@bad.example", "bad example.test", "a" * 64 + ".example", "0x7f.0x1",
])
def test_invalid_hostnames_are_rejected(raw):
    with pytest.raises(InvalidIndicator):
        normalize_hostname(raw)


def test_unicode_form_is_readable():
    assert to_unicode("xn--bcher-kva.example") == "b\u00fccher.example"
    assert to_unicode("plain.example") is None


def key(url):
    return normalize_url(url)[1]


def test_equivalent_spellings_share_one_url_identity():
    assert {key(u) for u in (
        "https://shop.example/Login?Id=1", "HTTPS://Shop.Example:443/Login?Id=1#top",
        "https://someone:pw@shop.example./Login?Id=1", "shop.example/a/../Login?Id=1",
        "https://shop.example/%4Cogin?Id=1",
    )} == {"https://shop.example/Login?Id=1"}


@pytest.mark.parametrize("first, second", [
    ("http://shop.example/", "https://shop.example/"),
    ("https://shop.example/", "https://shop.example:80/"),
    ("http://shop.example/", "http://shop.example:443/"),
    ("https://shop.example/", "https://shop.example:8443/"),
    ("shop.example/A", "shop.example/a"),
    ("shop.example/a", "shop.example/a/"),
    ("shop.example/a", "shop.example/a?"),
    ("shop.example/a//b", "shop.example/a/b"),
    ("shop.example/a%2Fb", "shop.example/a/b"),
    ("shop.example/[1]", "shop.example/%5B1%5D"),
    ("shop.example/?q=a+b", "shop.example/?q=a%20b"),
    ("shop.example/?q={1}", "shop.example/?q=%7B1%7D"),
    ("shop.example/#/login", "shop.example/#/account"),
    ("shop.example/#!/login", "shop.example/"),
])
def test_distinct_resources_stay_distinct(first, second):
    assert key(first) != key(second)


def test_userinfo_and_backslash_tricks_resolve_to_the_real_host():
    assert normalize_url("https://bank.example@evil.test/x")[0] == "evil.test"
    assert normalize_url("https://evil.test\\@bank.example/")[0] == "evil.test"


@pytest.mark.parametrize("raw", ["ftp://bad.example/", "javascript://bad.example/", "https://[::1]/",
                                 "https://bad.example:99999/"])
def test_bad_urls_are_rejected(raw):
    with pytest.raises(InvalidIndicator):
        normalize_url(raw)


def test_parser_validates_deduplicates_and_never_resolves(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("parsing must not touch the network")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    data = "\ufeff# comment\r\nbad.example\r\nBAD.example\r\nb\u00fccher.test\r\nnot a domain\r\n".encode()
    result = cert_pl.parse(data)
    assert [i.hostname for i in result.indicators] == ["bad.example", "xn--bcher-kva.test"]
    assert (result.received, result.rejected, result.duplicates) == (4, 1, 1)


@pytest.mark.parametrize("data, code", [
    (b"", "empty_body"),
    (b"\n\n", "empty_body"),
    (b"<!doctype html><title>down</title>", "unexpected_content"),
    (b"\xff\xfe\x00", "not_utf8"),
    (b"# only a comment\n", "no_valid_entries"),
    (b"ok.example\n" + b"not valid\n" * 20, "too_many_invalid_lines"),
])
def test_parser_rejects_broken_files(data, code):
    with pytest.raises(FeedError) as error:
        cert_pl.parse(data)
    assert error.value.code == code
