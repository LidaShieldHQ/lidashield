"""Canonical forms for hostnames and URLs. Pure functions: no DNS, no network."""

import re
from urllib.parse import quote, unquote, urlsplit

import idna

MAX_URL_LENGTH = 2048
MAX_URL_KEY_LENGTH = 4096  # matches the CHECK on intel.urls
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
_HEX_NUMBER = re.compile(r"0x[0-9a-f]*")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
_SAFE = "/%:@!$&'()*+,;=-._~[]|"  # left as written in a path
_QUERY_SAFE = _SAFE + "?\\^`{}"  # browsers leave these as written in a query
_DEFAULT_PORTS = {"http": 80, "https": 443}
_WEB_SCHEME = re.compile(r"(https?):[/\\]*", re.IGNORECASE)
_OTHER_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_UNRESERVED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")


class InvalidIndicator(ValueError):
    """The input is not a usable hostname or URL. str(exc) is a short reason code."""


def normalize_hostname(raw):
    """Return the lowercase ASCII (punycode) form of a hostname, or raise."""
    name = (raw or "").strip()
    if not name or len(name) > 1000:
        raise InvalidIndicator("empty_or_too_long")
    if name.isascii():
        name = name.lower()
    else:
        try:
            # The same mapping browsers apply (UTS #46), including full-width dots.
            name = idna.uts46_remap(name, std3_rules=False, transitional=False)
        except (idna.IDNAError, UnicodeError) as exc:
            raise InvalidIndicator("bad_idn") from exc
    if name.endswith("."):
        name = name[:-1]

    labels = []
    for label in name.split("."):
        if label and not label.isascii():
            if len(label) > 63:
                raise InvalidIndicator("bad_label")
            label = "xn--" + label.encode("punycode").decode("ascii")
        if not _LABEL.fullmatch(label):
            raise InvalidIndicator("bad_label")
        labels.append(label)

    if len(labels) < 2:
        raise InvalidIndicator("single_label")
    if labels[-1].isdigit() or _HEX_NUMBER.fullmatch(labels[-1]):
        raise InvalidIndicator("ip_address")
    host = ".".join(labels)
    if len(host) > 253:
        raise InvalidIndicator("empty_or_too_long")
    return host


def to_unicode(host):
    """Readable form of an internationalised hostname, or None if it has no IDN labels."""
    if "xn--" not in host:
        return None
    decoded = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                text = label[4:].encode("ascii").decode("punycode")
                text.encode("utf-8")  # rejects lone surrogates PostgreSQL cannot store
                label = text if text.isprintable() else label
            except (UnicodeError, ValueError, OverflowError):
                pass
        decoded.append(label)
    return ".".join(decoded)


def _remove_dot_segments(path):
    out = []
    segments = path.split("/")[1:]
    for index, segment in enumerate(segments):
        plain = segment.lower().replace("%2e", ".")
        if plain in (".", ".."):
            if plain == ".." and out:
                out.pop()
            if index == len(segments) - 1:
                out.append("")
        else:
            out.append(segment)
    return "/" + "/".join(out)


def _encode(part, safe):
    def canonical(match):
        char = chr(int(match.group(0)[1:], 16))
        return char if char in _UNRESERVED else match.group(0).upper()

    return _PERCENT.sub(canonical, quote(part, safe=safe))


def _split(raw):
    """Parse a web address the way a browser would. Returns (parts, hostname, port)."""
    text = re.sub(r"[\t\r\n]", "", (raw or "").strip())
    if not text or len(text) > 65536:
        raise InvalidIndicator("empty_or_too_long")
    # Browsers treat "\" as "/" before the query or fragment in http(s) URLs.
    cut = re.search(r"[?#]", text)
    end = cut.start() if cut else len(text)
    text = text[:end].replace("\\", "/") + text[end:]

    scheme = _WEB_SCHEME.match(text)
    if scheme:
        text = f"{scheme.group(1).lower()}://{text[scheme.end():]}"
    elif _OTHER_SCHEME.match(text):
        raise InvalidIndicator("bad_url")
    else:
        text = "https://" + text.lstrip("/")
    try:
        parts = urlsplit(text)
        port = parts.port
        hostname = unquote(parts.hostname or "", errors="strict")
    except (ValueError, UnicodeError) as exc:
        raise InvalidIndicator("bad_url") from exc
    return parts, normalize_hostname(hostname), port, text


def url_host(raw):
    """Just the hostname, even when the rest of the URL is too long to store."""
    return _split(raw)[1]


def normalize_url(raw):
    """Return (hostname, url_key, url). url_key is the exact-URL identity.

    Scheme, non-default port, path case, query (even an empty one) and client-side
    routes (#/ or #!) are all significant. Only spellings that reach the same resource
    are merged: host case and IDN form, a trailing dot, the scheme's own default port,
    dot segments, equivalent percent-encoding. Credentials are never kept, and ordinary
    #anchors are dropped. An address without a scheme is read as https.
    """
    if len(raw or "") > MAX_URL_LENGTH:
        raise InvalidIndicator("url_too_long")
    parts, host, port, text = _split(raw)
    authority = host if port in (None, _DEFAULT_PORTS[parts.scheme]) else f"{host}:{port}"
    try:
        url_key = f"{parts.scheme}://{authority}" + _remove_dot_segments(_encode(parts.path or "/", _SAFE))
        if "?" in text.partition("#")[0]:
            url_key += "?" + _encode(parts.query, _QUERY_SAFE)
        if parts.fragment.startswith(("/", "!")):
            url_key += "#" + _encode(parts.fragment, _QUERY_SAFE + "#")
    except UnicodeError as exc:
        raise InvalidIndicator("bad_url") from exc
    if len(url_key) > MAX_URL_KEY_LENGTH:
        raise InvalidIndicator("url_too_long")
    return host, url_key, url_key
