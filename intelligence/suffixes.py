"""Public Suffix List rules from the maintained `publicsuffixlist` package (MPL-2.0).

The package ships the official list (MPL-2.0, https://publicsuffix.org), so nothing is
downloaded at run time. The rules are copied into intel.psl_rules for intel.classify().
"""

import hashlib
import re
from pathlib import Path

import idna
import publicsuffixlist

from .providers.base import FeedError

DATA_FILE = Path(publicsuffixlist.__file__).with_name("public_suffix_list.dat")
MIN_RULES = 8000
_VERSION = re.compile(r"^// VERSION: (\S+)", re.MULTILINE)


def _ascii_label(label):
    if label.isascii():
        return label.lower()
    mapped = idna.uts46_remap(label, std3_rules=False, transitional=False)
    return "xn--" + mapped.encode("punycode").decode("ascii")


def parse_rules(text):
    """Return {(suffix, kind): section}; kind is normal, wildcard or exception."""
    rules, section = {}, None
    for line in text.splitlines():
        if "===BEGIN ICANN DOMAINS===" in line:
            section = "icann"
        elif "===BEGIN PRIVATE DOMAINS===" in line:
            section = "private"
        words = line.split()
        if section is None or not words or words[0].startswith("//"):
            continue
        rule, kind = words[0], "normal"
        if rule.startswith("!"):
            rule, kind = rule[1:], "exception"
        elif rule.startswith("*."):
            rule, kind = rule[2:], "wildcard"
        rules[(".".join(_ascii_label(part) for part in rule.split(".")), kind)] = section
    return rules


def load_rules(path=DATA_FILE):
    """Read and sanity-check the list. Returns (version, sha256, rules)."""
    data = Path(path).read_bytes()
    text = data.decode("utf-8")
    version = _VERSION.search(text)
    rules = parse_rules(text)
    if not version or len(rules) < MIN_RULES or "private" not in rules.values():
        raise FeedError("public_suffix_list_invalid")
    return version.group(1), hashlib.sha256(data).hexdigest(), rules


def sync_public_suffixes(conn, path=DATA_FILE):
    """Replace the stored rules if this list is newer. Returns True if it changed them."""
    version, digest, rules = load_rules(path)
    with conn.transaction():
        cur = conn.cursor()
        cur.execute("SELECT pg_advisory_xact_lock(hashtext('intel.psl'))")
        current = cur.execute("SELECT version, sha256 FROM intel.psl_version").fetchone()
        if current and (current[1] == digest or current[0] > version):
            return False  # already loaded, or this machine has an older list
        cur.execute("DELETE FROM intel.psl_rules")
        with cur.copy("COPY intel.psl_rules (suffix, kind, section) FROM STDIN") as copy:
            for (suffix, kind), section in rules.items():
                copy.write_row((suffix, kind, section))
        cur.execute(
            "INSERT INTO intel.psl_version (version, sha256, rule_count) VALUES (%s, %s, %s) "
            "ON CONFLICT (singleton) DO UPDATE SET version = EXCLUDED.version, sha256 = EXCLUDED.sha256, "
            "rule_count = EXCLUDED.rule_count, loaded_at = now()",
            (version, digest, len(rules)),
        )
        cur.execute("ANALYZE intel.psl_rules")
    return True
