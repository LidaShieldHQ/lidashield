"""Runs against a real, disposable PostgreSQL database. Names used here are fictional."""

import random

import psycopg
import pytest

from intelligence.lookup import lookup
from intelligence.normalize import normalize_url
from intelligence.providers import cert_pl
from intelligence.providers.base import FeedError, Indicator, ParseResult, Provider
from intelligence.store import ProviderNotAllowed, run_import
from intelligence.suffixes import DATA_FILE, load_rules, sync_public_suffixes

from conftest import MIGRATION


def feed(*names):
    return ("\n".join(names) + "\n").encode()


def bulk(count, prefix="bad"):
    return [f"{prefix}{n}.example" for n in range(count)]


def load(conn, *names, provider=cert_pl.PROVIDER, **options):
    return run_import(conn, provider, lambda: feed(*names), triggered_by="test", **options)


def ask(conn, value):
    return lookup(conn, value, include_internal=True)


def verdict(conn, value):
    return ask(conn, value)["classification"]


def scalar(conn, sql, *args):
    return conn.execute(sql, args).fetchone()[0]


def add_provider(conn, slug):
    conn.execute(
        "INSERT INTO intel.providers (slug, name, commercial_use_confirmed, redistribution_confirmed, enabled) "
        "VALUES (%s, %s, TRUE, TRUE, TRUE)", (slug, slug))
    return Provider(slug, "https://feed.example/x", 10_000_000, cert_pl.parse)


def url_provider(conn, *urls, grade="confirmed_malicious"):
    add_provider(conn, "mock_urls")

    def parse(_data):
        items = []
        for raw in urls:
            host, key, url = normalize_url(raw)
            items.append(Indicator(hostname=host, url_key=key, url=url, category="phishing",
                                   classification=grade, match_scope="exact_url"))
        return ParseResult(indicators=items, received=len(items))

    return Provider("mock_urls", "https://feed.example/u", 1000, parse)


def import_urls(conn, *urls, **options):
    provider = url_provider(conn, *urls, **options)
    assert run_import(conn, provider, lambda: b"x", triggered_by="test")["status"] == "succeeded"


def correct(conn, name, action, scope="exact_host"):
    return scalar(conn, "SELECT intel.add_correction(%s, %s, 'test reason', 'tester', %s)", name, action, scope)


def official(conn, hostname, scope="exact_host"):
    conn.execute("SELECT intel.add_official_domain(%s, 'bank', %s, %s, 'tester', %s)",
                 ("Fictional Bank", hostname, "https://directory.example/banks", scope))


def age(conn, interval):
    conn.execute("UPDATE intel.providers SET last_success_at = now() - %s::interval", (interval,))


# --- schema and safety ---------------------------------------------------------------

def test_migration_is_repeatable_and_leaves_other_tables_alone(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS public.intel_test_existing (email text)")
    conn.execute("INSERT INTO public.intel_test_existing VALUES ('person@example.test')")
    conn.execute(MIGRATION.read_text())
    conn.execute(MIGRATION.read_text())
    assert scalar(conn, "SELECT count(*) FROM public.intel_test_existing") == 1
    assert scalar(conn, "SELECT count(*) FROM intel.providers") == 1
    conn.execute("DROP TABLE public.intel_test_existing")


def test_migration_refuses_to_half_upgrade_the_first_draft(conn):
    conn.execute("DROP SCHEMA intel CASCADE")
    conn.execute("CREATE SCHEMA intel")
    conn.execute("CREATE TABLE intel.corrections (id int)")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute(MIGRATION.read_text())
    conn.execute("ROLLBACK")


def test_browser_roles_cannot_reach_the_schema(conn):
    for role in ("anon", "authenticated"):
        assert scalar(conn, "SELECT has_schema_privilege(%s, 'intel', 'USAGE')", role) is False


def test_hidden_rows_raise_instead_of_answering_unknown(conn):
    load(conn, "bad.example")
    conn.execute("GRANT USAGE ON SCHEMA intel TO intel_probe")
    conn.execute("GRANT SELECT ON ALL TABLES IN SCHEMA intel TO intel_probe")
    conn.execute("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA intel TO intel_probe")
    conn.execute("SET ROLE intel_probe")
    with pytest.raises(psycopg.errors.RaiseException):
        ask(conn, "bad.example")
    conn.execute("RESET ROLE")


def test_seed_minimum_matches_the_dry_run_minimum(conn):
    conn.execute("DELETE FROM intel.providers")
    conn.execute(MIGRATION.read_text())
    assert scalar(conn, "SELECT min_entries FROM intel.providers") == cert_pl.PROVIDER.min_entries


# --- import basics -------------------------------------------------------------------

def test_import_records_attribution_history_and_is_idempotent(conn):
    first = load(conn, "bad.example", "BAD.example", "worse.test")
    assert (first["status"], first["added"], first["duplicates"]) == ("succeeded", 2, 1)
    assert load(conn, "bad.example", "BAD.example", "worse.test")["status"] == "unchanged"
    assert load(conn, "worse.test", "bad.example")["added"] == 0
    assert scalar(conn, "SELECT count(*) FROM intel.hosts") == 2
    assert ask(conn, "bad.example")["providers"] == ["cert_pl"]


def test_subdomains_are_covered_but_lookalikes_and_unknowns_are_not(conn):
    load(conn, "bad.example")
    assert verdict(conn, "login.bad.example") == "confirmed_malicious"
    assert verdict(conn, "https://BAD.example/a?b=1") == "confirmed_malicious"
    for value in ("notbad.example", "never-seen.test", "%%%"):
        assert verdict(conn, value) == "unknown"


@pytest.mark.parametrize("value", [
    "bad.example/r?u=https://x.test", "https://bad.example/" + "a" * 3000, "http://%62ad.example/",
    "bad.example#x", "//bad.example/a", "https:/bad.example", "http:\\\\bad.example",
    "https://" + "u" * 3000 + "@bad.example/", "bad.example:8443",
])
def test_disguised_addresses_still_match_a_listed_host(conn, value):
    load(conn, "bad.example")
    assert verdict(conn, value) == "confirmed_malicious"


def test_unconfirmed_redistribution_is_hidden_by_default(conn):
    load(conn, "bad.example")
    assert lookup(conn, "bad.example")["classification"] == "unknown"
    conn.execute("UPDATE intel.providers SET redistribution_confirmed = TRUE")
    assert lookup(conn, "bad.example")["classification"] == "confirmed_malicious"


def test_two_providers_share_one_host_and_removal_is_per_provider(conn):
    other = add_provider(conn, "mock_feed")
    load(conn, "bad.example", "keep.test")
    load(conn, "bad.example", provider=other)
    assert scalar(conn, "SELECT count(*) FROM intel.hosts WHERE hostname = 'bad.example'") == 1
    assert ask(conn, "bad.example")["providers"] == ["cert_pl", "mock_feed"]
    assert load(conn, "keep.test")["removed"] == 1
    assert ask(conn, "bad.example")["providers"] == ["mock_feed"]
    assert load(conn, "keep.test", "bad.example")["relisted"] == 1
    events = [r[0] for r in conn.execute("SELECT event FROM intel.evidence_events ORDER BY id")]
    assert events == ["removed", "relisted"]


def test_failed_updates_keep_the_last_valid_dataset(conn):
    load(conn, *bulk(200))

    def outage():
        raise FeedError("provider_unreachable")

    assert run_import(conn, cert_pl.PROVIDER, outage, triggered_by="test")["status"] == "failed"
    assert load(conn, "<html>oops</html>")["error_code"] == "unexpected_content"
    assert load(conn, *bulk(20))["error_code"] == "removal_threshold"
    conn.execute("UPDATE intel.providers SET min_entries = 1000")
    assert load(conn, *bulk(199))["error_code"] == "below_minimum_entries"
    assert scalar(conn, "SELECT count(*) FROM intel.evidence WHERE removed_at IS NULL") == 200
    assert verdict(conn, "bad199.example") == "confirmed_malicious"


def test_large_removal_needs_explicit_approval(conn):
    load(conn, *bulk(200))
    result = load(conn, *bulk(20), allow_large_removal=True)
    assert (result["status"], result["removed"]) == ("succeeded", 180)
    assert verdict(conn, "bad199.example") == "unknown"


def test_database_error_halfway_rolls_everything_back(conn):
    load(conn, "old.example")
    conn.execute("CREATE FUNCTION intel.boom() RETURNS trigger LANGUAGE plpgsql AS "
                 "$$ BEGIN RAISE EXCEPTION 'forced'; END $$")
    conn.execute("CREATE TRIGGER boom BEFORE INSERT ON intel.evidence FOR EACH ROW EXECUTE FUNCTION intel.boom()")
    assert load(conn, "new.example")["status"] == "failed"
    assert verdict(conn, "old.example") == "confirmed_malicious"
    assert scalar(conn, "SELECT count(*) FROM intel.hosts WHERE hostname = 'new.example'") == 0


def test_a_malicious_page_does_not_condemn_its_platform(conn):
    import_urls(conn, "https://host-anyone.example/u/thief/login")
    assert verdict(conn, "https://host-anyone.example/u/thief/login") == "confirmed_malicious"
    assert verdict(conn, "https://host-anyone.example/u/honest") == "unknown"
    assert verdict(conn, "host-anyone.example") == "unknown"


def test_internationalised_names_match_either_spelling(conn):
    load(conn, "b\u00fccher.example")
    assert verdict(conn, "xn--bcher-kva.example") == "confirmed_malicious"
    assert verdict(conn, "https://B\u00dcCHER.example/") == "confirmed_malicious"


# --- finding 1: public suffix list ---------------------------------------------------

def test_the_list_has_private_wildcard_and_exception_rules(conn):
    rows = set(conn.execute("SELECT suffix, kind, section FROM intel.psl_rules "
                            "WHERE suffix IN ('github.io', 'ck', 'www.ck', 'com.sg')").fetchall())
    assert {("github.io", "normal", "private"), ("ck", "wildcard", "icann"),
            ("www.ck", "exception", "icann"), ("com.sg", "normal", "icann")} <= rows
    assert sync_public_suffixes(conn) is False  # unchanged list is not rewritten


def test_sql_suffix_matching_agrees_with_the_library(conn):
    from publicsuffixlist import PublicSuffixList

    reference = PublicSuffixList()
    keys = sorted(load_rules()[2])
    picked = random.Random(7).sample(keys, 600) + [k for k in keys if k[1] != "normal"]
    names = set()
    for suffix, kind in picked:
        base = f"q.{suffix}" if kind == "wildcard" else suffix
        names.update({f"a.{base}", f"b.a.{base}"})
    rows = conn.execute("SELECT n, intel.public_suffix(n) FROM unnest(%s::text[]) AS n", (list(names),)).fetchall()
    wrong = [(n, got) for n, got in rows if got != _ascii(reference.publicsuffix(_unicode(n)))]
    assert not wrong, wrong[:10]


def _unicode(name):
    return ".".join(p[4:].encode().decode("punycode") if p.startswith("xn--") else p for p in name.split("."))


def _ascii(name):
    return ".".join(p if p.isascii() else "xn--" + p.encode("punycode").decode() for p in name.split("."))


@pytest.mark.parametrize("listed, child", [
    ("github.io", "honest.github.io"),                    # private suffix
    ("com.sg", "shop.com.sg"),                            # public suffix
    ("shop.ck", "other.shop.ck"),                         # *.ck makes shop.ck a suffix
    ("google.com", "sites.google.com"),                   # platform missing from the list
    ("windows.net", "honest.blob.core.windows.net"),      # suffix below the listed name
])
def test_a_listing_never_crosses_a_suffix_or_platform(conn, listed, child):
    load(conn, listed)
    assert verdict(conn, child) == "unknown"


def test_exception_rules_and_ordinary_domains_still_inherit(conn):
    load(conn, "www.ck", "thief.github.io")
    assert verdict(conn, "a.www.ck") == "confirmed_malicious"
    assert verdict(conn, "a.thief.github.io") == "confirmed_malicious"
    assert verdict(conn, "other.github.io") == "unknown"


def test_without_the_list_nothing_is_inherited(conn):
    load(conn, "bad.example")
    conn.execute("DELETE FROM intel.psl_version")
    assert verdict(conn, "bad.example") == "confirmed_malicious"
    assert verdict(conn, "a.bad.example") == "unknown"


def test_an_older_or_broken_list_is_not_applied(conn, tmp_path):
    older = tmp_path / "old.dat"
    older.write_text(DATA_FILE.read_text().replace("// VERSION: ", "// VERSION: 2000-", 1))
    assert sync_public_suffixes(conn, older) is False
    older.write_text("// VERSION: 2999\n// ===BEGIN ICANN DOMAINS===\ncom\n")
    with pytest.raises(FeedError):
        sync_public_suffixes(conn, older)


# --- finding 2: exact URL identity ---------------------------------------------------

def test_exact_url_evidence_respects_scheme_and_port(conn):
    import_urls(conn, "http://host.example/login")
    assert verdict(conn, "http://host.example:80/login") == "confirmed_malicious"
    assert verdict(conn, "https://host.example/login") == "unknown"
    assert verdict(conn, "http://host.example:443/login") == "unknown"
    assert verdict(conn, "http://host.example:8080/login") == "unknown"


# --- finding 3: official domains and precedence --------------------------------------

@pytest.mark.parametrize("change", [
    "reassess_after = now() - interval '1 day'", "verification_status = 'revoked'"])
def test_lapsed_verification_has_no_influence(conn, change):
    official(conn, "www.fictionalbank.example")
    load(conn, "fictionalbank.example")
    assert ask(conn, "www.fictionalbank.example")["basis"] == "conflicts_with_official_domain"
    conn.execute(f"UPDATE intel.official_domains SET {change}")
    assert verdict(conn, "www.fictionalbank.example") == "confirmed_malicious"
    assert verdict(conn, "fictionalbank.example") == "confirmed_malicious"


def test_official_identity_is_scoped_and_yields_to_a_bad_page(conn):
    official(conn, "fictionalbank.example", "host_and_subdomains")
    import_urls(conn, "https://fictionalbank.example/hacked")
    assert verdict(conn, "https://fictionalbank.example/hacked") == "confirmed_malicious"
    assert verdict(conn, "https://fictionalbank.example/") == "verified_official_identity"
    assert verdict(conn, "a.fictionalbank.example") == "verified_official_identity"


def test_an_official_parent_does_not_vouch_for_a_platform(conn):
    official(conn, "google.com", "host_and_subdomains")
    assert verdict(conn, "mail.google.com") == "verified_official_identity"
    assert verdict(conn, "https://sites.google.com/view/x") == "unknown"


def test_weak_url_findings_cannot_hide_a_confirmed_host(conn):
    load(conn, "bad.example")
    import_urls(conn, "https://bad.example/page", grade="suspicious")
    assert verdict(conn, "https://bad.example/page") == "confirmed_malicious"
    conn.execute("SELECT intel.add_url_correction('https://bad.example/page', 'suspicious', 'looks odd', 'tester')")
    assert verdict(conn, "https://bad.example/page") == "confirmed_malicious"


def test_weak_host_decisions_cannot_hide_confirmed_evidence(conn):
    load(conn, "bad.example", "login.bad.example")
    correct(conn, "bad.example", "suspicious", "host_and_subdomains")
    assert verdict(conn, "bad.example") == "confirmed_malicious"
    assert verdict(conn, "login.bad.example") == "confirmed_malicious"


# --- finding 4: scoped, audited, expiring corrections --------------------------------

def test_an_exact_false_positive_leaves_subdomains_alone(conn):
    load(conn, "bad.example")
    correct(conn, "bad.example", "false_positive")
    answer = ask(conn, "bad.example")
    assert (answer["classification"], answer["basis"]) == ("unknown", "analyst_false_positive")
    assert verdict(conn, "a.bad.example") == "confirmed_malicious"


def test_clearing_one_subdomain_of_a_listed_domain(conn):
    load(conn, "bad.example")
    correct(conn, "www.bad.example", "false_positive")
    assert verdict(conn, "www.bad.example") == "unknown"
    assert verdict(conn, "other.bad.example") == "confirmed_malicious"
    assert verdict(conn, "bad.example") == "confirmed_malicious"


def test_subtree_scope_is_explicit_and_keeps_separate_listings(conn):
    load(conn, "bad.example", "evil.bad.example")
    correct(conn, "bad.example", "false_positive", "host_and_subdomains")
    assert verdict(conn, "a.bad.example") == "unknown"
    assert verdict(conn, "evil.bad.example") == "confirmed_malicious"


def test_later_threats_are_not_suppressed(conn):
    other = add_provider(conn, "mock_feed")
    load(conn, "bad.example", "keep.test")
    correct(conn, "bad.example", "false_positive")
    load(conn, "bad.example", "keep.test", "new.test")  # same listing: still cleared
    assert verdict(conn, "bad.example") == "unknown"
    load(conn, "bad.example", provider=other)  # a second source reports it
    assert ask(conn, "bad.example")["providers"] == ["mock_feed"]


def test_a_relisting_counts_again(conn):
    load(conn, "bad.example", "keep.test")
    correct(conn, "bad.example", "false_positive")
    load(conn, "keep.test")
    load(conn, "keep.test", "bad.example")
    assert verdict(conn, "bad.example") == "confirmed_malicious"


def test_false_positives_expire_and_can_be_revoked(conn):
    load(conn, "bad.example")
    first = correct(conn, "bad.example", "false_positive")
    conn.execute("SELECT intel.revoke_correction(%s, 'tester', 'mistake')", (first,))
    assert verdict(conn, "bad.example") == "confirmed_malicious"
    correct(conn, "bad.example", "false_positive")
    conn.execute("ALTER TABLE intel.corrections DISABLE TRIGGER USER")  # to simulate time passing
    conn.execute("UPDATE intel.corrections SET created_at = now() - interval '40 days', "
                 "expires_at = now() - interval '10 days'")
    assert verdict(conn, "bad.example") == "confirmed_malicious"


def test_corrections_are_append_only_bounded_and_scoped(conn):
    load(conn, "bad.example")
    correct(conn, "bad.example", "false_positive")
    assert scalar(conn, "SELECT expires_at - created_at = interval '30 days' FROM intel.corrections")
    assert scalar(conn, "SELECT db_user = current_user FROM intel.corrections")
    for statement in ("DELETE FROM intel.corrections", "UPDATE intel.corrections SET reason = 'rewritten'",
                      "TRUNCATE intel.corrections CASCADE", "DELETE FROM intel.correction_clears"):
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute(statement)
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute("SELECT intel.add_correction('x.example', 'false_positive', 'too long', 'tester', "
                     "'exact_host', now() + interval '2 years')")
    for shared in ("github.io", "com.sg", "sites.google.com"):
        with pytest.raises(psycopg.errors.RaiseException):
            correct(conn, shared, "false_positive", "host_and_subdomains")


def test_a_url_false_positive_clears_only_that_url(conn):
    import_urls(conn, "https://host.example/a", "https://host.example/b")
    conn.execute("SELECT intel.add_url_correction('https://host.example/a', 'false_positive', 'checked', 'tester')")
    assert verdict(conn, "https://host.example/a") == "unknown"
    assert verdict(conn, "https://host.example/b") == "confirmed_malicious"
    load(conn, "host.example")  # a later host listing is a new finding
    assert verdict(conn, "https://host.example/a") == "confirmed_malicious"


# --- finding 5: stale intelligence ---------------------------------------------------

def test_stale_evidence_warns_then_lapses_and_recovers(conn):
    load(conn, "bad.example")
    age(conn, "2 hours")
    answer = ask(conn, "bad.example")
    assert (answer["classification"], answer["basis"], answer["stale"]) == (
        "suspicious", "stale_provider_evidence", True)
    age(conn, "4 days")
    assert verdict(conn, "bad.example") == "unknown"
    assert scalar(conn, "SELECT count(*) FROM intel.evidence WHERE removed_at IS NULL") == 1  # data kept
    assert load(conn, "bad.example")["status"] == "unchanged"
    assert verdict(conn, "bad.example") == "confirmed_malicious"


def test_a_delisted_domain_is_no_longer_reported(conn):
    load(conn, "gone.example", "keep.test")
    load(conn, "keep.test")
    assert verdict(conn, "gone.example") == "unknown"


# --- finding 6: concurrency and permission rechecks ----------------------------------

def test_an_older_snapshot_cannot_overwrite_a_newer_one(conn, open_conn):
    second = open_conn()

    def slow_old_download():
        assert load(second, "new.example")["status"] == "succeeded"  # starts later, finishes first
        return feed("old.example")

    result = run_import(conn, cert_pl.PROVIDER, slow_old_download, triggered_by="test")
    assert (result["status"], result["error_code"]) == ("rejected", "superseded_snapshot")
    assert verdict(conn, "new.example") == "confirmed_malicious"
    assert verdict(conn, "old.example") == "unknown"


@pytest.mark.parametrize("change", ["enabled = FALSE", "enabled = FALSE, commercial_use_confirmed = FALSE"])
def test_permission_withdrawn_during_download_stops_the_import(conn, open_conn, change):
    second = open_conn()

    def download():
        second.execute(f"UPDATE intel.providers SET {change}")
        return feed("bad.example")

    result = run_import(conn, cert_pl.PROVIDER, download, triggered_by="test")
    assert result["error_code"] == "provider_not_allowed"
    assert scalar(conn, "SELECT count(*) FROM intel.evidence") == 0


def test_only_one_import_applies_at_a_time(conn, open_conn):
    holder = open_conn()
    with holder.transaction():
        holder.execute("SELECT pg_advisory_xact_lock(hashtext('intel.import'), id::int) FROM intel.providers")
        assert load(conn, "bad.example")["error_code"] == "another_import_running"


def test_disabled_or_unlicensed_providers_cannot_import(conn):
    conn.execute("UPDATE intel.providers SET enabled = FALSE")
    with pytest.raises(ProviderNotAllowed):
        load(conn, "bad.example")
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute("UPDATE intel.providers SET enabled = TRUE, commercial_use_confirmed = FALSE")
