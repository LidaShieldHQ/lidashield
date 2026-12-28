-- LidaShield Intelligence Database: foundation.
-- Safe to run more than once. Creates only objects inside the new "intel" schema.
-- It does not alter, drop or read any existing table in "public".

BEGIN;

CREATE SCHEMA IF NOT EXISTS intel;

-- CREATE TABLE IF NOT EXISTS cannot upgrade the first draft of this schema, so say so loudly.
DO $$ BEGIN
    IF to_regclass('intel.corrections') IS NOT NULL AND to_regclass('intel.psl_rules') IS NULL THEN
        RAISE EXCEPTION 'An earlier draft of the intel schema exists. On a STAGING database run: DROP SCHEMA intel CASCADE; then run this file again.';
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS intel.providers (
    id                       SMALLINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug                     TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9_]{2,40}$'),
    name                     TEXT NOT NULL,
    feed_url                 TEXT,
    terms_url                TEXT,
    terms_checked_on         DATE,
    commercial_use_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    redistribution_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    enabled                  BOOLEAN NOT NULL DEFAULT FALSE,
    min_entries              INTEGER NOT NULL DEFAULT 1 CHECK (min_entries >= 1),
    max_removal_ratio        NUMERIC(4,3) NOT NULL DEFAULT 0.200 CHECK (max_removal_ratio BETWEEN 0 AND 1),
    -- CERT Polska asks for a refresh every 5 minutes and no blocking once delisted.
    -- Older than stale_after: warn only. Older than evidence_ttl: ignore.
    evidence_ttl             INTERVAL NOT NULL DEFAULT INTERVAL '72 hours',
    stale_after              INTERVAL NOT NULL DEFAULT INTERVAL '1 hour',
    last_success_at          TIMESTAMPTZ,  -- when the newest applied snapshot began downloading
    last_content_sha256      TEXT,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT providers_rights_before_enable CHECK (NOT enabled OR commercial_use_confirmed),
    CONSTRAINT providers_stale_before_ttl CHECK (stale_after < evidence_ttl)
);

-- One row per hostname, whatever number of providers report it.
CREATE TABLE IF NOT EXISTS intel.hosts (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname         TEXT NOT NULL UNIQUE
                     CHECK (length(hostname) BETWEEN 3 AND 253 AND hostname ~ '^[a-z0-9_-]+(\.[a-z0-9_-]+)+$'),
    unicode_hostname TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS intel.urls (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id    BIGINT NOT NULL REFERENCES intel.hosts(id),
    url_key    TEXT NOT NULL CHECK (length(url_key) <= 4096),
    url        TEXT NOT NULL,
    url_sha256 BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS urls_host_idx ON intel.urls(host_id);

CREATE TABLE IF NOT EXISTS intel.import_runs (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id    SMALLINT NOT NULL REFERENCES intel.providers(id),
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    status         TEXT NOT NULL DEFAULT 'running'
                   CHECK (status IN ('running','succeeded','unchanged','rejected','failed')),
    triggered_by   TEXT NOT NULL,
    content_sha256 TEXT,
    bytes          BIGINT,
    received       INTEGER,
    accepted       INTEGER,
    rejected       INTEGER,
    duplicates     INTEGER,
    added          INTEGER,
    removed        INTEGER,
    relisted       INTEGER,
    error_code     TEXT
);
CREATE INDEX IF NOT EXISTS import_runs_provider_idx ON intel.import_runs(provider_id, started_at DESC);

-- What each provider asserts. One row per (provider, host) or (provider, URL).
-- last_seen_at NULL means "present in the provider's latest successful snapshot".
CREATE TABLE IF NOT EXISTS intel.evidence (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id    SMALLINT NOT NULL REFERENCES intel.providers(id),
    host_id        BIGINT REFERENCES intel.hosts(id),
    url_id         BIGINT REFERENCES intel.urls(id),
    category       TEXT NOT NULL CHECK (category IN ('dangerous_site','phishing','malware','scam')),
    classification TEXT NOT NULL CHECK (classification IN ('confirmed_malicious','suspicious')),
    match_scope    TEXT NOT NULL CHECK (match_scope IN ('exact_url','exact_host','host_and_subdomains')),
    first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    listed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),  -- reset on relisting or a changed claim
    last_seen_at   TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ,
    removed_at     TIMESTAMPTZ,
    first_run_id   BIGINT REFERENCES intel.import_runs(id),
    removed_run_id BIGINT REFERENCES intel.import_runs(id),
    CONSTRAINT evidence_one_target CHECK (num_nonnulls(host_id, url_id) = 1),
    CONSTRAINT evidence_scope_matches_target CHECK ((url_id IS NOT NULL) = (match_scope = 'exact_url')),
    CONSTRAINT evidence_provider_host UNIQUE (provider_id, host_id),
    CONSTRAINT evidence_provider_url UNIQUE (provider_id, url_id)
);
CREATE INDEX IF NOT EXISTS evidence_host_idx ON intel.evidence(host_id) WHERE host_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS evidence_url_idx ON intel.evidence(url_id) WHERE url_id IS NOT NULL;

-- Removal and relisting history (additions are recorded on the evidence row itself).
CREATE TABLE IF NOT EXISTS intel.evidence_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evidence_id BIGINT NOT NULL REFERENCES intel.evidence(id),
    run_id      BIGINT NOT NULL REFERENCES intel.import_runs(id),
    event       TEXT NOT NULL CHECK (event IN ('removed','relisted')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_events_evidence_idx ON intel.evidence_events(evidence_id);

-- Public Suffix List (including private suffixes), loaded by intelligence/suffixes.py.
CREATE TABLE IF NOT EXISTS intel.psl_rules (
    suffix  TEXT NOT NULL,
    kind    TEXT NOT NULL CHECK (kind IN ('normal','wildcard','exception')),
    section TEXT NOT NULL CHECK (section IN ('icann','private')),
    PRIMARY KEY (suffix, kind)
);
CREATE TABLE IF NOT EXISTS intel.psl_version (
    singleton  BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    version    TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    rule_count INTEGER NOT NULL,
    loaded_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Extra protection for shared hosting that the Public Suffix List does not cover.
CREATE TABLE IF NOT EXISTS intel.shared_suffixes (
    hostname TEXT PRIMARY KEY,
    kind     TEXT NOT NULL DEFAULT 'shared_platform' CHECK (kind = 'shared_platform')
);

CREATE TABLE IF NOT EXISTS intel.organisations (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    sector     TEXT NOT NULL CHECK (sector IN
               ('government','singpass','bank','telecom','delivery','shopping','education','healthcare','other')),
    country    TEXT NOT NULL DEFAULT 'SG' CHECK (country ~ '^[A-Z]{2}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS intel.official_domains (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organisation_id     BIGINT NOT NULL REFERENCES intel.organisations(id),
    host_id             BIGINT NOT NULL REFERENCES intel.hosts(id),
    match_scope         TEXT NOT NULL DEFAULT 'exact_host'
                        CHECK (match_scope IN ('exact_host','host_and_subdomains')),
    verification_status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (verification_status IN ('pending','verified','revoked')),
    source_url          TEXT,
    verified_by         TEXT,
    verified_at         TIMESTAMPTZ,
    reassess_after      TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT official_domains_unique UNIQUE (organisation_id, host_id),
    CONSTRAINT official_domains_proof CHECK (
        verification_status <> 'verified'
        OR (source_url IS NOT NULL AND verified_by IS NOT NULL
            AND verified_at IS NOT NULL AND reassess_after IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS official_domains_host_idx ON intel.official_domains(host_id);

-- Analyst corrections: explicitly scoped, always expiring, append-only.
CREATE TABLE IF NOT EXISTS intel.corrections (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id        BIGINT REFERENCES intel.hosts(id),
    url_id         BIGINT REFERENCES intel.urls(id),
    action         TEXT NOT NULL CHECK (action IN ('false_positive','confirmed_malicious','suspicious')),
    scope          TEXT NOT NULL CHECK (scope IN ('exact_url','exact_host','host_and_subdomains')),
    reason         TEXT NOT NULL CHECK (length(btrim(reason)) >= 5),
    created_by     TEXT NOT NULL CHECK (length(btrim(created_by)) >= 2),
    db_user        TEXT NOT NULL DEFAULT current_user,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    revoked_by     TEXT,
    revoked_reason TEXT,
    CONSTRAINT corrections_one_target CHECK (num_nonnulls(host_id, url_id) = 1),
    CONSTRAINT corrections_scope_matches_target CHECK ((url_id IS NOT NULL) = (scope = 'exact_url')),
    CONSTRAINT corrections_bounded CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '90 days'),
    CONSTRAINT corrections_revocation_complete CHECK (num_nonnulls(revoked_at, revoked_by, revoked_reason) IN (0, 3))
);
CREATE UNIQUE INDEX IF NOT EXISTS corrections_active_host ON intel.corrections(host_id)
    WHERE revoked_at IS NULL AND host_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS corrections_active_url ON intel.corrections(url_id)
    WHERE revoked_at IS NULL AND url_id IS NOT NULL;

-- Exactly which findings a false-positive correction reviewed. Anything listed,
-- relisted or changed afterwards is not in here and therefore counts again.
CREATE TABLE IF NOT EXISTS intel.correction_clears (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    correction_id         BIGINT NOT NULL REFERENCES intel.corrections(id),
    evidence_id           BIGINT REFERENCES intel.evidence(id),
    listed_at             TIMESTAMPTZ,
    cleared_correction_id BIGINT REFERENCES intel.corrections(id),
    CONSTRAINT clears_one_finding CHECK (num_nonnulls(evidence_id, cleared_correction_id) = 1),
    CONSTRAINT clears_evidence_version CHECK ((evidence_id IS NULL) = (listed_at IS NULL))
);
CREATE INDEX IF NOT EXISTS correction_clears_idx ON intel.correction_clears(correction_id);

-- The part of a hostname under which unrelated parties register names.
CREATE OR REPLACE FUNCTION intel.public_suffix(p_host TEXT)
RETURNS TEXT LANGUAGE plpgsql STABLE SET search_path = pg_catalog, intel AS $$
BEGIN
    RETURN (
    WITH names AS (
        SELECT i, array_to_string(l[i:], '.') AS name, array_to_string(l[i + 1:], '.') AS parent
          FROM (SELECT string_to_array(p_host, '.') AS l) AS s, generate_series(1, cardinality(s.l)) AS i
    )
    SELECT coalesce(
        (SELECT n.parent FROM names n
           JOIN intel.psl_rules r ON r.suffix = n.name AND r.kind = 'exception'
          ORDER BY n.i LIMIT 1),
        (SELECT n.name FROM names n
          WHERE EXISTS (SELECT 1 FROM intel.psl_rules r WHERE r.suffix = n.name AND r.kind = 'normal')
             OR EXISTS (SELECT 1 FROM intel.psl_rules r WHERE r.suffix = n.parent AND r.kind = 'wildcard')
          ORDER BY n.i LIMIT 1),
        (SELECT n.name FROM names n ORDER BY n.i DESC LIMIT 1))
    );
END $$;

CREATE OR REPLACE FUNCTION intel.is_shared_name(p_name TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SET search_path = pg_catalog, intel AS $$
BEGIN
    RETURN (
    SELECT EXISTS (SELECT 1 FROM intel.shared_suffixes s WHERE s.hostname = p_name)
        OR intel.public_suffix(p_name) = p_name
    );
END $$;

-- May a finding about p_listed reach p_host? Never across a public suffix or shared
-- platform, and never downwards at all until the suffix list has been loaded.
CREATE OR REPLACE FUNCTION intel.applies_to(p_listed TEXT, p_host TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SET search_path = pg_catalog, intel AS $$
BEGIN
    RETURN (
    SELECT p_listed = p_host OR (
        right(p_host, length(p_listed) + 1) = '.' || p_listed
        AND EXISTS (SELECT 1 FROM intel.psl_version)
        AND length(p_listed) > length(intel.public_suffix(p_host))
        AND NOT EXISTS (SELECT 1 FROM intel.shared_suffixes s
                         WHERE right('.' || p_host, length(s.hostname) + 1) = '.' || s.hostname
                           AND length(s.hostname) >= length(p_listed)))
    );
END $$;

CREATE OR REPLACE FUNCTION intel.corrections_guard()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
DECLARE v_name TEXT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.created_at := now();
        NEW.db_user := current_user;
        NEW.expires_at := coalesce(NEW.expires_at, now() +
            CASE WHEN NEW.action = 'false_positive' THEN INTERVAL '30 days' ELSE INTERVAL '90 days' END);
        IF NEW.scope = 'host_and_subdomains' THEN
            SELECT hostname INTO v_name FROM intel.hosts WHERE id = NEW.host_id;
            IF NOT EXISTS (SELECT 1 FROM intel.psl_version) OR intel.is_shared_name(v_name) THEN
                RAISE EXCEPTION 'subdomain scope is refused for shared platforms, public suffixes, or before the suffix list is loaded';
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
           AND to_jsonb(NEW) - ARRAY['revoked_at','revoked_by','revoked_reason']
             = to_jsonb(OLD) - ARRAY['revoked_at','revoked_by','revoked_reason'] THEN
            NEW.revoked_at := now();
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'corrections are append-only: revoke one and add a new one';
END $$;

CREATE OR REPLACE FUNCTION intel.record_clears()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
DECLARE v_name TEXT;
BEGIN
    IF NEW.action <> 'false_positive' THEN RETURN NULL; END IF;
    IF NEW.url_id IS NOT NULL THEN
        INSERT INTO intel.correction_clears(correction_id, evidence_id, listed_at)
        SELECT NEW.id, e.id, e.listed_at FROM intel.evidence e
         WHERE e.url_id = NEW.url_id AND e.removed_at IS NULL;
        RETURN NULL;
    END IF;
    -- Findings about this name or a parent of it. Separately listed subdomains stay.
    SELECT hostname INTO v_name FROM intel.hosts WHERE id = NEW.host_id;
    INSERT INTO intel.correction_clears(correction_id, evidence_id, listed_at)
    SELECT NEW.id, e.id, e.listed_at
      FROM intel.evidence e JOIN intel.hosts h ON h.id = e.host_id
     WHERE e.removed_at IS NULL
       AND (h.hostname = v_name OR right(v_name, length(h.hostname) + 1) = '.' || h.hostname);
    INSERT INTO intel.correction_clears(correction_id, cleared_correction_id)
    SELECT NEW.id, c.id
      FROM intel.corrections c JOIN intel.hosts h ON h.id = c.host_id
     WHERE c.action <> 'false_positive' AND c.revoked_at IS NULL AND c.id <> NEW.id
       AND (h.hostname = v_name OR right(v_name, length(h.hostname) + 1) = '.' || h.hostname);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION intel.refuse_change()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'this audit table is append-only';
END $$;

CREATE OR REPLACE TRIGGER corrections_guard BEFORE INSERT OR UPDATE OR DELETE ON intel.corrections
    FOR EACH ROW EXECUTE FUNCTION intel.corrections_guard();
CREATE OR REPLACE TRIGGER corrections_record AFTER INSERT ON intel.corrections
    FOR EACH ROW EXECUTE FUNCTION intel.record_clears();
CREATE OR REPLACE TRIGGER corrections_no_truncate BEFORE TRUNCATE ON intel.corrections
    FOR EACH STATEMENT EXECUTE FUNCTION intel.refuse_change();
CREATE OR REPLACE TRIGGER clears_append_only BEFORE UPDATE OR DELETE ON intel.correction_clears
    FOR EACH ROW EXECUTE FUNCTION intel.refuse_change();
CREATE OR REPLACE TRIGGER clears_no_truncate BEFORE TRUNCATE ON intel.correction_clears
    FOR EACH STATEMENT EXECUTE FUNCTION intel.refuse_change();

-- Dashboard helpers. Hostnames must be lowercase ASCII (xn-- for internationalised names).
CREATE OR REPLACE FUNCTION intel.add_correction(
    p_hostname TEXT, p_action TEXT, p_reason TEXT, p_by TEXT,
    p_scope TEXT DEFAULT 'exact_host', p_expires TIMESTAMPTZ DEFAULT NULL)
RETURNS BIGINT LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
DECLARE v_host BIGINT; v_id BIGINT; v_name TEXT := rtrim(lower(btrim(p_hostname)), '.');
BEGIN
    INSERT INTO intel.hosts(hostname) VALUES (v_name) ON CONFLICT (hostname) DO NOTHING;
    SELECT id INTO v_host FROM intel.hosts WHERE hostname = v_name;
    UPDATE intel.corrections SET revoked_at = now(), revoked_by = p_by, revoked_reason = 'superseded'
     WHERE host_id = v_host AND revoked_at IS NULL;
    INSERT INTO intel.corrections(host_id, action, scope, reason, created_by, expires_at)
    VALUES (v_host, p_action, p_scope, p_reason, p_by, p_expires) RETURNING id INTO v_id;
    RETURN v_id;
END $$;

-- p_url must be the stored canonical form: SELECT url_key FROM intel.urls;
CREATE OR REPLACE FUNCTION intel.add_url_correction(
    p_url TEXT, p_action TEXT, p_reason TEXT, p_by TEXT, p_expires TIMESTAMPTZ DEFAULT NULL)
RETURNS BIGINT LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
DECLARE v_url BIGINT; v_id BIGINT;
BEGIN
    SELECT id INTO v_url FROM intel.urls WHERE url_sha256 = sha256(convert_to(p_url, 'UTF8'));
    IF v_url IS NULL THEN RAISE EXCEPTION 'that exact URL is not in intel.urls'; END IF;
    UPDATE intel.corrections SET revoked_at = now(), revoked_by = p_by, revoked_reason = 'superseded'
     WHERE url_id = v_url AND revoked_at IS NULL;
    INSERT INTO intel.corrections(url_id, action, scope, reason, created_by, expires_at)
    VALUES (v_url, p_action, 'exact_url', p_reason, p_by, p_expires) RETURNING id INTO v_id;
    RETURN v_id;
END $$;

CREATE OR REPLACE FUNCTION intel.revoke_correction(p_id BIGINT, p_by TEXT, p_reason TEXT)
RETURNS VOID LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
BEGIN
    UPDATE intel.corrections SET revoked_at = now(), revoked_by = p_by, revoked_reason = p_reason
     WHERE id = p_id AND revoked_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'no active correction with that id'; END IF;
END $$;

-- Dashboard helper for a domain you have personally checked against an authoritative source.
CREATE OR REPLACE FUNCTION intel.add_official_domain(
    p_organisation TEXT, p_sector TEXT, p_hostname TEXT, p_source_url TEXT, p_by TEXT,
    p_scope TEXT DEFAULT 'exact_host')
RETURNS BIGINT LANGUAGE plpgsql SET search_path = pg_catalog, intel AS $$
DECLARE v_org BIGINT; v_host BIGINT; v_id BIGINT; v_name TEXT := rtrim(lower(btrim(p_hostname)), '.');
BEGIN
    IF p_source_url IS NULL OR p_source_url !~ '^https://' THEN
        RAISE EXCEPTION 'An https source URL proving the domain is official is required';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM intel.psl_version) THEN
        RAISE EXCEPTION 'Run one import first so the public suffix list is loaded';
    END IF;
    IF intel.is_shared_name(v_name) THEN
        RAISE EXCEPTION 'A shared platform or public suffix cannot be an official domain';
    END IF;
    INSERT INTO intel.organisations(name, sector) VALUES (p_organisation, p_sector)
    ON CONFLICT (name) DO NOTHING;
    SELECT id INTO v_org FROM intel.organisations WHERE name = p_organisation;
    INSERT INTO intel.hosts(hostname) VALUES (v_name) ON CONFLICT (hostname) DO NOTHING;
    SELECT id INTO v_host FROM intel.hosts WHERE hostname = v_name;
    INSERT INTO intel.official_domains(organisation_id, host_id, match_scope, verification_status,
                                       source_url, verified_by, verified_at, reassess_after)
    VALUES (v_org, v_host, p_scope, 'verified', p_source_url, p_by, now(), now() + INTERVAL '180 days')
    ON CONFLICT (organisation_id, host_id) DO UPDATE SET
        match_scope = EXCLUDED.match_scope, verification_status = 'verified',
        source_url = EXCLUDED.source_url, verified_by = EXCLUDED.verified_by,
        verified_at = EXCLUDED.verified_at, reassess_after = EXCLUDED.reassess_after
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;

-- The single classification rule for every engine. Returns exactly one row, never "safe".
-- Every applicable finding is collected, then the strongest wins; a weak finding can
-- never hide a confirmed one. By default only providers cleared for redistribution count.
CREATE OR REPLACE FUNCTION intel.classify(
    p_hostname TEXT, p_url_key TEXT DEFAULT NULL, p_include_internal BOOLEAN DEFAULT FALSE)
RETURNS TABLE (classification TEXT, basis TEXT, matched TEXT, providers TEXT[], stale BOOLEAN)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, intel AS $$
#variable_conflict use_column
DECLARE
    v_labels  TEXT[] := string_to_array(p_hostname, '.');
    v_names   TEXT[];
    v_url     BIGINT;
    v_reviews BIGINT[];
    v_hosts   BIGINT[];
BEGIN
    -- The seed guarantees at least one provider row. Seeing none means row level
    -- security is hiding the data, which must fail loudly, not answer "unknown".
    IF NOT EXISTS (SELECT 1 FROM intel.providers) THEN
        RAISE EXCEPTION 'intelligence tables are not readable by this database role';
    END IF;

    SELECT array_agg(array_to_string(v_labels[i:], '.') ORDER BY i)
      INTO v_names
      FROM generate_series(1, greatest(coalesce(array_length(v_labels, 1), 0) - 1, 0)) AS i;

    -- As an array so the evidence query below can use its indexes.
    v_hosts := ARRAY(SELECT h.id FROM intel.hosts h WHERE h.hostname = ANY (v_names));

    IF p_url_key IS NOT NULL THEN
        SELECT u.id INTO v_url FROM intel.urls u
         WHERE u.url_sha256 = sha256(convert_to(p_url_key, 'UTF8'));
    END IF;

    -- Active false-positive reviews that cover this query.
    SELECT coalesce(array_agg(c.id), ARRAY[]::BIGINT[]) INTO v_reviews
      FROM intel.corrections c LEFT JOIN intel.hosts h ON h.id = c.host_id
     WHERE c.action = 'false_positive' AND c.revoked_at IS NULL AND c.expires_at > now()
       AND (c.url_id = v_url
            OR h.hostname = p_hostname
            OR (c.scope = 'host_and_subdomains' AND intel.applies_to(h.hostname, p_hostname)));

    RETURN QUERY
    WITH evidence AS (
        SELECT e.host_id, e.url_id, e.classification, e.match_scope, p.slug,
               coalesce(e.last_seen_at, p.last_success_at) < now() - p.stale_after AS is_stale
          FROM intel.evidence e JOIN intel.providers p ON p.id = e.provider_id
         WHERE (e.url_id = v_url OR e.host_id = ANY (v_hosts))
           AND p.enabled AND e.removed_at IS NULL
           AND (p_include_internal OR p.redistribution_confirmed)
           AND least(e.expires_at, coalesce(e.last_seen_at, p.last_success_at) + p.evidence_ttl) > now()
           AND NOT EXISTS (SELECT 1 FROM intel.correction_clears k
                            WHERE k.correction_id = ANY (v_reviews)
                              AND k.evidence_id = e.id AND k.listed_at = e.listed_at)
    ), decisions AS (
        SELECT c.url_id, c.action, c.scope, h.hostname
          FROM intel.corrections c LEFT JOIN intel.hosts h ON h.id = c.host_id
         WHERE (c.url_id = v_url OR h.hostname = ANY (v_names))
           AND c.action <> 'false_positive' AND c.revoked_at IS NULL AND c.expires_at > now()
           AND NOT EXISTS (SELECT 1 FROM intel.correction_clears k
                            WHERE k.correction_id = ANY (v_reviews) AND k.cleared_correction_id = c.id)
    ), findings AS (
        -- Exact URL: analyst, then providers.
        SELECT p_url_key AS name, d.action AS grade, 'analyst_correction'::TEXT AS why,
               NULL::TEXT AS slug, FALSE AS is_stale, 10000 AS specificity
          FROM decisions d WHERE d.url_id = v_url
        UNION ALL
        SELECT p_url_key, CASE WHEN e.is_stale THEN 'suspicious' ELSE e.classification END,
               CASE WHEN e.is_stale THEN 'stale_provider_evidence' ELSE 'provider_url_evidence' END,
               e.slug, e.is_stale, 10000
          FROM evidence e WHERE e.url_id = v_url
        UNION ALL
        -- Hostname: analyst, with the scope the analyst chose.
        SELECT d.hostname, d.action, 'analyst_correction', NULL, FALSE, length(d.hostname)
          FROM decisions d
         WHERE d.hostname = p_hostname
            OR (d.scope = 'host_and_subdomains' AND intel.applies_to(d.hostname, p_hostname))
        UNION ALL
        -- Hostname: providers, capped to "suspicious" where certainty is not warranted.
        SELECT x.hostname,
               CASE WHEN x.why = 'provider_host_evidence' THEN x.classification ELSE 'suspicious' END,
               x.why, x.slug, x.is_stale, length(x.hostname)
          FROM (
            SELECT h.hostname, e.slug, e.classification, e.is_stale,
                   CASE
                     WHEN intel.is_shared_name(h.hostname) THEN 'shared_platform_listing'
                     WHEN EXISTS (SELECT 1 FROM intel.official_domains od
                                    JOIN intel.hosts oh ON oh.id = od.host_id
                                   WHERE od.verification_status = 'verified' AND od.reassess_after > now()
                                     AND (oh.hostname = h.hostname
                                          OR right(oh.hostname, length(h.hostname) + 1) = '.' || h.hostname
                                          OR (od.match_scope = 'host_and_subdomains'
                                              AND intel.applies_to(oh.hostname, h.hostname))))
                       THEN 'conflicts_with_official_domain'
                     WHEN e.is_stale THEN 'stale_provider_evidence'
                     ELSE 'provider_host_evidence'
                   END AS why
              FROM evidence e JOIN intel.hosts h ON h.id = e.host_id
             WHERE (h.hostname = p_hostname OR e.match_scope = 'host_and_subdomains')
               AND intel.applies_to(h.hostname, p_hostname)
          ) AS x
    )
    SELECT f.grade, f.why, f.name,
           coalesce(array_agg(DISTINCT f.slug) FILTER (WHERE f.slug IS NOT NULL), ARRAY[]::TEXT[]),
           bool_and(f.is_stale)
      FROM findings f
     GROUP BY f.grade, f.why, f.name, f.specificity
     ORDER BY (f.grade = 'confirmed_malicious') DESC, f.specificity DESC, bool_and(f.is_stale), f.why
     LIMIT 1;
    IF FOUND THEN RETURN; END IF;

    -- Verified identity (not a promise that every page is safe).
    RETURN QUERY
    SELECT 'verified_official_identity'::TEXT, 'verified_official_domain'::TEXT, h.hostname,
           ARRAY[]::TEXT[], FALSE
      FROM intel.official_domains od JOIN intel.hosts h ON h.id = od.host_id
     WHERE h.hostname = ANY (v_names)
       AND od.verification_status = 'verified' AND od.reassess_after > now()
       AND (h.hostname = p_hostname OR od.match_scope = 'host_and_subdomains')
       AND intel.applies_to(h.hostname, p_hostname)
     ORDER BY length(h.hostname) DESC
     LIMIT 1;
    IF FOUND THEN RETURN; END IF;

    RETURN QUERY SELECT 'unknown'::TEXT,
        CASE WHEN cardinality(v_reviews) > 0 THEN 'analyst_false_positive' ELSE 'no_evidence' END,
        NULL::TEXT, ARRAY[]::TEXT[], FALSE;
END $$;

-- Lock the schema down: not reachable by Supabase's browser-facing roles.
ALTER TABLE intel.providers        ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.hosts            ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.urls             ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.import_runs      ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.evidence         ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.evidence_events  ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.shared_suffixes  ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.psl_rules        ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.psl_version      ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.correction_clears ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.organisations    ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.official_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel.corrections      ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON SCHEMA intel FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA intel FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA intel FROM PUBLIC;
DO $$
DECLARE r TEXT;
BEGIN
    FOREACH r IN ARRAY ARRAY['anon','authenticated'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('REVOKE ALL ON SCHEMA intel FROM %I', r);
            EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA intel FROM %I', r);
            EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA intel FROM %I', r);
        END IF;
    END LOOP;
END $$;

-- Seed data. Terms checked at https://cert.pl/en/warning-list/ on 2026-12-27:
-- commercial use is permitted. Redistribution stays FALSE until you decide it is confirmed.
INSERT INTO intel.providers (slug, name, feed_url, terms_url, terms_checked_on,
                             commercial_use_confirmed, redistribution_confirmed, enabled, min_entries)
VALUES ('cert_pl', 'CERT Polska Warning List', 'https://hole.cert.pl/domains/v2/domains.txt',
        'https://cert.pl/en/warning-list/', DATE '2026-12-27', TRUE, FALSE, TRUE, 10000)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO intel.shared_suffixes (hostname)
SELECT name FROM unnest(ARRAY[
    'github.io','gitlab.io','pages.dev','workers.dev','r2.dev','trycloudflare.com',
    'vercel.app','netlify.app','web.app','firebaseapp.com','appspot.com','run.app',
    'herokuapp.com','onrender.com','azurewebsites.net','web.core.windows.net',
    'blob.core.windows.net','amazonaws.com','s3.amazonaws.com','cloudfront.net',
    'blogspot.com','wordpress.com','weebly.com','wixsite.com','webflow.io','framer.app',
    'framer.website','lovable.app','replit.app','glitch.me','square.site','godaddysites.com',
    'ngrok.io','ngrok-free.app','duckdns.org','eu.cc','sites.google.com','docs.google.com',
    'drive.google.com','storage.googleapis.com','forms.office.com',
    'fly.dev','surge.sh','myshopify.com','sharepoint.com','notion.site','translate.goog'
]) AS name
ON CONFLICT (hostname) DO NOTHING;

COMMIT;
