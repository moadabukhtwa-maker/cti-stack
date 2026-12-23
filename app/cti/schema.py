"""Database schema. Every statement is safe to run again, so upgrades happen on start."""
SCHEMA = r"""
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE TABLE IF NOT EXISTS stix_objects (id text PRIMARY KEY, type text NOT NULL, name text NOT NULL, data jsonb NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now());
ALTER TABLE stix_objects ADD COLUMN IF NOT EXISTS event_date date;
CREATE INDEX IF NOT EXISTS stix_recent ON stix_objects(last_seen DESC);
CREATE INDEX IF NOT EXISTS stix_event ON stix_objects(event_date DESC, type);
CREATE INDEX IF NOT EXISTS stix_type ON stix_objects(type);
CREATE INDEX IF NOT EXISTS stix_name ON stix_objects USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS stix_lname ON stix_objects(lower(name));
CREATE TABLE IF NOT EXISTS edges (source text NOT NULL, target text NOT NULL, type text NOT NULL, PRIMARY KEY (source, target, type));
CREATE INDEX IF NOT EXISTS edges_target ON edges(target);
UPDATE stix_objects SET event_date=left(coalesce(data->>'published',data->>'created'),10)::date
  WHERE event_date IS NULL AND coalesce(data->>'published',data->>'created') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}';
INSERT INTO edges SELECT s.id, r, 'mentions' FROM stix_objects s, jsonb_array_elements_text(s.data->'object_refs') r
  WHERE s.type='report' ON CONFLICT DO NOTHING;
UPDATE stix_objects SET data=data||jsonb_build_object('x_cti_kind', CASE
    WHEN data->>'pattern' LIKE '[ipv4%' THEN 'ipv4' WHEN data->>'pattern' LIKE '[domain%' THEN 'domain' WHEN data->>'pattern' LIKE '[url%' THEN 'url'
    WHEN data->>'pattern' LIKE '%MD5%' THEN 'md5' WHEN data->>'pattern' LIKE '%SHA-1%' THEN 'sha1' ELSE 'sha256' END)
  WHERE type='indicator' AND NOT data ? 'x_cti_kind';

-- vulnerability prioritisation
CREATE TABLE IF NOT EXISTS epss (cve text PRIMARY KEY, score real NOT NULL, percentile real NOT NULL);
CREATE TABLE IF NOT EXISTS exploits (cve text NOT NULL, source text NOT NULL, ref text NOT NULL, title text NOT NULL, url text NOT NULL, PRIMARY KEY (cve, source, ref));
CREATE TABLE IF NOT EXISTS affected (object_id text NOT NULL, words text NOT NULL, ranges jsonb NOT NULL, PRIMARY KEY (object_id, words));
CREATE INDEX IF NOT EXISTS affected_words ON affected USING gin (words gin_trgm_ops);
CREATE TABLE IF NOT EXISTS vuln (id text PRIMARY KEY, cve text NOT NULL, title text, cvss real, epss real, kev bool NOT NULL, ransomware bool NOT NULL,
  exploits int NOT NULL, published date, kev_added date, kev_due date, priority int NOT NULL);
CREATE INDEX IF NOT EXISTS vuln_priority ON vuln(priority DESC, published DESC);
CREATE TABLE IF NOT EXISTS stack (id serial PRIMARY KEY, vendor text NOT NULL, product text NOT NULL, version text NOT NULL DEFAULT '', note text NOT NULL DEFAULT '',
  added_by text, added_at timestamptz NOT NULL DEFAULT now(), UNIQUE (vendor, product, version));
CREATE TABLE IF NOT EXISTS stack_hits (stack_id int NOT NULL REFERENCES stack ON DELETE CASCADE, object_id text NOT NULL, state text NOT NULL, PRIMARY KEY (stack_id, object_id));
CREATE INDEX IF NOT EXISTS stack_hits_object ON stack_hits(object_id);

-- detection rules, ransomware, brand
CREATE TABLE IF NOT EXISTS detections (id text PRIMARY KEY, title text NOT NULL, level text, status text, description text, author text, logsource text,
  techniques text[] NOT NULL, cves text[] NOT NULL, path text NOT NULL, body text NOT NULL);
CREATE INDEX IF NOT EXISTS detections_tech ON detections USING gin (techniques);
CREATE INDEX IF NOT EXISTS detections_cve ON detections USING gin (cves);
CREATE TABLE IF NOT EXISTS victims (id text PRIMARY KEY, name text NOT NULL, grp text NOT NULL, country text, sector text, website text, discovered timestamptz,
  description text, url text);
CREATE INDEX IF NOT EXISTS victims_date ON victims(discovered DESC);
CREATE TABLE IF NOT EXISTS assets (domain text PRIMARY KEY, authorization_note text NOT NULL, added_by text, added_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS lookalikes (domain text PRIMARY KEY, asset text NOT NULL, technique text NOT NULL, ip text, first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(), status text NOT NULL DEFAULT 'new', note text NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS surface (id bigserial PRIMARY KEY, source text NOT NULL, domain text NOT NULL, host text NOT NULL, ip text NOT NULL, port int NOT NULL, what text NOT NULL,
  severity int NOT NULL, detail text NOT NULL DEFAULT '', cves text[] NOT NULL DEFAULT '{}', link text NOT NULL DEFAULT '', first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(), UNIQUE (source, host, ip, port, what));
CREATE TABLE IF NOT EXISTS watch (id serial PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('keyword','country','sector')), term text NOT NULL,
  severity int NOT NULL DEFAULT 70, added_by text, added_at timestamptz NOT NULL DEFAULT now(), UNIQUE (kind, term));

-- team
CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, username text UNIQUE NOT NULL, pw text NOT NULL, role text NOT NULL CHECK (role IN ('admin','analyst','viewer')),
  active bool NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), last_login timestamptz);
CREATE TABLE IF NOT EXISTS sessions (hash text PRIMARY KEY, user_id int NOT NULL REFERENCES users ON DELETE CASCADE, expires timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS api_tokens (id serial PRIMARY KEY, name text NOT NULL, hash text UNIQUE NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  last_used timestamptz, revoked_at timestamptz);
CREATE TABLE IF NOT EXISTS audit (id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL, detail text NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value text NOT NULL);
CREATE TABLE IF NOT EXISTS verdicts (object_id text PRIMARY KEY, verdict text NOT NULL CHECK (verdict IN ('false_positive','confirmed')), note text NOT NULL DEFAULT '',
  by text NOT NULL, at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS cases (id serial PRIMARY KEY, title text NOT NULL, status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','waiting','closed')),
  priority text NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high','critical')), tlp text NOT NULL DEFAULT 'amber' CHECK (tlp IN ('clear','green','amber','amber+strict','red')),
  assignee text, summary text NOT NULL DEFAULT '', created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), closed_at timestamptz);
CREATE TABLE IF NOT EXISTS case_objects (case_id int NOT NULL REFERENCES cases ON DELETE CASCADE, object_id text NOT NULL, added_by text NOT NULL, added_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (case_id, object_id));
CREATE TABLE IF NOT EXISTS case_notes (id bigserial PRIMARY KEY, case_id int NOT NULL REFERENCES cases ON DELETE CASCADE, author text NOT NULL, body text NOT NULL, at timestamptz NOT NULL DEFAULT now());
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS case_id int;
CREATE TABLE IF NOT EXISTS enrich_cache (provider text NOT NULL, value text NOT NULL, data jsonb NOT NULL, at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (provider, value));
CREATE TABLE IF NOT EXISTS file_reports (id bigserial PRIMARY KEY, name text NOT NULL, sha256 text NOT NULL, bytes bigint NOT NULL, by text NOT NULL,
  at timestamptz NOT NULL DEFAULT now(), summary jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS run_requests (connector text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now());

-- national CERT: organisations, notices, follow-up
CREATE TABLE IF NOT EXISTS orgs (id serial PRIMARY KEY, name text NOT NULL, name_ar text NOT NULL DEFAULT '', sector text NOT NULL DEFAULT 'Other', importance int NOT NULL DEFAULT 2 CHECK (importance BETWEEN 1 AND 3),
  contact text NOT NULL DEFAULT '', email text NOT NULL DEFAULT '', phone text NOT NULL DEFAULT '', active bool NOT NULL DEFAULT true, added_by text, added_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS orgs_name ON orgs(lower(name));
CREATE TABLE IF NOT EXISTS org_domains (domain text PRIMARY KEY, org_id int NOT NULL REFERENCES orgs ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS notices (id serial PRIMARY KEY, org_id int NOT NULL REFERENCES orgs, file_name text NOT NULL, sha256 text NOT NULL, sources int NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','sent','confirmed','fixed','cancelled')), tlp text NOT NULL DEFAULT 'amber+strict', due date, text_ar text, text_en text, created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), sent_at timestamptz, confirmed_at timestamptz, fixed_at timestamptz, UNIQUE (org_id, sha256));
-- No password column on purpose: only whether it was readable, and why it is weak.
CREATE TABLE IF NOT EXISTS notice_accounts (notice_id int NOT NULL REFERENCES notices ON DELETE CASCADE, account text NOT NULL, why text NOT NULL, readable bool NOT NULL, weak text NOT NULL, sites text[] NOT NULL,
  files int NOT NULL, privileged bool NOT NULL, back bool NOT NULL, PRIMARY KEY (notice_id, account));
CREATE INDEX IF NOT EXISTS notice_accounts_account ON notice_accounts(account);
CREATE TABLE IF NOT EXISTS notice_log (id bigserial PRIMARY KEY, notice_id int NOT NULL REFERENCES notices ON DELETE CASCADE, at timestamptz NOT NULL DEFAULT now(), by text NOT NULL, action text NOT NULL, note text NOT NULL DEFAULT '');
-- Checks of hacked servers: findings only, never the evidence.
CREATE TABLE IF NOT EXISTS incidents (id serial PRIMARY KEY, name text NOT NULL, org_id int REFERENCES orgs, by text NOT NULL, at timestamptz NOT NULL DEFAULT now(), status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','reported','fixed')),
  tlp text NOT NULL DEFAULT 'amber+strict', data jsonb NOT NULL, attackers text[] NOT NULL DEFAULT '{}', text_ar text, text_en text, case_id int REFERENCES cases ON DELETE SET NULL);
CREATE INDEX IF NOT EXISTS incidents_attackers ON incidents USING gin (attackers);
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_new text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last bigint NOT NULL DEFAULT 0;

-- IOC score: reported confidence, plus 10 per extra source, halved after each half-life without a new report.
CREATE OR REPLACE FUNCTION ioc_score(d jsonb, seen date) RETURNS int LANGUAGE sql STABLE AS $$
  SELECT greatest(0, least(100, round((coalesce((d->>'confidence')::numeric, 50) + 10*greatest(coalesce(jsonb_array_length(d->'x_cti_sources'), 1)-1, 0))
    * power(0.5, greatest(0, current_date - coalesce(left(d->>'x_cti_last_reported',10)::date, seen))::numeric
      / CASE d->>'x_cti_kind' WHEN 'ipv4' THEN 14 WHEN 'url' THEN 14 WHEN 'domain' THEN 30 ELSE 365 END))))::int $$;
"""
