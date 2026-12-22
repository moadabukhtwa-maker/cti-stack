CREATE TABLE IF NOT EXISTS seen (
  connector text NOT NULL, scope text NOT NULL DEFAULT '', key text NOT NULL,
  fingerprint text NOT NULL, first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connector, scope, key));
CREATE TABLE IF NOT EXISTS runs (
  id bigserial PRIMARY KEY, connector text NOT NULL, started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz, new_items int NOT NULL DEFAULT 0, error text);
-- No secret column on purpose: passwords and hashes are reduced to `kind` before they get here.
CREATE TABLE IF NOT EXISTS exposures (
  id bigserial PRIMARY KEY, email text NOT NULL, domain text NOT NULL, source text NOT NULL, breach text NOT NULL,
  breach_date date, kind text NOT NULL CHECK (kind IN ('none','hash','plaintext','stealer')),
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE (email, breach, kind));
CREATE INDEX IF NOT EXISTS exposures_domain ON exposures(domain);
CREATE TABLE IF NOT EXISTS alerts (
  id bigserial PRIMARY KEY, dedupe_key text UNIQUE NOT NULL, source text NOT NULL,
  severity int NOT NULL CHECK (severity BETWEEN 0 AND 100), title text NOT NULL, detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(), notified_at timestamptz, acked_at timestamptz, acked_by text);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts(created_at DESC) WHERE acked_at IS NULL;
-- Lite mode adds its own tables at startup (LITE_SCHEMA in app/cti/common.py).
