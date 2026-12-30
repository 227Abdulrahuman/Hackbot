-- Hackbot database schema
-- Note: run "PRAGMA foreign_keys = ON;" on every connection so cascades/links are enforced.

PRAGMA journal_mode = WAL;

-- A web application, identified by its base URL (no trailing slash), e.g. https://example.com
CREATE TABLE IF NOT EXISTS webapps (
    id          INTEGER PRIMARY KEY,
    base_url    TEXT NOT NULL UNIQUE
                CHECK (base_url NOT LIKE '%/' AND (base_url LIKE 'http://%' OR base_url LIKE 'https://%')),
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- An endpoint (path) of a web app, e.g. /api/users
CREATE TABLE IF NOT EXISTS endpoints (
    id          INTEGER PRIMARY KEY,
    webapp_id   INTEGER NOT NULL REFERENCES webapps(id) ON DELETE CASCADE,
    path        TEXT NOT NULL CHECK (path LIKE '/%'),
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (webapp_id, path)
);

-- HTTP requests (and their responses) belonging to an endpoint
CREATE TABLE IF NOT EXISTS http_requests (
    id            INTEGER PRIMARY KEY,
    endpoint_id   INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    method        TEXT NOT NULL,
    query         TEXT,                 -- query string without the leading '?'
    req_headers   TEXT,                 -- JSON array of [name, value] pairs
    req_body      BLOB,
    status        INTEGER,
    resp_headers  TEXT,                 -- JSON array of [name, value] pairs
    resp_body     BLOB,
    duration_ms   INTEGER,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_http_requests_endpoint ON http_requests(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_http_requests_status   ON http_requests(status);

-- JavaScript files of a web app, with their content
CREATE TABLE IF NOT EXISTS js_files (
    id          INTEGER PRIMARY KEY,
    webapp_id   INTEGER NOT NULL REFERENCES webapps(id) ON DELETE CASCADE,
    url         TEXT NOT NULL,          -- full URL of the .js file
    content     TEXT NOT NULL,
    sha256      TEXT,
    fetched_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (webapp_id, url)
);

-- Test accounts of a web app, each with an authenticated request
CREATE TABLE IF NOT EXISTS credentials (
    id            INTEGER PRIMARY KEY,
    webapp_id     INTEGER NOT NULL REFERENCES webapps(id) ON DELETE CASCADE,
    account_name  TEXT NOT NULL,
    auth_request  TEXT NOT NULL,        -- raw authenticated HTTP request (with its cookie / token)
    notes         TEXT,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (webapp_id, account_name)
);

-- Vulnerabilities found by the vuln-tester
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id              INTEGER PRIMARY KEY,
    webapp_id       INTEGER NOT NULL REFERENCES webapps(id) ON DELETE CASCADE,
    http_request_id INTEGER REFERENCES http_requests(id) ON DELETE SET NULL,
    related_request_ids TEXT,           -- JSON array of related http_requests.id
    title           TEXT NOT NULL,
    category        TEXT,
    severity        TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    confidence      TEXT NOT NULL DEFAULT 'confirmed' CHECK (confidence IN ('confirmed','tentative')),
    status          TEXT NOT NULL DEFAULT 'open',
    description     TEXT NOT NULL,
    reproduction    TEXT NOT NULL,      -- reproduction steps
    evidence        TEXT,
    remediation     TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (webapp_id, title)
);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_request  ON vulnerabilities(http_request_id);

-- ===========================================================================
-- Recon discovery run reporting (additive extension; existing tables above
-- are left untouched).
-- ===========================================================================

-- One row per recon discovery run for a target domain. Aggregate statistics
-- mirror Inventory.summary() for the WHOLE run, including assets excluded from
-- detailed storage, so excluded assets remain represented only by these
-- aggregates (and recon_run_errors).
CREATE TABLE IF NOT EXISTS recon_runs (
    id              INTEGER PRIMARY KEY,
    domain          TEXT NOT NULL,
    generated_at    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    providers       TEXT NOT NULL DEFAULT '[]',   -- JSON array of provider names
    subdomains      INTEGER NOT NULL DEFAULT 0,
    resolved        INTEGER NOT NULL DEFAULT 0,
    unresolved      INTEGER NOT NULL DEFAULT 0,
    web_hosts       INTEGER NOT NULL DEFAULT 0,
    http_hosts      INTEGER NOT NULL DEFAULT 0,
    https_hosts     INTEGER NOT NULL DEFAULT 0,
    http_services   INTEGER NOT NULL DEFAULT 0,
    https_services  INTEGER NOT NULL DEFAULT 0,
    services        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_recon_runs_domain ON recon_runs(domain, generated_at);

-- Errors recorded during a recon run (e.g. provider:subfinder, dns, http).
CREATE TABLE IF NOT EXISTS recon_run_errors (
    run_id      INTEGER NOT NULL REFERENCES recon_runs(id) ON DELETE CASCADE,
    stage       TEXT NOT NULL,
    message     TEXT NOT NULL,
    PRIMARY KEY (run_id, stage)
);

-- Detailed asset records are stored ONLY for assets that resolved to at least
-- one IP address and have at least one observed HTTP/HTTPS service. Other
-- hostnames from a run are deliberately not persisted individually.
CREATE TABLE IF NOT EXISTS recon_assets (
    id                INTEGER PRIMARY KEY,
    run_id            INTEGER NOT NULL REFERENCES recon_runs(id) ON DELETE CASCADE,
    host              TEXT NOT NULL,
    sources           TEXT NOT NULL DEFAULT '[]',  -- JSON array of provider names
    resolved          INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),
    dns_status_code   TEXT,
    dns_ttl           INTEGER,
    cnames            TEXT NOT NULL DEFAULT '[]',  -- JSON array of CNAME targets
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (run_id, host)
);
CREATE INDEX IF NOT EXISTS idx_recon_assets_run      ON recon_assets(run_id);
CREATE INDEX IF NOT EXISTS idx_recon_assets_host     ON recon_assets(host);

-- IP addresses (A / AAAA records) that an asset resolved to.
CREATE TABLE IF NOT EXISTS recon_asset_ips (
    id          INTEGER PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES recon_assets(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    record_type TEXT NOT NULL CHECK (record_type IN ('A', 'AAAA')),
    UNIQUE (asset_id, ip, record_type)
);
CREATE INDEX IF NOT EXISTS idx_recon_asset_ips_asset ON recon_asset_ips(asset_id);

-- HTTP/HTTPS services observed on an asset.
CREATE TABLE IF NOT EXISTS recon_http_services (
    id              INTEGER PRIMARY KEY,
    asset_id        INTEGER NOT NULL REFERENCES recon_assets(id) ON DELETE CASCADE,
    url             TEXT NOT NULL,
    scheme          TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    port            INTEGER,
    status_code     INTEGER,
    title           TEXT,
    content_length  INTEGER,
    content_type    TEXT,
    webserver       TEXT,
    tech            TEXT NOT NULL DEFAULT '[]',    -- JSON array
    ip              TEXT,
    cdn_name        TEXT,
    cdn_type        TEXT,
    location        TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (asset_id, url)
);
CREATE INDEX IF NOT EXISTS idx_recon_http_services_asset  ON recon_http_services(asset_id);
CREATE INDEX IF NOT EXISTS idx_recon_http_services_scheme ON recon_http_services(scheme);

-- ---------------------------------------------------------------------------
-- Frontend-ready views. These expose ONLY assets that resolved to at least one
-- IP address and have at least one observed HTTP/HTTPS service. The future
-- frontend should query these views rather than the base tables so incomplete
-- assets are never displayed. (Persistence also enforces the same conditions
-- when writing detailed records; excluded assets exist only in run aggregates.)
-- ---------------------------------------------------------------------------

-- One row per displayable asset with aggregated IPs and service counts.
CREATE VIEW IF NOT EXISTS v_recon_frontend_assets AS
SELECT
    r.id            AS run_id,
    r.domain        AS domain,
    r.generated_at  AS generated_at,
    a.id            AS asset_id,
    a.host          AS host,
    a.sources       AS sources,
    (
        SELECT group_concat(ip, ', ')
        FROM (
            SELECT DISTINCT i.ip AS ip
            FROM recon_asset_ips AS i
            WHERE i.asset_id = a.id
            ORDER BY i.record_type, i.ip
        )
    )               AS ip_addresses,
    (SELECT COUNT(*) FROM recon_asset_ips AS i WHERE i.asset_id = a.id) AS ip_count,
    (SELECT COUNT(*) FROM recon_http_services AS s
        WHERE s.asset_id = a.id AND s.scheme = 'http')  AS http_services,
    (SELECT COUNT(*) FROM recon_http_services AS s
        WHERE s.asset_id = a.id AND s.scheme = 'https') AS https_services,
    (SELECT COUNT(*) FROM recon_http_services AS s
        WHERE s.asset_id = a.id)                        AS services
FROM recon_assets AS a
JOIN recon_runs AS r ON r.id = a.run_id
WHERE EXISTS (
      SELECT 1 FROM recon_asset_ips AS i WHERE i.asset_id = a.id
  )
  AND EXISTS (
      SELECT 1 FROM recon_http_services AS s
      WHERE s.asset_id = a.id AND s.scheme IN ('http', 'https')
  );

-- Observed HTTP/HTTPS services for displayable assets.
CREATE VIEW IF NOT EXISTS v_recon_frontend_services AS
SELECT
    r.id           AS run_id,
    r.domain       AS domain,
    a.id           AS asset_id,
    a.host         AS host,
    s.id           AS service_id,
    s.url          AS url,
    s.scheme       AS scheme,
    s.port         AS port,
    s.status_code  AS status_code,
    s.title        AS title,
    s.content_length AS content_length,
    s.content_type AS content_type,
    s.webserver    AS webserver,
    s.tech         AS tech,
    s.ip           AS ip,
    s.cdn_name     AS cdn_name,
    s.cdn_type     AS cdn_type,
    s.location     AS location
FROM recon_assets AS a
JOIN recon_runs AS r ON r.id = a.run_id
JOIN recon_http_services AS s ON s.asset_id = a.id
WHERE EXISTS (
      SELECT 1 FROM recon_asset_ips AS i WHERE i.asset_id = a.id
  )
  AND s.scheme IN ('http', 'https');

-- Resolved IP addresses for displayable assets.
CREATE VIEW IF NOT EXISTS v_recon_frontend_ips AS
SELECT
    r.id      AS run_id,
    r.domain  AS domain,
    a.id      AS asset_id,
    a.host    AS host,
    i.ip      AS ip,
    i.record_type AS record_type
FROM recon_assets AS a
JOIN recon_runs AS r ON r.id = a.run_id
JOIN recon_asset_ips AS i ON i.asset_id = a.id
WHERE EXISTS (
      SELECT 1 FROM recon_http_services AS s
      WHERE s.asset_id = a.id AND s.scheme IN ('http', 'https')
  );
