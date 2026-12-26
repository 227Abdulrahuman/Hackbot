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
