# DB access — exact one-liners (Node ≥ 22, built-in `node:sqlite`)

Run from bash in Kali WSL. Node ≥ 22 with built-in `node:sqlite` is available (Node v24 installed). The `sqlite3` CLI is also installed here (`/usr/bin/sqlite3`), but these one-liners use `node:sqlite` as the pipeline standard. Default DB path: `/home/abd0/Hackbot/hackbot.db`.

## Stored recon domains and subdomains for the current target

Use these in Phase 0 of `bbp-hunt` to pull previously stored recon data for the current target.

**`<TARGET_DOMAIN>` is the current target's domain** (lowercase hostname from `<TARGET_URL>`, without scheme, port, or path — e.g. `https://app.example.com/` → `app.example.com`; for a `www.` URL use the program's target domain, e.g. `www.example.com` → `example.com`). The target domain and all of its subdomains are authorized for the session. Host results contain **only** the target domain and its subdomains (dot-boundary matching, so `example.com` never matches `notexample.com`; sibling hosts and records from unrelated targets are excluded). A host discovered during a **parent-domain** recon run (e.g. `app.example.com` found in a run for `example.com`) is still returned when searching for that specific hostname.

### Stored recon runs/domains for the target

Returns stored recon runs whose domain is the target domain or one of its subdomains, plus any parent-domain run that contains a stored record for the target domain or its subdomains. Includes runs with 0 stored detailed assets (aggregate-only runs) for the target/subdomain domains.

```bash
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('/home/abd0/Hackbot/hackbot.db');const rows=db.prepare('SELECT r.id,r.domain,r.generated_at,r.subdomains,r.resolved,r.unresolved,r.web_hosts,(SELECT COUNT(*) FROM recon_assets a WHERE a.run_id=r.id) AS stored_assets FROM recon_runs r WHERE r.domain=? OR substr(r.domain, -length(?)-1)=char(46)||? OR (substr(?, -length(r.domain)-1)=char(46)||r.domain AND EXISTS (SELECT 1 FROM recon_assets a WHERE a.run_id=r.id AND (a.host=? OR substr(a.host, -length(?)-1)=char(46)||?))) ORDER BY r.id DESC').all('<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>');console.log('COUNT '+rows.length);for(const r of rows){console.log(JSON.stringify(r))}"
```

### Stored subdomains for the target (resolved hosts + IPs/services)

Reads `v_recon_frontend_assets` (all stored resolved assets, including DNS-only hosts with `services=0`) and returns the latest stored observation per host, whether the host was discovered in a run for the target domain itself or for a parent domain. Hosts whose DNS did not resolve are never stored individually — they appear only in `recon_runs` aggregate counts (`subdomains`, `unresolved`), so they are not returned here.

```bash
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('/home/abd0/Hackbot/hackbot.db');const rows=db.prepare('WITH candidate AS (SELECT v.host,v.domain,v.run_id,v.asset_id,v.ip_addresses,v.services,v.http_services,v.https_services,ROW_NUMBER() OVER (PARTITION BY v.host ORDER BY v.run_id DESC, v.asset_id DESC) AS rn FROM v_recon_frontend_assets v WHERE v.host=? OR substr(v.host, -length(?)-1)=char(46)||?) SELECT host,domain,run_id,ip_addresses,services,http_services,https_services FROM candidate WHERE rn=1 ORDER BY host').all('<TARGET_DOMAIN>','<TARGET_DOMAIN>','<TARGET_DOMAIN>');console.log('COUNT '+rows.length);for(const r of rows){console.log(r.host+' ['+r.ip_addresses+'] services='+r.services+' (http='+r.http_services+', https='+r.https_services+', run '+r.run_id+', '+r.domain+')')}"
```

- These queries are read-only; they never insert, update, or delete recon rows.
- If the recon tables/views are missing in an older DB, skip the lookup and continue the hunt normally (Phase 0 curl recon still runs).
- The returned hosts belong to the current target; pass them with their IP/service context to later phases.

## Request inventory for a webapp

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('/home/abd0/Hackbot/hackbot.db');const rows=db.prepare('SELECT h.id,h.method,e.path,h.status,h.query FROM http_requests h LEFT JOIN endpoints e ON h.endpoint_id=e.id WHERE e.webapp_id=<N> ORDER BY h.id').all();for(const r of rows){console.log(r.id,r.method,r.path+(r.query?('?'+r.query):''),'->',r.status)}"
```

(Requests link to a webapp through `endpoints.webapp_id` via `http_requests.endpoint_id`.)

## Vulnerability dump with truncation (persisted, then Read the file)

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('/home/abd0/Hackbot/hackbot.db');const rows=db.prepare('SELECT * FROM vulnerabilities WHERE webapp_id=<N> ORDER BY id').all();console.log('COUNT '+rows.length);for(const r of rows){console.log('---');for(const [k,v] of Object.entries(r)){const s=String(v).replace(/\n/g,'\\\\n');console.log(k+' :: '+(s.length>3500?s.slice(0,3500)+'...[truncated '+s.length+']':s))}}"
```

- The output is large; the harness persists it to a tool-results file. **Read that persisted file** for the full text before writing the findings report — the in-chat preview is truncated.
- `\\n` sequences in the dump are real newlines in the DB — restore them in the report.

## Integrity + counts

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('/home/abd0/Hackbot/hackbot.db');console.log(db.prepare('PRAGMA integrity_check').all());for(const t of ['webapps','endpoints','http_requests','credentials','js_files','vulnerabilities','recon_runs','recon_run_errors','recon_assets','recon_asset_ips','recon_http_services']){try{console.log(t,db.prepare('SELECT COUNT(*) c FROM '+t).get().c)}catch(e){console.log(t,'ERR')}}"
```

## Check a phase's work

- Provisioning: `SELECT id, account_name, auth_request, notes FROM credentials WHERE webapp_id=<N>`
- Exploration: `SELECT COUNT(*) FROM endpoints WHERE webapp_id=<N>` and `SELECT COUNT(*) FROM http_requests h JOIN endpoints e ON h.endpoint_id=e.id WHERE e.webapp_id=<N>` (the same counts include any endpoints/requests added by the optional Phase 2 `endpoint-fuzzer`)
- Testing: `SELECT id, severity, category, title, confidence, http_request_id FROM vulnerabilities WHERE webapp_id=<N> ORDER BY id`

## Schema conventions

### Hunt pipeline tables

- `webapps` — one row per target (`base_url`, notes)
- `endpoints` — unique endpoint paths (`webapp_id`, `path`, notes)
- `http_requests` — every captured request (`endpoint_id`, `method`, `query`, `req_headers`, `req_body`, `status`, `resp_headers`, `resp_body`, `duration_ms`, `created_at`); there is no `webapp_id` column — join `endpoints` via `endpoint_id` to filter by webapp
- `credentials` — auth state per webapp (`account_name`, `auth_request` string that replays to 200, `notes` with expiry)
- `js_files` — downloaded JS bundles with SHA-256
- `vulnerabilities` — findings (`webapp_id`, `http_request_id`, `related_request_ids`, `title`, `category`, `severity`, `confidence`, `status`, `description`, `reproduction`, `evidence`, `remediation`)

### Reconnaissance tables

All recon objects are additive; the hunt pipeline tables above are untouched by recon writes. Deleting a `recon_runs` row cascades to its errors, assets, IPs, and services.

- `recon_runs` — one row per recon run for a target domain (`domain`, `generated_at`, `created_at`, `providers` JSON array, and whole-run aggregate counts: `subdomains`, `resolved`, `unresolved`, `web_hosts`, `http_hosts`, `https_hosts`, `http_services`, `https_services`, `services`); aggregate counts include unresolved hosts that are not stored individually
- `recon_run_errors` — per-run stage failure (`run_id`, `stage`, `message`; primary key `(run_id, stage)`)
- `recon_assets` — detailed record for each resolved host (`run_id`, `host`, `sources` JSON array, `resolved` 0/1, `dns_status_code`, `dns_ttl`, `cnames` JSON array, `created_at`; unique `(run_id, host)`); unresolved hosts are never stored individually
- `recon_asset_ips` — IP addresses an asset resolved to (`asset_id`, `ip`, `record_type` `A` or `AAAA`; unique `(asset_id, ip, record_type)`)
- `recon_http_services` — observed HTTP/HTTPS services on an asset (`asset_id`, `url`, `scheme` `http` or `https`, `port`, `status_code`, `title`, `content_length`, `content_type`, `webserver`, `tech` JSON array, `ip`, `cdn_name`, `cdn_type`, `location`, `created_at`; unique `(asset_id, url)`)

### Reconnaissance views

Views are read-only projections over the recon tables (recreated on schema apply); use them for target/subdomain lookups and frontend display.

- `v_recon_frontend_assets` — one row per stored resolved asset (`run_id`, `domain`, `generated_at`, `asset_id`, `host`, `sources`, `ip_addresses` comma-joined, `ip_count`, `http_services`, `https_services`, `services`); includes DNS-only hosts with `services=0`
- `v_recon_frontend_services` — HTTP/HTTPS service rows for stored resolved assets (`run_id`, `domain`, `asset_id`, `host`, `service_id`, `url`, `scheme`, `port`, `status_code`, `title`, `content_length`, `content_type`, `webserver`, `tech`, `ip`, `cdn_name`, `cdn_type`, `location`)
- `v_recon_frontend_ips` — resolved IP rows for stored resolved assets (`run_id`, `domain`, `asset_id`, `host`, `ip`, `record_type`)
