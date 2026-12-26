# DB access — exact one-liners (Node ≥ 22, built-in `node:sqlite`)

Run from PowerShell. The `sqlite3` CLI is not installed — do not use it.

## Request inventory for a webapp

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('C:/hackbot/hackbot.db');const rows=db.prepare('SELECT h.id,h.method,e.path,h.status,h.query FROM http_requests h LEFT JOIN endpoints e ON h.endpoint_id=e.id WHERE h.webapp_id=<N> ORDER BY h.id').all();for(const r of rows){console.log(r.id,r.method,r.path+(r.query?('?'+r.query):''),'->',r.status)}"
```

(If requests link via `endpoint_id`, join as above; adjust to the actual schema.)

## Vulnerability dump with truncation (persisted, then Read the file)

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('C:/hackbot/hackbot.db');const rows=db.prepare('SELECT * FROM vulnerabilities WHERE webapp_id=<N> ORDER BY id').all();console.log('COUNT '+rows.length);for(const r of rows){console.log('---');for(const [k,v] of Object.entries(r)){const s=String(v).replace(/\n/g,'\\\\n');console.log(k+' :: '+(s.length>3500?s.slice(0,3500)+'...[truncated '+s.length+']':s))}}"
```

- The output is large; the harness persists it to a tool-results file. **Read that persisted file** for the full text before writing the findings report — the in-chat preview is truncated.
- `\\n` sequences in the dump are real newlines in the DB — restore them in the report.

## Integrity + counts

```powershell
node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync('C:/hackbot/hackbot.db');console.log(db.prepare('PRAGMA integrity_check').all());for(const t of ['webapps','endpoints','http_requests','credentials','js_files','vulnerabilities']){try{console.log(t,db.prepare('SELECT COUNT(*) c FROM '+t).get().c)}catch(e){console.log(t,'ERR')}}"
```

## Check a phase's work

- Provisioning: `SELECT id, account, auth_request, notes FROM credentials WHERE webapp_id=<N>`
- Exploration: `SELECT COUNT(*) FROM endpoints WHERE webapp_id=<N>` and `SELECT COUNT(*) FROM http_requests WHERE webapp_id=<N>`
- Testing: `SELECT id, severity, category, title, confidence, http_request_id FROM vulnerabilities WHERE webapp_id=<N> ORDER BY id`

## Schema conventions

- `webapps` — one row per target (`base_url`, notes)
- `endpoints` — unique endpoint paths (`webapp_id`, `path`, notes)
- `http_requests` — every captured request (`webapp_id`, `endpoint_id`, `method`, `query`, `request_body`, `request_headers`, `status`, `response_headers`, `response_body`, `duration`)
- `credentials` — auth state per webapp (`auth_request` string that replays to 200, `notes` with expiry)
- `js_files` — downloaded JS bundles with SHA-256
- `vulnerabilities` — findings (`webapp_id`, `http_request_id`, `related_request_ids`, `title`, `category`, `severity`, `confidence`, `status`, `description`, `reproduction`, `evidence`, `remediation`)
