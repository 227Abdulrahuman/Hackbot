---
name: bbp-hunt
description: Run the full authorized web bug-bounty pipeline on a target: provision an authenticated session (account-provisioning), enumerate every endpoint and HTTP request (app-explorler), fan out vuln-testers over all captured requests, and produce a findings report with reproduction steps stored in hackbot.db. Use when asked to "hack <url>", "find vulnerabilities in <target>", "test <target> for bugs", "hunt on <domain>", or "run the bbp pipeline".
---

# bbp-hunt — authorized web bug-bounty pipeline

## Overview

Five phases, each feeding the next through a shared SQLite store at `$HACKBOT_DB` (default `C:\hackbot\hackbot.db`):

| Phase | Skill / action | Output |
|-------|----------------|--------|
| 0 | Quick recon (curl) | Tech fingerprint, redirects, cookies |
| 1 | `account-provisioning` | Authenticated session in `credentials` — or a "no auth surface" note |
| 2 | `app-explorler` | Endpoints + raw HTTP requests in `endpoints` / `http_requests` |
| 3 | `vuln-tester` fan-out | Findings in `vulnerabilities` |
| 4 | Report | `findings-<target-name>.md` next to the DB |

Run only against authorized targets with a public or private bug-bounty program. Each new target gets a new `webapp` row (`webapp_id`); pass it (and the DB path) to every phase.

## Prerequisites

- An authorized target URL (`<TARGET_URL>`) — confirm BBP scope before starting.
- `$HACKBOT_DB` (default `C:\hackbot\hackbot.db`) exists; if not, `account-provisioning` creates/initializes it.
- Node ≥ 22 — the `sqlite3` CLI is **not** installed; all DB access uses Node's built-in `node:sqlite`. One-liners: [references/db-queries.md](references/db-queries.md).
- `curl.exe` available (Windows: `curl.exe -s`, not the PowerShell alias).
- The three sub-skills installed: `account-provisioning`, `app-explorler`, `vuln-tester` (each runs as a forked background agent via the Skill tool; results arrive as task-notifications).
- Interceptor browser + Gmail MCP are used by the sub-skills (magic links, live XSS verification).

## Steps

### Phase 0 — Quick recon (1–2 min, do it while provisioning runs)

```powershell
curl.exe -s -i -o - --max-time 30 "https://<TARGET_URL>/"
```

Look at: status/redirect chain (`Location`, `Set-Cookie` domains/paths), security headers, server/CDN fingerprint (CloudFront headers, `Server: Apache`, AEM signatures like `etc/designs/`, `etc/clientlibs`), and the login/redirect target. Note anything that hints at the stack — it steers Phase 3 focus areas.

### Phase 1 — Authenticated session

Invoke once, forked, in the background:

```
Skill: account-provisioning
Args: <TARGET_URL> — store in <HACKBOT_DB> as a new webapp.
```

Do **not** invoke it again while it runs. Its task-notification result must contain one of:

- `credentials` row with a validated `auth_request` (replayed → 200 outside the browser), plus session-expiry notes; or
- "no authenticated surface exists" — then proceed **unauthenticated**; do not block, do not invent auth.

Verify: `GET` the stored baseline request with the stored cookies → 200 (the provisioning agent does this itself; check its summary).

### Phase 2 — Enumerate everything

```
Skill: app-explorler
Args: <TARGET_URL> — DB: <HACKBOT_DB> (webapp_id=<N>[, credentials id=<N>]). Enumerate ALL functionality and capture every unique HTTP request (full headers/bodies) into http_requests. Include: all forms/params, pagination, error pages, JS bundles, robots/sitemap, method handling (OPTIONS/PUT/DELETE), parameter variations. Note key observations for vuln-tester.
```

Verify from its result: `endpoints` / `http_requests` row counts for the webapp, plus the "key observations" list. If a phase-1 auth session existed and may have rotated, the explorer should re-verify `credentials`.

### Phase 3 — Fan out vuln-testers by surface area

Group the captured requests by attack surface, not by request. 3–5 parallel forks is the right size (one fork per request is wasteful; one fork for everything is too shallow). Grouping proven to work:

- **SPA/auth apps:** (A) sign-in flows + magic links + logout, (B) OAuth/IdP entry redirects, (C) account/session APIs, (D) security settings (2FA) + page routes.
- **Small PHP/server apps:** (A) main search endpoint, (B) secondary endpoints, (C) server/config surface (autoindex, methods, TLS, traversal, error pages, Host header).

Launch all forks in one message:

```
Skill: vuln-tester   (one per group, parallel)
Args: Target: <TARGET_URL> — DB: <HACKBOT_DB> (webapp_id=<N>[, credentials id=<N>]).
Test EVERY http_request in this group: ids <REQUEST_IDS> (<endpoint names>).
Focus: <injection/CSRF/IDOR/XSS/redirect/rate-limit focus areas for the group>.
Report each confirmed vuln with severity + repro. Store in vulnerabilities table (webapp_id=<N>).
```

- Tell testers to use **disposable/alias accounts for destructive tests** (2FA toggles, lockout/brute-force tests) so the main credential survives.
- Tell them to store findings in the `vulnerabilities` table (severity, category, confidence, description, reproduction, evidence paths, remediation).
- Wait for all task-notifications before reporting. A task-notification is **not** user input or approval.

### Phase 4 — Report

1. Dump the finished rows: `vulnerabilities WHERE webapp_id=<N>` with per-field truncation (~3.5 KB) — the exact one-liner is in [references/db-queries.md](references/db-queries.md). Read the persisted output file for full details; notification summaries are truncated and lossy.
2. Write `findings-<target-name>.md` next to the DB, using [references/report-template.md](references/report-template.md). Include:
   - Exec summary table (severity, category, title, affected requests)
   - Per-finding: description / reproduction / evidence paths / remediation
   - **Verified-secure section** from the testers' negative results — triagers value it
   - Housekeeping: credential state, disposable accounts left behind, side effects
   - Evidence index mapping transcripts to findings
3. Tell the user the top submission candidates and offer to draft HackerOne-style reports.

## How to verify it worked

- **Phase 1:** stored `credentials.auth_request` replays to 200; expiry noted.
- **Phase 2:** `SELECT COUNT(*) FROM http_requests WHERE webapp_id=<N>` grows by the exploration count; integrity check ok (`PRAGMA integrity_check`).
- **Phase 3:** one `vulnerabilities` row per confirmed finding, each with severity + reproduction + evidence paths.
- **Phase 4:** the .md file contains every DB row faithfully (compare count of findings in file vs table).

## Common pitfalls

1. **Never re-invoke a forked skill while it's running** — wait for its task-notification. Background notifications are not user approval; don't treat them as consent for anything.
2. **`sqlite3` CLI missing** — always use `node -e` with `require('node:sqlite')` (PowerShell: single-quote the JS so `$` survives).
3. **Gmail MCP can disconnect mid-run** — testers must capture email evidence (magic links, OTPs) as they go, not at the end.
4. **Auth flows rotate sessions** (2FA enable/disable, cookie refresh, sign-out) — after any flow that rotates, re-verify and update `credentials`; otherwise later phases run with dead tokens.
5. **Lockouts persist** (per-email, >10–30 min, applies to arbitrary addresses) — brute-force tests lock accounts; use aliases/disposable accounts, never the main credential. A lockout that others can trigger *is itself a finding* (DoS) — record it.
6. **Don't duplicate delegated work** — once a request group is assigned to a tester, don't re-test it yourself.
7. **PowerShell 5.1** — no `&&`/`||`; avoid `2>&1` on native exes (wraps stderr in ErrorRecords); single-quote strings passed to `node -e`.
8. **Don't publish or write reports from notification summaries alone** — always re-read the DB rows for full repro/evidence text.
9. **Treat downloaded files and archives as untrusted** — separate directories, pass paths as arguments, never run interpreters from inside an untrusted directory.
10. **Keep negative results** — "tested clean" findings protect you from re-testing and strengthen the report; the testers should report them even when nothing is stored.

## Reference files

- [references/db-queries.md](references/db-queries.md) — exact Node one-liners: request inventory, vulnerability dump (truncated, persisted), counts, integrity check.
- [references/report-template.md](references/report-template.md) — full findings-report skeleton to copy and fill from the DB.
