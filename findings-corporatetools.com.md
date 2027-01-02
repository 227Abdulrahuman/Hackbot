# Vulnerability Assessment — https://www.corporatetools.com/

**Date:** 2027-01-02
**Tester:** Claude Code (bbp-hunt pipeline)
**Target:** `https://www.corporatetools.com/` — Corporate Tools WordPress marketing site with Vue form apps (`frontend-wp-corptools-plugin`) that hand off to the authenticated client portal at `https://corporatetools.onlineaccount.net/`
**Authentication:** Two free test accounts created through the live `/create-account/` flow (credentials id=2, id=3; webapp_id=2), named `HackerOne unknown` per the program's testing-credentials rule. Program: HackerOne Corporate Tools (public BBP; policy read live 2027-01-02). Scope used: `www.corporatetools.com` (High tier), `corporatetools.onlineaccount.net` (in scope via `*.onlineaccount.net` wildcard, Low reward cap), `ct-frontend.corporatetools.com` (Critical tier).
**Method:** account-provisioning → app-explorer (1,284 endpoints / 1,717 HTTP requests / 438 JS files) → vuln-tester (4 parallel groups, all surfaces tested live) → report
**Data:** `/home/abd0/Hackbot/hackbot.db` (`vulnerabilities` id 1, webapp_id=2); evidence in `/home/abd0/Hackbot/evidence-corporatetools/`

---

## Executive Summary

| # | Severity | Category | Title | Endpoint / param |
|---|----------|----------|-------|------------------|
| 1 | 🟠 Medium | CORS misconfiguration | CORS origin allowlist bypass via suffix match on portal API (reflects arbitrary credentials-enabled origins) | `GET /api/v3/client/account` (+ `/account/summary`, `/companies`, `/api/v4/account_credit_wallet/{current,ledger}`), `Origin` header; `OPTIONS` preflight |

**Totals:** 1 finding — 1 Medium (confirmed). 0 High, 0 Critical.

**Asset-tier note:** Finding 1 is on `corporatetools.onlineaccount.net`, the authenticated portal that `www.corporatetools.com` logins hand off to. It is not a name-listed host, so it falls under the `*.onlineaccount.net` wildcard, whose reward is capped at Low by the program (the finding itself is rated Medium; the same root cause on a name-listed host such as `www.onlineaccount.net` would be Critical-tier). The reproduction below was independently re-verified from the orchestrator using stored credential id=2 on 2027-01-02.

**Program-rule note before submission:** the researcher's HackerOne username was not available in the environment; every request was sent with `X-HackerOne-Handle: unknown` and both test accounts use Last Name `unknown`. The program requires the researcher's real HackerOne handle in `X-HackerOne-Handle` and in the test-account name ("HackerOne <username>"); confirm these before submitting and mention the accounts by email in the report.

---

## Findings

### 1. CORS origin allowlist bypass via suffix match on portal API (Medium, confirmed)
**Category:** CORS misconfiguration · **Endpoint:** `GET /api/v3/client/account` (and `/api/v3/client/account/summary`, `/api/v3/client/companies`, `/api/v4/account_credit_wallet/current`, `/api/v4/account_credit_wallet/ledger`); `Origin` request header · **Anchor request id:** 1703

**Description:** The portal API at `corporatetools.onlineaccount.net` reflects the request `Origin` in `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true` for any origin whose hostname merely ends with `onlineaccount.net` or `corporatetools.com` (raw suffix match, no dot boundary). Confirmed on `/api/v3/client/account`, `/api/v3/client/account/summary`, `/api/v3/client/companies`, and `/api/v4/account_credit_wallet/{current,ledger}`. The API authenticates with host-only cookies `token`/`secure_token` (`SameSite=Strict`), and cookie-only requests without an `Authorization` header return 200 account data, so CORS controls access to authenticated responses. `OPTIONS` preflight likewise reflects the origin and advertises `Access-Control-Allow-Headers: authorization`.

Because of the suffix match, attacker-registrable domains such as `evilcorporatetools.com`, `notcorporatetools.com`, `xonlineaccount.net` and `evil-onlineaccount.net` are treated as trusted origins (ACAO reflected, ACAC true). Any subdomain of `onlineaccount.net` is also allowlisted; such subdomains are same-site with the portal, so the `SameSite=Strict` auth cookies ARE sent, allowing a page hosted on an attacker-controlled/XSS'd/taken-over `*.onlineaccount.net` subdomain to make credentialed cross-origin fetches and read the victim's authenticated portal data. Cross-site lookalike domains are reflected too but `SameSite=Strict` blocks their cookies, so direct cross-site data theft is mitigated; the core issue is the unsafe suffix allowlist exposing credentialed CORS to every `*.onlineaccount.net` subdomain and to arbitrary lookalike registrable domains.

**Reproduction:**
1. Log in as a test portal user and keep the `token`/`secure_token` cookies (obtained from the login handoff; host-only `corporatetools.onlineaccount.net`, `SameSite=Strict`).
2. `GET https://corporatetools.onlineaccount.net/api/v3/client/account` with only the `Cookie` header (no `Authorization`) and `Origin: https://foo.onlineaccount.net` → `200` with `Access-Control-Allow-Origin: https://foo.onlineaccount.net`, `Access-Control-Allow-Credentials: true`, and the full 1881-byte account JSON.
3. Repeat with `Origin: https://evilcorporatetools.com`, `https://notcorporatetools.com`, `https://xonlineaccount.net`, `https://evil-onlineaccount.net` → each is reflected with `ACAC: true`. Control: `Origin: https://evil.example` → no `ACAO`/`ACAC`.
4. `OPTIONS /api/v3/client/account` with `Origin: https://evilcorporatetools.com`, `Access-Control-Request-Method: GET`, `Access-Control-Request-Headers: authorization` → `200` with ACAO reflected, `ACAC: true`, `ACAH: authorization`.
5. Same reflection with cookie-only auth on `/api/v4/account_credit_wallet/current` and `/ledger`.
6. In a browser, from any page on an origin ending in `.onlineaccount.net`, `fetch('https://corporatetools.onlineaccount.net/api/v3/client/account',{credentials:'include'})` is permitted and returns the logged-in user's data, because `*.onlineaccount.net` is same-site and the `SameSite=Strict` portal cookies are attached.

**Evidence:**
- Requests (all with `X-HackerOne-Handle: unknown`):
  - `GET /api/v3/client/account` · `Host: corporatetools.onlineaccount.net` · `Origin: https://foo.onlineaccount.net` · `Cookie: <redacted session cookies>` (no Authorization) → HTTP 200; `Access-Control-Allow-Origin: https://foo.onlineaccount.net`; `Access-Control-Allow-Credentials: true`; `Vary: Accept-Encoding, Origin`; 1881-byte JSON containing the test account id `2a4d0318-568e-4ee6-a092-6c8fb026e1ed`.
  - Origins reflected with ACAO + ACAC true on `GET /api/v3/client/account`: `https://evilcorporatetools.com`, `https://notcorporatetools.com`, `https://xonlineaccount.net`, `https://evil-onlineaccount.net`, `https://sub.onlineaccount.net`, `https://www.corporatetools.com`, `http://www.corporatetools.com`. Origin `https://evil.example` → no ACAO/ACAC (control).
  - `OPTIONS /api/v3/client/account` · `Origin: https://evilcorporatetools.com` · `Access-Control-Request-Method: GET` · `Access-Control-Request-Headers: authorization` → 200; `Access-Control-Allow-Origin: https://evilcorporatetools.com`; `Access-Control-Allow-Credentials: true`; `Access-Control-Allow-Headers: authorization`; `Access-Control-Allow-Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS`.
  - `GET /api/v4/account_credit_wallet/current` with `Origin: https://foo.onlineaccount.net` and cookie-only auth → 200; ACAO reflected; ACAC true; 563 bytes.
  - Cookie scoping (captured request 458): `token` and `secure_token`; `Domain=corporatetools.onlineaccount.net`; `Path=/`; `Secure`; `SameSite=Strict`. They are sent when the request originates from a same-site `*.onlineaccount.net` page but not from cross-site lookalike domains.
- Related captured request ids: 458 (Set-Cookie handoff), 1699/1702/1703/1704 (CORS/OPTIONS/HEAD on `/api/v3/client/account`), 593/1528/1561 (public `/api/v1/features` — no CORS reflection).
- Orchestrator re-verification (2027-01-02, credential id=2, cookie-only, no Authorization): `Origin: https://evilcorporatetools.com` → 200, ACAO echoed, ACAC true, 1881 bytes; `Origin: https://xonlineaccount.net` → same; `Origin: https://foo.onlineaccount.net` → same; `Origin: https://evil.example` → 200 with no ACAO/ACAC; `OPTIONS` with evil origin → 200 with ACAO/ACAC/ACAH reflected; unauthenticated GET with evil origin → 401 with ACAO/ACAC still echoed.
- Evidence files: `/home/abd0/Hackbot/evidence-corporatetools/groupD_work/log1.jsonl`, `dyn2_cors.py`, `dyn7_cors_bypass.py`, `dyn8_cors_verify.py`.

**Remediation:** Use an exact allowlist of trusted origins (parse the Origin URL and compare scheme, hostname and port against a configured list). Do not perform raw string suffix matching; if wildcard subdomains are required, enforce a dot boundary (e.g., `hostname === 'onlineaccount.net' || hostname.endsWith('.onlineaccount.net')`) and restrict to genuinely trusted hosts, and never accept attacker-registrable lookalike suffixes such as `*corporatetools.com` / `*onlineaccount.net`. Only send `Access-Control-Allow-Credentials: true` for that narrow allowlist (none needed for public endpoints). Limit `Access-Control-Allow-Headers/Methods` to what is required. If admin cross-origin calls need credentials, use an exact-origin allowlist rather than a suffix rule.

---

## Other observations (not stored as findings)

- **Login handoff token flow (observation, not stored):** handoff tokens (`/api/v1/signups/login/<token>`) are 43-char base64url (~256-bit), single-use (consumed/tampered/empty → 404), and issuing them requires valid credentials. However, consuming a token sets session cookies for whatever browser visits it, so an attacker could deliver their own token to a victim (login CSRF / session swap). Not stored: the program excludes CSRF on unauthenticated forms and the impact is low.
- **`/api/v3/client/public_api_docs/<id>`** returns `404 record not found` rather than 403 (lookup happens before the feature gate); the metadata endpoint is 403 and no valid doc id could be obtained — unconfirmed, not stored.
- **Unhandled 500s** (P5/informative, not stored): `/api/v3/client/account/search_company_name` without `entityTypeId`/`jurisdiction`; `/api/v3/client/products/available_upsells`, `/products/optional_categories`, `/products/filing_products/dependent_filings_filing_method`, `/legal_requests/has_ability` with missing params; `/api/v3/client/domains/<valid UUID>`; `credit_card_processing_details_for_document_id` with an arbitrary UUID. All return bare `{"status":500,"error":"Internal Server Error"}` with no stack trace/DB error/reflection, and all require auth.
- **Admin-impersonation flow** in the SPA uses UUID-subdomain hosts (`*.at.two.onlineaccount.net`, out of scope — not contacted); the `X-Admin-Impersonation` / `X-Impersonated-Account-Id` / `X-Acting-Account-Id` headers and `acting_account_id` query/sessionStorage path are ignored server-side.
- **Endpoint-fuzzer skipped:** the SPA JS yielded 601 unique method+path API pairs and the explorer catalogued/probed the static GET routes (213 probes + variants); no additional fuzzing was warranted within the request budget and policy constraints.
- **Policy compliance:** no contact/live-chat/client-profile/job-application forms were submitted; no real filings or charges; no new accounts beyond the 2 test accounts; no brute force or DoS; only `www.corporatetools.com`, `corporatetools.onlineaccount.net` and `ct-frontend.corporatetools.com` were contacted (out-of-scope `*.at.corporatetools.com`, `*test*`/`*staging*` hosts and ephemeral hosts avoided).

---

## Verified Secure (tested, no bypass found)

- **Portal cross-account IDOR/BOLA:** A↔B sweeps on account, person, preferences, payment methods, invoices, services, cart, feed notifications, invitations, sharing-access rules, discounts, promo codes, wallet (v3/v4), companies, orders, order_items, client_documents, registrations, compliance_events, virtual_phones, domains, VPS — server ignores client-supplied `account_id`/`person_id`/`filter[...]`/`include`/`sort` and returns only the token owner's data; foreign object access is 403/404. Person-scoped 2FA/TOTP and digital-wallet-survey endpoints enforce ownership (A token + B person/email → 403). A disposable document folder created on B could not be PATCHed/DELETEd/added to by A (403); it was deleted afterwards.
- **JWT handling:** HS256; `alg:none` (all casings), stripped/empty signature, tampered claims (`account_id`, `person_id`, `sub`, `roles=admin`, `exp`), tampered header `account_id`, two-part token, truncated/appended signature → all 401. Only non-canonical base64url padding (`=`) on an otherwise valid signature is accepted (same signature bytes, no impact). Expiry enforcement could not be independently tested (no expired signed sample, no signing key). Refresh endpoint intentionally not called.
- **Impersonation headers** (`X-Admin-Impersonation`, `X-Impersonated-Account-Id`, `X-Acting-Account-Id`, `X-Account-Id`, `X-Person-Id`, `X-User-Id`, `X-Forwarded-*`, `acting_account_id`) → ignored on account/person/companies/invoices/registrations/client_documents/services/orders/widget_config.
- **403 feature gates** (`account_access_keys`, `account_whitelisted_ips`, `public_api_docs`, `vehicle_registrations*`, `get_vehicle_registration_products`): trailing slash, `.json`, `.jsonapi`, POST empty, OPTIONS, `X-HTTP-Method-Override`, v4/v2 version, `//`, case change, `?account_id=B`, `?enabled=all`, `Accept: text/html`, `X-Original-URL`/`X-Rewrite-URL` → no bypass.
- **2FA/TOTP endpoints:** ownership enforced; mismatched email → 403; send/code calls to the other account's person → 403 and nothing sent; no codes requested, no TOTP attempts, no 2FA state altered.
- **Injection:** SQLi/NoSQLi probes (single quote, boolean, `SLEEP`/`pg_sleep`, time-based) on portal search/filter/TOTP/JSON:API pagination/sort params → no SQL errors or timing differences (a `pg_sleep(8)` apparent delay on `search_company_name` was refuted by dose-response controls: `pg_sleep(0)` ≈ `pg_sleep(8)` ≈ plain control due to the endpoint's ~35 s baseline). NoSQL operator objects rejected 400. Non-integer `limit`/`offset` rejected with 500 (strict coercion, no raw SQL). Path traversal in `client_documents/view_document_request`, `client_documents/{id}/download`, `document_folders/{id}`, `data_map/document_upload_config` → 400/404; no URL/host parameter in this surface (no SSRF).
- **Login handoff tokens:** 256-bit single-use (replay/tamper/empty → 404); not session-bound by design; cookie scope host-only, Secure, SameSite=Strict; process_login response `no-store`; no rate-limit headers; no token leakage in responses/logs.
- **`/api/v1/features`:** public 200 unauth; 319 boolean keys, no URLs/hostnames/secrets/PII; no CORS reflection; no write path; OPTIONS 404.
- **SPA assets (`ct-frontend.corporatetools.com`):** no `.map`/manifest exposure (S3 403; www nginx 403); `VITE_*` values are public config only (IAM/Keycloak URLs, portal id, public PayPal client id, Sentry DSN, brands); no API keys/private keys/Basic auth/JWT literals; no admin/impersonation hash routes; postMessage handlers that are live check origin+source (a Keycloak iframe handler without origin check is dead code).
- **Portal `/llms.txt` and root:** `/llms.txt` 404 (linked file not served); root HTML contains no secrets beyond public config.
- **WordPress custom REST namespaces:** `/wp-json/mcp`, `/wp-json/mcp/mcp-oauth-server`, `/wp-json/content-agent/*`, `/content-agent/mcp`, OAuth discovery paths → nginx 403 for GET/POST/OPTIONS and all bypass variants (`?rest_route=`, `%xx` encodings, trailing/double slash, dot segments, case); `/wp-json/wp-abilities/v1/*` → 401; `/wp-json/fe-toolbox-link-checker/v1/*` (`final-url` SSRF, `map-data`, `query-pages`) → 403 even with the public nonce; `/wp-json/frontend-toolbox-plugin/v1/alerts` 401, `livehelpnow/token` 404, `server-text-files/<file>` 401 (invalid/missing token; `.php/.js/.png/.dotfiles` blocked by nginx); jobs/v1 nonce-gated routes stay 403 even with the public nonce from `/apply/` (only `application-config` opens, returning public data); `/wp-json/post-duplicator/v1/duplicate-post` enforces `no_permission`; Rank Math, Redirection, Simple History read/export routes 401.
- **WP core REST:** `users`, `settings`, `menus`, `templates`, `widgets`, `themes`, `plugins`, `global-styles`, `font-families`, `blocks` context=edit, revisions/autosaves, `wp-site-health` → 401; bypass attempts (`?rest_route=`, trailing slash, `?context=edit`, `_envelope=1`, `X-HTTP-Method-Override`) failed; `status=private/draft/any/acf-disabled` rejected 400; comments route absent; media collection public only (published-parent images, no documents/PII); oEmbed proxy 401 (SSRF blocked) and `/embed` only resolves local posts; `/batch/v1` blocked by Cloudflare WAF for all variants.
- **`/wp-json/vueforms/v1/get_cookie`:** allowlist of 5 marketing/affiliate cookie names only (`shareasaleSSCID`, `efoid`, `efclickid`, `efaffid`, `awinAWC`); arbitrary names (including `wordpress_logged_in_*`, `wp-settings-*`, `token`, `PHPSESSID`, `cf_clearance`) return `exists:false` even when sent in the Cookie header; no ACAO reflection for evil origins; strict validation (array/empty → 400); JSON-encoded; no XSS.
- **admin-ajax.php:** captcha enforced for `process_signup`, `process_captcha`, `process_newsletter_signup`; `skipCaptchaVerification=true` ignored server-side; `process_login` `url` behaves like a site/tenant key with no SSRF/timing difference on external/metadata addresses, SQLi-shaped username blocked by Cloudflare WAF, type-confused values rejected; valid own-account login is the only successful path; `process_reset_password` malformed input returns generic field errors/generic success (no email sent); contact/application/client-profile actions were not submitted per policy.
- **WordPress front door:** `/xmlrpc.php`, `/wp-login.php`, `/readme.html`, `/license.txt`, `/wp-content/debug.log`, uploads listing, `security.txt` → 403/404; `/wp-admin/` → 302 to wp-login; WP search returns public objects only.
- **Secret/content scanning:** 438 JS files + public HTML/pages/posts scanned for Google/Stripe/AWS/GitHub/OpenAI keys, JWTs, bearer tokens, Basic auth, private keys, api-key/secret contexts → none found; the only nonce found is the public jobs nonce on `/apply/`.
- **CORS control:** `Origin: https://evil.example` → no `ACAO`/`ACAC` (the suffix-match finding is the only reflected case).

---

## Test State / Housekeeping

- **Credentials:** `credentials` id=2 (`abdelrahmanahmedd35+ct1@gmail.com`) and id=3 (`abdelrahmanahmedd35+ct2@gmail.com`) both replay `GET https://corporatetools.onlineaccount.net/api/v3/client/account` → 200 (re-verified 2027-01-02 after testing). JWTs are HS256 with `exp` 2027-01-02T12:19:33Z (ct1) and 2027-01-02T12:24:01Z (ct2) (~11 h); `auth/refresh` was not called. Both accounts remain `account_service_availability: purchases/services/invoices/cart = false` (brand-new free accounts, zero business objects).
- **Test accounts created:** 2 of the program's maximum 3 (`abdelrahmanahmedd35+ct1@gmail.com`, `abdelrahmanahmedd35+ct2@gmail.com`), via `https://www.corporatetools.com/create-account/` (no email verification). Name on record: First `HackerOne`, Last `unknown` — must be flagged to the program (H1 username unavailable in this environment). No third account was created.
- **Header:** all captured/scripted requests carried `X-HackerOne-Handle: unknown` (program requires the researcher's real HackerOne handle — confirm and note in the submission).
- **Side effects:** Group B created one disposable document folder on ct2 and deleted it (verified clean); Group D generated fresh single-use login handoff tokens for our own accounts via `process_login` (no account changes; original sessions still 200); no contact/live-chat/job-application forms submitted; no filings, orders, payments or charges; no 2FA changes; no newsletter/reset emails sent.
- **DB integrity:** `PRAGMA integrity_check` = ok. webapp_id=2 counts: `endpoints` 1,284 · `http_requests` 1,717 · `js_files` 438 · `vulnerabilities` 1.

---

## Evidence Index

| Area | Files |
|------|-------|
| DB | `/home/abd0/Hackbot/hackbot.db` — webapp_id=2: `endpoints` 1–1284, `http_requests` 1–1717, `js_files` 438, `vulnerabilities` id=1; finding anchor request 1703, related 458, 593, 1699, 1702, 1703, 1704 |
| Exploration artifacts | `/home/abd0/Hackbot/evidence-corporatetools/ct_explore/` (`portal_api_catalog.json`, `probe_get_results.json`, `wp_enum_results.json`, `ui_routes.json`) |
| Group A (portal identity/authz) | `/home/abd0/Hackbot/evidence-corporatetools/groupA_work/` (`results.jsonl`, `harness.py`, `idor_sweep.py`, `sqli_sleep_followup.py`) |
| Group B (portal business objects) | `/home/abd0/Hackbot/evidence-corporatetools/log_groupB.jsonl` |
| Group C (WordPress/REST/admin-ajax) | `/home/abd0/Hackbot/evidence-corporatetools/c/` (`responses/` 315 probe files, `chunks/`, scripts) |
| Group D (login chain/CORS/SPA) | `/home/abd0/Hackbot/evidence-corporatetools/groupD_work/` (`log1.jsonl`, `dyn2_cors.py`, `dyn7_cors_bypass.py`, `dyn8_cors_verify.py`, `static_fetch.json`) |
| Scope/group manifests | `/home/abd0/Hackbot/evidence-corporatetools/group{A,B,C,D}.txt` |
