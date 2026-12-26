# Findings report template

Copy this skeleton into `<hackbot-dir>/findings-<target-name>.md` and fill it from the `vulnerabilities` DB rows (use [db-queries.md](db-queries.md) — never from notification summaries).

```markdown
# Vulnerability Assessment — <TARGET_URL>

**Date:** <YYYY-MM-DD>
**Tester:** Claude Code (bbp-hunt pipeline)
**Target:** `<TARGET_URL>` — <one-line description of the app>
**Authentication:** <account used, or "None exists — public site"; note BBP program/scope>
**Method:** account-provisioning → app-explorler (<N> endpoints / <M> HTTP requests) → vuln-tester (<K> parallel groups, all surfaces tested live)
**Data:** `<hackbot-db-path>` (`vulnerabilities` ids <ids>, webapp_id=<N>); evidence in `<analysis-dir>` and `<hackbot-dir>`

---

## Executive Summary

| # | Severity | Category | Title | Endpoint / param |
|---|----------|----------|-------|------------------|
| <id> | 🔴 High / 🟠 Medium / 🟡 Low | <category> | <title> | <endpoint> |

**Totals:** <counts by severity> — all confirmed by live testing.

---

## Findings

### <id>. <Title> (<Severity>, <confidence>)
**Category:** <category> · **Endpoint:** <method + path + params> · **Anchor request id:** <id>

**Description:** <full description from DB, with the concrete impact first>

**Reproduction:** <numbered curl-level steps from DB, byte-exact where possible>

**Evidence:** <http_requests ids + transcript/script paths from DB>

**Remediation:** <from DB>

---

### <repeat per finding>

---

## Verified Secure (tested, no bypass found)

- <one bullet per negative-result area from the testers' "tested clean" notes — e.g. open redirect, CSRF, IDOR, enumeration, traversal, method abuse>

---

## Test State / Housekeeping

- <credential state: which session is valid, what was rotated/left disabled>
- <disposable/alias accounts created during testing, lockout state, how to clean up>
- <side effects: emails generated, accounts created via OAuth positive-controls>
- <DB integrity check result>

---

## Evidence Index

| Area | Files |
|------|-------|
| DB | `<db-path>` (tables + row ranges per webapp) |
| <finding area> | `<evidence files/scripts>` |
```

## Rules

- Restore real newlines in descriptions/reproduction (the DB dump shows them as `\\n`).
- Never include secrets, tokens, cookies or passwords in the report.
- The exec-summary table must match the DB count exactly — reconcile before delivering.
- Keep byte counts/sizes and request IDs in repro steps; they are the proof triagers check first.
