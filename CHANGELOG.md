# Changelog

## 0.3.1 - 2026-12-08

Fixes every item in the "Neotec Hardening 0.3.0: Review and Health Check" document.
Each one was reproduced as a failing integration test on Frappe 15.130.0 and 16.63.2
before the fix; all 16 integration tests now pass on both.

### Fixed (review "fix before release")
1. API-key and OAuth callers were treated as guests: the guest throttle, guest API
   allowlist and IP-ban check now run as `auth_hooks` (after token authentication)
   instead of `before_request`.
2. The app no longer claims to throttle password sign-in, and no longer touches
   `/api/method/login` (Frappe processes it before any hook). Posture, README and docs
   now credit Frappe's own per-user and per-IP lockout. The sign-in bucket covers
   password reset, email link, sign-up, LDAP and OAuth.
3. Blocked sign-ins now return exactly Frappe's wrong-password response
   (`Invalid login credentials`, untranslated, HTTP 401).
4. Permissions-Policy no longer denies camera, geolocation, microphone or payment
   (Desk camera capture, barcode scanner, geolocation fields). Default
   `usb=(), serial=(), hid=(), midi=()`, configurable via `neotec_permissions_policy`.

### Fixed (high priority)
- **Trusted Networks** setting: office/branch egress is never auto-banned, never counted
  for spraying and exempt from the guest throttle.
- Junk X-Forwarded-For no longer yields an empty IP: fallback to X-Real-IP, the chain
  right to left, then the TCP peer (`ip_fallback` flag). The guest throttle now follows
  the Client IP Source setting.
- Guest telemetry capped per day (`neotec_guest_stat_max_methods`, default 300).
- Unknown country no longer blocks a role rule unless "When Country Is Unknown" = Block
  (flag `geo_unknown`, alerted). Failed or database-less geo lookups are cached 10 minutes,
  not 7 days.

### Fixed (smaller)
- Posture shows INFO (not applicable) for MUF-WA-005/007 where Newsletter is not in core (v16).
- "Make files private" writes its revert log before moving files and after each file.
- Logout no longer runs the login guard (Frappe calls `on_login` as Guest on logout).
- `impersonated_by` is captured in `on_login`, while the impersonator still owns the session.
- Posture BASE-FLEET warns when the fleet key is shared in bench Config; docs recommend
  per-site keys.
- The System Settings baseline re-applies on migrate only when its version changes
  (`neotec_baseline_enforce: 1` restores the old behaviour). Upgrading from 0.3.0 applies
  it once.

### Added
- Integration test suite (`neotec_hardening/tests/test_integration.py`) and GitHub Actions
  workflow for Frappe v15 and v16.
- `verify_tree.py` guards for every fix above.

## 0.3.0 - 2026-12-06

### Added
- **Login guard** (`login_guard.py`, Settings > Login Guard), Off / Monitor / Enforce:
  - IP bans (manual and automatic), checked before the password on Frappe v16 (`before_login`)
    and after password + 2FA on v15 and v16 (`on_login`), and on guest requests.
  - Allowed / blocked countries for everyone; per-role rules (allowed countries, allowed IP
    ranges, block impossible travel) via **Neotec Role Login Policy**.
  - Password-spraying detection: failures and distinct usernames per IP in a window;
    automatic time-limited ban and High alert.
  - New-country, new-device and impossible-travel detection against 90 days of history.
  - Blocked sign-ins return the same "Invalid Login" as a wrong password (no oracle).
  - Every hook fails open on internal errors; `neotec_login_guard_mode` in site_config is an
    emergency override reachable from the Frappe Cloud dashboard.
- **Neotec Login Event**: every sign-in success, failure, block, would-block and sign-out
  with IP, IP source, raw proxy headers, country, region, city, coordinates, ASN and network,
  browser, OS, device type, language, referer, method (password / 2FA / email link / OAuth),
  2FA flag, hashed session reference, risk flags and score. Retention setting (PDPL).
- **Geolocation** (`geo.py`): DB-IP Lite (no key, monthly auto-download), MaxMind GeoLite2,
  uploaded MMDB or ipinfo; databases shared per bench; per-IP cache; client IP source setting.
- **Alerts** (`alerts.py`, **Neotec Security Alert**): de-duplicated, emailed and pushed to
  System Managers. Triggers: blocked / unusual sign-ins, spraying, failed-login bursts, 429
  spikes, export/download bursts (Access Log), privileged role granted, API key generated,
  security settings weakened.
- **Fleet view** (`fleet.py`, **Neotec Fleet Tenant**): signed HMAC summary endpoint on each
  tenant; controller pulls hourly; one status row per tenant. No personal data in the summary.
- **Code scan** (`codescan.py`, `scan_app.py`): 10 rules for SQL built from strings, missing
  permission checks, guest write methods without rate limits, dangerous calls, hard-coded
  secrets and more. Runs from Desk or as a CI gate (`--fail-on High`). `# neotec-ignore: NHxxx`
  suppresses one reviewed rule on one line.
- **Evidence pack** (`evidence.py`, **Neotec Evidence Pack**): monthly branded PDF per tenant.
- **Company isolation audit** for multi-company sites.
- Desk page sections: sign-in activity, alerts, bans, code scan, evidence, fleet; IP/geo test.
- Dependency: `maxminddb`.

## 0.2.0 - 2026-12-06

Reworked against NI-MUFTAAH-WAPT-001 v1.1 and the 29 Nov 2026 progress tracker.

### Added
- `guard.py`: per-IP throttle for guest requests (enforce by default: 300/min general,
  30/min sign-in), guest API allowlist (monitor by default), guest JSON error sanitiser.
  Covers MUF-WA-004, 005, 009 and adds defence in depth for MUF-WA-001.
- `audit.py`: read-only exposure audit for paths the unauthenticated test could not see:
  guest-callable methods in every installed app, guest API Server Scripts, anonymous
  Web Forms, read rights for Guest / All / portal roles, export rights, Query Reports,
  API-key holders, System Managers and 2FA, public files on business records, risky
  site config keys.
- Reversible "make public files private" action with a logged, one-click revert.
- Desk page **Neotec Security** (`/app/neotec-security`, System Manager only): posture,
  CSRF self-test, guest API activity, exposure audit, file privacy. Works on Frappe
  Cloud shared benches where `bench execute` is unavailable.
- DocTypes **Neotec Guest Method Stat** (hourly flush of guest call counters) and
  **Neotec Hardening Log** (audit trail of every change the app makes).
- `tests_offline/`: tests for the pure logic that run without Frappe.

### Changed
- Supports Frappe v15 and v16 (`frappe >=15,<17`). Desk CSP applies to `/desk` (v16) and `/app`.
- The seeder can no longer fail a migrate; errors go to the Error Log.
- `minimum_password_score` is now `at_least` instead of `force`.
- Posture statuses now separate PASS / FAIL / WARN / EDGE / INFO and match the tracker.

### Fixed
- `download_multi_pdf` is no longer blocked by default. 0.1.0 blocked it for everyone,
  which broke bulk printing for signed-in users and was not tied to any finding.
- `Cross-Origin-Opener-Policy` is opt-in (`neotec_coop`): same-origin can break OAuth
  and integration pop-ups.
- `upgrade-insecure-requests` is only sent when CSP is enforced (browsers ignore it in
  report-only mode and log a warning).
- The newsletter wrapper no longer fails with ImportError on builds without Newsletter.

## 0.1.0

Initial baseline: traceback setting, `/_test` block, report-only CSP, login lockout,
hardened newsletter subscribe, fingerprint header stripping, posture check.
