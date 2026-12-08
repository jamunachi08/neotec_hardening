# Neotec Hardening 0.3.1

Security hardening for Frappe / ERPNext sites on Frappe Cloud. Supports Frappe v15 and v16.

Built to close the items in **NI-MUFTAAH-WAPT-001 v1.1** that a site owner can close,
and to give evidence for the rest. Controls are generic and safe on any Neotec tenant.

| Finding | What the app does | Where |
|---|---|---|
| MUF-WA-001 Verbose tracebacks | Forces System Settings > Allow Error Traceback off on every migrate; strips `exc` / `exception` from guest JSON errors | `install.py`, `guard.py` |
| MUF-WA-002 `/_test` pages | 404 before rendering (Frappe Cloud also shipped a fix) | `security.py` |
| MUF-WA-003 No CSP | CSP header, report-only first, then enforce | `security.py` |
| MUF-WA-004 No rate limiting | Password sign-in: Frappe's own lockout per user and per IP, tightened to 5 / 300 s. Other guest endpoints: per-IP throttle (429 + Retry-After) | `install.py`, `guard.py` |
| MUF-WA-005 Guest subscribe | Validated wrapper, 3/hour per IP, or 403 for guests | `security.py` |
| MUF-WA-006 CSRF | Checks `ignore_csrf` is off; signed-in CSRF self-test on the Desk page | `api.py`, page |
| MUF-WA-007 Input validation | RFC 5321 length + syntax checks before the email is sent | `security.py` |
| MUF-WA-008 Fingerprinting | Removes X-Page-Name, X-From-Cache, X-Powered-By | `security.py` |
| MUF-WA-009 `ping` | Stays reachable, counts against the guest throttle | `guard.py` |
| MUF-WA-011 Source maps | Only maps routed through Python. `/assets/**.map` needs Frappe Cloud | edge |
| (scope gap) Signed-in / portal / API exposure | Exposure audit + reversible file privacy + company isolation | `audit.py`, page |
| Beyond the WAPT: illegitimate sign-ins | Login guard: IP bans, country and role rules, spraying auto-ban, impossible travel | `login_guard.py` |
| Beyond the WAPT: sign-in forensics | Login Event log with geography, network, device and risk | `login_guard.py`, `geo.py`, `ua.py` |
| Beyond the WAPT: detection | Alerts for sign-in, settings, roles, API keys, exports, 429 spikes | `alerts.py` |
| Beyond the WAPT: SaaS fleet | Signed per-tenant summary, controller view | `fleet.py` |
| Beyond the WAPT: secure releases | Static code scan of custom apps, CI gate | `codescan.py`, `scan_app.py` |
| Beyond the WAPT: evidence | Monthly PDF evidence pack per tenant | `evidence.py` |

**What a site app cannot do on Frappe Cloud:** remove `Server` and `x-proxy-upstream`
(added by the proxy), block `/assets/**.map` (served by nginx), or apply per-IP limits
before a request reaches a worker. Those go to Frappe Cloud support.

---

## Install on Frappe Cloud

Needs: Frappe Cloud team access that can manage the bench group (Admin), and a
**private bench** (custom apps cannot be added to a public bench).

1. Push this folder to `github.com/jamunachi08/neotec_hardening` (branch `version-15`
   or `version-16`, matching the bench).
2. Frappe Cloud > Benches > your bench group > Apps > **Add App** > select the repo/branch.
3. **Deploy** the bench group. Wait for the deploy to finish.
4. Install on the **staging** site first: Site > Apps > Install App > Neotec Hardening.
5. On staging, open `/app/neotec-security` (System Manager). Check posture, run the CSRF
   self-test, click around Desk, the login page, any portal and web forms.
6. Repeat step 4 on production in a quiet window.

Install runs the System Settings baseline. Every change it makes is written to
**Neotec Hardening Log**.

### What changes immediately after install

- System Settings: allow_error_traceback 0, login lockout 5 attempts / 300 s, password
  policy on (score >= 3), password reset limit 3, guest uploads off, EXIF strip on.
  **If a public Web Form takes guest attachments**, re-enable guest uploads with
  `"neotec_baseline": {"allow_guests_to_upload_files": 1}`.
- Guest throttle in enforce mode: more than 300 guest requests/min, or 30/min to password
  reset, email-link, sign-up, LDAP or OAuth sign-in, from one IP get HTTP 429. Password sign-in
  (`/api/method/login`) is **not** throttled by the app: Frappe processes it before any app
  hook. Frappe's own lockout limits it, per user and per client IP (5 consecutive failures,
  300 s after install). API-key and OAuth callers are never treated as guests.
- Guest API allowlist in **monitor** mode: nothing is blocked; unlisted calls are counted.
- CSP in **report-only** mode: nothing is blocked; violations show in the browser console.

---

## Configuration (Frappe Cloud: Site > Config, no deploy needed)

| Key | Default | Effect |
|---|---|---|
| `neotec_hardening_disabled` | `0` | `1` turns off every request-layer control (instant rollback) |
| `neotec_guest_rate_mode` | `enforce` | `monitor` counts only, `off` disables |
| `neotec_guest_rate_limit` | `{"per_minute": 300, "auth_per_minute": 30}` | Per-IP budgets for guests (`auth_per_minute`: reset / email link / sign-up / LDAP / OAuth; not password login) |
| `neotec_guest_stat_max_methods` | `300` | Distinct guest method names recorded per day; the rest count as `(other)` |
| `neotec_permissions_policy` | `usb=(), serial=(), hid=(), midi=()` | Permissions-Policy value; `""` sends none. Camera, geolocation, microphone and payment stay allowed for Desk |
| `neotec_baseline_enforce` | `0` | `1` re-applies the System Settings baseline on every migrate |
| `neotec_guest_api_mode` | `monitor` | `enforce` returns 403 to guest calls outside the allowlist |
| `neotec_guest_api_allow` | `[]` | Extra allowed guest methods; `x.y.` or `x.y.*` is a prefix; `resource:Item` allows guest REST reads |
| `neotec_guest_error_scope` | `guest` | `all` also strips traceback keys for signed-in users; `off` disables |
| `neotec_csp_disabled` | `0` | Emit no CSP |
| `neotec_csp_enforce` | `0` | `1` switches report-only to enforcing |
| `neotec_csp_extra` | `{}` | e.g. `{"script-src": "https://maps.googleapis.com"}` |
| `neotec_csp_report_uri` | - | Adds `report-uri` |
| `neotec_coop` | `0` | `1` adds Cross-Origin-Opener-Policy: same-origin |
| `neotec_blocked_paths` | `["/_test"]` | Path prefixes that return 404 |
| `neotec_strip_headers` | see `security.py` | Response headers to remove |
| `neotec_disable_guest_newsletter` | `0` | `1` returns 403 to guest subscribe |
| `neotec_newsletter_rate_limit` | `3` | Guest subscribes per IP per hour |
| `neotec_skip_baseline` | `0` | Skip the System Settings seeder |
| `neotec_baseline` | `{}` | Override individual baseline targets |

### Moving the allowlist to enforce

1. Leave `neotec_guest_api_mode` at `monitor` for at least 14 days of normal traffic
   (include a month-end if portal users or integrations are seasonal).
2. Neotec Security > Guest API activity. For each **unlisted** method decide: legitimate
   (webhook, portal call, integration) or not.
3. Add legitimate ones to `neotec_guest_api_allow`, e.g.
   `["alphax_calling.api.cdr_webhook", "payments.payment_gateways."]`.
4. On staging set `"neotec_guest_api_mode": "enforce"` and test sign-in, password reset,
   portal, web forms and each integration. Then production.
5. Watch the Blocked column for a week.

### Moving CSP to enforce

Report-only for 14 days. Open the busiest Desk pages, print views, portal pages and the
login page with the browser console open; every `[Report Only]` line is a resource the
policy would block. Add the legitimate origins with `neotec_csp_extra`, then set
`"neotec_csp_enforce": 1` on staging, retest, then production.

---

## Login guard and sign-in log

Settings: `/app/neotec-security-settings`. Start in **Monitor** for 1-2 weeks: everything is
logged and alerted, nothing is blocked, and "Would Block" events show what Enforce would do.

| Rule | Where it runs | Notes |
|---|---|---|
| IP / CIDR bans | v16 before the password check; v15+v16 after password, before session; guest requests | Manual or automatic; ranges wider than /16 refused |
| Allowed / blocked countries (everyone) | same | ISO codes, e.g. `SA, AE, BH, KW, OM, QA` |
| Role rules | after password + 2FA | Per role: allowed countries, allowed IP ranges (office egress), block impossible travel |
| Password spraying | every failed sign-in | Default: 20 failures or 5 usernames from one IP in 15 min -> 24 h ban + High alert. **Add office and branch egress IPs to Trusted Networks first**: they are never banned or counted |
| Unknown country (private IP, no database, failed lookup) | with country or role rules | Follows "When Country Is Unknown" (default Allow, flagged `geo_unknown` and alerted) |
| Junk X-Forwarded-For | every request | Falls back to X-Real-IP, then the chain right to left, then the TCP peer; flagged `ip_fallback` |
| New country / new device / impossible travel | every successful sign-in | Compared with 90 days of the user's history; alerts, optional block per role |

Blocked sign-ins receive exactly Frappe's wrong-password response (`Invalid login credentials`,
HTTP 401), so a block never confirms that a password was right. Tell users to contact their administrator; the reason
is in the Login Event and the alert.

Standard Frappe controls still apply and are worth using alongside: User > Restrict IP, User >
Login After / Login Before (hours), System Settings > Two Factor Authentication.

**Locked out?** In the Frappe Cloud dashboard, Site > Config, add
`"neotec_login_guard_mode": "monitor"` (or `"off"`). It takes effect on the next request; no
sign-in to the site is needed. Remove it after fixing the rule.

### What each Login Event records

Event (success / failed / blocked / would block / logout), time, user, method (password,
password + 2FA, email link, OAuth provider), 2FA used, IP and which header it came from, the raw
X-Forwarded-For / X-Real-IP / peer address, country, region, city, latitude/longitude, ASN and
network owner, browser and version, OS and version, device type, Accept-Language, referer, full
user agent, a SHA-256 reference of the session id (never the session id), impersonation, risk
flags and score, and the block reason. Passwords are never read or stored.

**PDPL:** sign-in metadata is personal data. Keep the retention setting (default 365 days) in
line with your security policy, mention sign-in monitoring in the tenant's privacy notice, and
restrict the DocType to System Managers (the default).

### Geolocation

Default provider **DB-IP Lite**: no key, downloaded monthly into `sites/neotec_geo/` and shared
by every site on the bench (first site to need an update downloads it). Licence CC BY 4.0;
the Desk page and evidence pack show the attribution. Alternatives: MaxMind GeoLite2 (free
licence key), your own MMDB files, or ipinfo (token; results cached 7 days per IP).
City-level IP location is approximate (often the ISP's city) and mobile networks may show the
operator's hub; treat impossible travel as a signal, not proof.

### Which client IP to trust

IP bans on Frappe v15 apply after the password check (`on_login`); v15 has no earlier sign-in
hook, so a banned IP can still try passwords, limited by Frappe's per-IP lockout. On v16 bans
apply before the password is checked (`before_login`).

Neotec Security > More > Test my IP / geo shows the headers your request arrived with.
Send one request with a fake header from a terminal and compare:

```bash
curl -s -H "X-Forwarded-For: 203.0.113.77" https://<site>/api/method/ping
```

then sign in and open the resulting Login Event (Network Headers). If the X-Forwarded-For chain
starts with `203.0.113.77` and your real IP is last, the proxy appends client values: set
Settings > Client IP Source to `xff_last`. If your real IP is first, keep `frappe`.
Get this right before using Enforce: country and IP rules are only as reliable as the IP.

---

## Alerts

`/app/neotec-security-alert`. Delivered by email (Settings > Alert recipients) and as Desk
notifications to System Managers, from the minimum severity you choose. Repeats within an hour
increase the occurrence count instead of re-notifying. Acknowledge or close from the Desk page.

---

## SaaS rollout (one site per client)

1. Add the app to each bench group (branch matching the bench). Deploy.
2. Bench group > Config: put shared defaults once (`neotec_guest_rate_limit`, etc.). Every site
   reads bench config first, then its own Site Config. Give each tenant its **own**
   `neotec_fleet_key` in Site Config and the same key on its Neotec Fleet Tenant record: a key
   shared in bench Config lets anyone who learns it read every tenant's summary (posture shows
   WARN for BASE-FLEET when it is shared).
3. Install per tenant in waves: staging, two quiet tenants, then the rest.
4. Per tenant: Settings (countries, role rules, recipients), 14 days Monitor, then Enforce.
5. Pick one controller site (e.g. your own): Settings > Fleet Role = Controller, add a Neotec
   Fleet Tenant per client (URL; per-tenant key only if it is on another bench). The fleet table
   refreshes hourly or with More > Pull fleet now.

Emergency switches: `neotec_hardening_disabled: 1` (all request-layer controls) or
`neotec_login_guard_mode: "monitor"`; in bench Config they apply to every tenant on the bench.

---

## Code scan before every release

```bash
python3 scan_app.py ~/apps/alphax_pos_suite --fail-on High    # exit 1 blocks the release
```

Rules NH001-NH010 are listed in `codescan.py`. A hit is a prompt for review. After reviewing,
add `# neotec-ignore: NH009 reason` on the flagged line (or the `def` line) to silence that rule
there only. On a site: Neotec Security > More > Run code scan (installed custom apps; official
Frappe apps are skipped; add more with `neotec_codescan_skip`).

---

## Evidence pack

Generated on the 1st of each month for the previous month, or More > Generate evidence pack.
Contents: control posture, sign-in statistics by event, country, device and block reason,
alerts, bans, guest API activity, latest audit and code-scan summaries, change log.
Stored privately on Neotec Evidence Pack; emailed to Settings > Evidence pack recipients.

---

## Verify (safe, single requests, signed out)

```bash
S=https://niiksa.muftaah.com
# MUF-WA-001: no traceback keys in a guest error
curl -s "$S/api/method/frappe.db.get_value?doctype=System%20Settings&fieldname=*" | grep -c '"exc"'   # expect 0
# MUF-WA-002
curl -s -o /dev/null -w "%{http_code}\n" "$S/_test"                                                 # expect 404
# MUF-WA-003 / 008
curl -sI "$S/login" | grep -iE "content-security-policy|x-page-name|x-from-cache"                    # CSP present, the other two absent
# MUF-WA-007: 65-character local part must be rejected (no email is sent)
curl -s -X POST "$S/api/method/frappe.email.doctype.newsletter.newsletter.subscribe" \
  -H "Content-Type: application/json" -d "{\"email\":\"$(printf 'a%.0s' {1..65})@invalid.example\"}" -w "\n%{http_code}\n"
```

**Throttle (MUF-WA-004):** test on staging. Temporarily set
`"neotec_guest_rate_limit": {"per_minute": 5}`, send 8 requests to `/api/method/ping` from
one machine, expect 429 with `Retry-After` from the 6th. Remove the override afterwards.

**Verify the client IP before trusting per-IP limits.** On staging, send one guest request
with a made-up header: `curl -s -H "X-Forwarded-For: 203.0.113.77" $S/api/method/ping`.
Run the hourly flush (or open Guest API activity, which flushes first) and look at the
Sample IP for `ping`. If it shows `203.0.113.77`, the proxy passes the client value
through, an attacker can dodge per-IP counters, and the edge limit in the Frappe Cloud
ticket becomes the primary control.

**CSRF (MUF-WA-006):** Neotec Security > CSRF self-test, signed in. Expected: forged and
missing token rejected, valid token 200. Screenshot it for the assessor.

---

## Rollback

| Level | How | Time | Effect |
|---|---|---|---|
| 1 | Site Config: `"neotec_hardening_disabled": 1` | seconds | All request-layer controls off; app stays installed |
| 2 | Site Config: switch one control (`neotec_guest_rate_mode: "off"`, `neotec_csp_disabled: 1`, `neotec_guest_api_mode: "off"`) | seconds | Only that control off |
| 3 | Revert file batches: Neotec Security > Revert a batch | minutes | Files made private go back to public |
| 2b | Site Config: `"neotec_login_guard_mode": "monitor"` | seconds | Login rules stop blocking; logging continues |
| 4 | Uninstall: Site > Apps > Uninstall Neotec Hardening | minutes | Hooks removed; all Neotec DocTypes and their data (login events, alerts, bans) dropped. Export what you need first |

System Settings changed by the baseline **stay** after uninstall. The original values are
in Neotec Hardening Log ("System Settings baseline" entries, `from` values). Copy them
somewhere before uninstalling and reset by hand if needed.

---

## Developer checks

```bash
python3 verify_tree.py           # structure, hooks, regressions
python3 tests_offline/test_pure.py
python3 scan_app.py neotec_hardening --fail-on High
```

### Integration tests (real Frappe, v15 and v16)

`neotec_hardening/tests/test_integration.py` sends real requests through Frappe's WSGI app:
API-key callers vs guests, throttle and allowlist, blocked vs wrong-password responses,
Permissions-Policy, junk X-Forwarded-For, trusted networks, spraying bans, telemetry cap,
unknown-country role rules, logout from a banned IP, sign-in metadata, v16 posture, baseline
on migrate, fleet signature. On a **test** site only (they change settings and site config):

```bash
bench --site test.localhost set-config allow_tests 1
bench --site test.localhost run-tests --app neotec_hardening --module neotec_hardening.tests.test_integration
```

0.3.1 passed all 16 on Frappe 15.130.0 (Python 3.12) and 16.63.2 (Python 3.14), and added no
failures to Frappe's own `test_auth` / `test_api` suites. `.github/workflows/ci.yml` runs the
same on every push (not yet run on GitHub).
