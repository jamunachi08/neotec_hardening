# Neotec Hardening

Production security hardening baseline for Frappe / ERPNext v15 tenants.

Built to close the findings raised in **NI-MUFTAAH-WAPT-001 v1.1** (Network
Intelligence web application penetration test), but the controls are generic
and safe to install on any Neotec tenant.

Every control is verified against Frappe `version-15` source, not assumed.

---

## Install

```bash
bench get-app https://github.com/jamunachi08/neotec_hardening
bench --site <site> install-app neotec_hardening
bench --site <site> migrate
```

On Frappe Cloud: add the app to the bench from the GitHub repo, then install
it on the site. `after_install` and `after_migrate` both call
`install.apply_baseline()`, so a push-triggered migration re-asserts the
baseline automatically.

Verify:

```bash
bench --site <site> execute neotec_hardening.api.print_posture
```

---

## Coverage

| Finding | Control | Where |
|---|---|---|
| MUF-WA-001 Verbose tracebacks | Forces `System Settings.allow_error_traceback = 0` | `install.py` |
| MUF-WA-002 `/_test` pages exposed | `before_request` raises `NotFound` | `security.py` |
| MUF-WA-003 No CSP | `after_request` emits CSP (report-only by default) | `security.py` |
| MUF-WA-004 No rate limiting | Login lockout 5 attempts / 300s; subscribe capped at 3/hr/IP | `install.py`, `security.py` |
| MUF-WA-005 Guest subscribe | `override_whitelisted_methods` -> validated wrapper, optional hard 403 | `hooks.py`, `security.py` |
| MUF-WA-006 CSRF | Posture check asserts `ignore_csrf` is not set | `api.py` |
| MUF-WA-007 Weak input validation | RFC 5321 length + syntax checks before `sendmail` | `security.py` |
| MUF-WA-008 Fingerprint disclosure | Strips `X-Page-Name`, `X-From-Cache`, `X-Powered-By` | `security.py` |
| MUF-WA-009 `/api/method/ping` | Covered by edge rate limiting; no app change | edge |
| MUF-WA-010 GraphQL | Negative result, nothing to remediate | n/a |
| MUF-WA-011 Source maps | **Not closable from the app** - see below | edge |

### What this app cannot fix

Three items are outside any Frappe app's reach and must be handled at the
edge (Cloudflare in front of the tenant, or a Frappe Cloud support request):

1. **`/assets/**.map`** is served by nginx and never enters the Python
   request path. The `before_request` hook only catches `.map` requests that
   reach Frappe. Block `*.map` at the edge.
2. **`Server: Frappe Cloud`** and **`x-proxy-upstream`** are injected by the
   Frappe Cloud proxy *after* gunicorn returns. Strip them with a Cloudflare
   Transform Rule.
3. **`X-Frappe-Request-Id`** is set in `frappe.app.process_response()`, which
   runs *after* the `after_request` hook. Set `"monitor": 0` in site config
   to suppress it at source.

Per-IP throttling of the whole `/api/method` surface also belongs at the edge.
Do **not** use `frappe.conf.rate_limit` for this: reading
`frappe/rate_limiter.py`, that key is a global CPU-time budget
(`limit * 1000000` microseconds against one shared counter), not a per-IP
request cap. Setting it throttles the whole site under load and stops nobody.

---

## site_config reference

All keys optional. Defaults are the strict option.

| Key | Default | Effect |
|---|---|---|
| `neotec_hardening_disabled` | `0` | Bypass every request-layer control |
| `neotec_blocked_paths` | `["/_test", ...]` | Path prefixes returning 404 |
| `neotec_block_source_maps` | `1` | 404 `*.map` requests reaching Python |
| `neotec_csp_disabled` | `0` | Emit no CSP header |
| `neotec_csp_enforce` | `0` | `1` switches report-only -> enforcing |
| `neotec_csp_report_uri` | - | Adds `report-uri` |
| `neotec_csp_extra` | `{}` | `{"script-src": "https://cdn.example.com"}` |
| `neotec_strip_headers` | see `security.py` | Response headers to remove |
| `neotec_disable_guest_newsletter` | `0` | `1` returns 403 to guests |
| `neotec_newsletter_rate_limit` | `3` | Subscribes per IP per hour |
| `neotec_skip_baseline` | `0` | Skip the System Settings seeder |
| `neotec_baseline` | `{}` | Override individual baseline targets |

### CSP rollout

Ships **report-only**. Run it for two weeks, collect violations, add any
legitimate third-party origins via `neotec_csp_extra`, then set
`"neotec_csp_enforce": 1`.

Desk (`/app`) gets a looser `script-src` including `'unsafe-eval'` because the
Frappe desk evaluates client scripts. The structural directives -- `base-uri`,
`object-src 'none'`, `form-action`, `frame-ancestors` -- apply to both and are
where most of the value sits.

---

## Baseline seeder

`install.apply_baseline()` is idempotent and never downgrades a stricter value
an operator set by hand. Each field carries a comparison policy:

- `force` - always set to target
- `at_most` - keep current if already lower and non-zero
- `at_least` - keep current if already higher

Fields absent from the doctype (e.g. moved in a future major) are skipped
rather than raising.

Deliberately **not** fixture JSON: fixtures overwrite on every migrate and
would silently revert deliberate tightening.

---

## Pre-commit guard

```bash
python3 verify_tree.py
```

Runs with no dependencies and without frappe importable. Checks required
paths, that every hook target resolves to a real function, that no fixture
JSON has crept in, that no app code depends on Server Script, and that
`allow_error_traceback` is still forced to `0`.

---

## Notes for the assessor response

Four findings in NI-MUFTAAH-WAPT-001 state an incorrect root cause. Verified
against `frappe` `version-15`:

- **MUF-WA-001** is `System Settings.allow_error_traceback` (default `1`),
  read by `frappe.utils.response.is_traceback_allowed()`. Not `developer_mode`.
- **MUF-WA-002** `frappe/www/_test/` ships in Frappe core on every branch and
  is not gated by `developer_mode`. Every Frappe site serves it.
- **MUF-WA-005 / 007** core `subscribe()` is already
  `@rate_limit(limit=10, seconds=3600, ip_based=True)` and already double
  opt-in; it writes no record, only sends a signed confirmation link. The real
  residual risk is mail abuse plus absent email syntax validation.
- **MUF-WA-006** `validate_csrf_token()` returns early when the session has no
  CSRF token. Guests have none, because there is no session to ride. The
  meaningful check is `site_config.ignore_csrf`, which this app asserts.
