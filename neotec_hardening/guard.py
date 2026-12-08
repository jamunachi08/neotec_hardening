"""Guest-request guard: per-IP throttle, guest API allowlist and error sanitiser.

Addresses
    MUF-WA-004 / 009  No observable rate limiting on unauthenticated endpoints
    MUF-WA-005 / 006  Guest-callable state-changing methods (inventory + allowlist)
    MUF-WA-001        Verbose error bodies (defence in depth behind the
                      System Settings fix)

Only requests made as Guest are touched. Signed-in users, API-key and token
callers are never throttled or blocked by this module.

When it runs (0.3.1)
    As an auth_hook. Frappe resolves cookie sessions in HTTPRequest() but checks
    API keys / OAuth tokens only in validate_auth(), which runs AFTER every
    before_request hook. Running here, after token authentication, is what keeps
    integrations from being treated as guests. Verified against v15 and v16.

What it does not cover
    Password sign-in (/api/method/login) is processed inside HTTPRequest(),
    before any hook, so this throttle cannot slow it down; "login" is excluded.
    Password guessing is limited by Frappe's own lockout, which counts failures
    per user AND per client IP (System Settings > Allow Consecutive Login
    Attempts / Allow Login After Fail). The sign-in bucket here covers the
    other guest auth endpoints: password reset, email-link, sign-up, LDAP/OAuth.

site_config keys (all optional):

    neotec_guest_rate_mode    "enforce" (default) | "monitor" | "off"
    neotec_guest_rate_limit   {"per_minute": 300, "auth_per_minute": 30}
    neotec_guest_api_mode     "monitor" (default) | "enforce" | "off"
    neotec_guest_stat_max_methods  distinct guest method names recorded per day
                              before the rest are counted as "(other)" (default 300)
    neotec_guest_api_allow    list[str] extra allowed methods; an entry ending
                              in "." or "*" is a prefix, "resource:<DocType>"
                              allows guest REST reads of that DocType
    neotec_guest_error_scope  "guest" (default) | "all" | "off"

Limits of an application-level throttle on Frappe Cloud
    * The client IP follows Settings > Client IP Source (geo.client_ip), with a
      fallback when the chosen header holds junk. If the upstream proxy passes
      client-supplied X-Forwarded-For values through, per-IP counters can still
      be dodged by rotating fake values. Verify (README, "Which client IP to
      trust"); an edge/WAF limit is the durable fix.
    * Settings > Trusted Networks (office egress) are never throttled.
    * Throttled requests still reach a worker for a few milliseconds. This
      caps abuse of expensive endpoints; it does not absorb a flood.
"""

import json
import re
import time

import frappe

MODE_OFF, MODE_MONITOR, MODE_ENFORCE = "off", "monitor", "enforce"

DEFAULT_RATE = {"per_minute": 300, "auth_per_minute": 30}

# Guest methods needed for sign-in, password reset, website analytics and the
# realtime handshake. Entries ending in "." are prefixes.
DEFAULT_GUEST_ALLOW = (
	"login",
	"logout",
	"ping",
	"frappe.www.login.",
	"frappe.integrations.oauth2_logins.",
	"frappe.integrations.oauth2.",
	"frappe.twofactor.",
	"frappe.realtime.",
	"frappe.core.doctype.user.user.reset_password",
	"frappe.core.doctype.user.user.update_password",
	"frappe.core.doctype.user.user.test_password_strength",
	"frappe.core.doctype.user.user.sign_up",
	"frappe.core.doctype.user.user.verify_password",
	"frappe.website.doctype.web_page_view.web_page_view.make_view_log",
	"frappe.website.doctype.web_form.web_form.",
	"frappe.www.contact.send_message",
	"frappe.email.doctype.newsletter.newsletter.subscribe",
	"frappe.email.doctype.newsletter.newsletter.confirm_subscription",
	"frappe.email.queue.unsubscribe",
	"frappe.translate.",
	"neotec_hardening.",
)

# Processed by Frappe inside HTTPRequest(), before any hook: never throttled or
# gated here (a 429 after the password check would only break a valid login).
PRE_AUTH_METHODS = ("login",)

# Guest auth endpoints that run as normal methods and use the stricter bucket.
AUTH_METHODS = (
	"frappe.www.login.",
	"frappe.integrations.oauth2_logins.",
	"frappe.integrations.doctype.ldap_settings.ldap_settings.login",
	"frappe.core.doctype.user.user.reset_password",
	"frappe.core.doctype.user.user.update_password",
	"frappe.core.doctype.user.user.sign_up",
	"frappe.twofactor.",
)

_METHOD_RE = re.compile(r"^/api/(?:v1/|v2/)?method/(?P<name>[^?#]+?)/?$")
_RESOURCE_RE = re.compile(r"^/api/(?:v1/)?resource/(?P<dt>[^/?#]+)")
_DOCUMENT_RE = re.compile(r"^/api/v2/(?:document|doctype)/(?P<dt>[^/?#]+)")
_SAFE = re.compile(r"[^A-Za-z0-9_.:/ -]")

# ---------------------------------------------------------------------------
# Pure helpers (unit tested without Frappe)
# ---------------------------------------------------------------------------


def classify_path(path: str):
	"""Map a request path to ("method", name) / ("resource", doctype) / (None, None)."""
	from urllib.parse import unquote

	path = path or "/"
	if not path.startswith("/api/"):
		return None, None
	m = _METHOD_RE.match(path)
	if m:
		name = _SAFE.sub("", unquote(m.group("name")))[:200]
		return ("method", name) if name else (None, None)
	m = _RESOURCE_RE.match(path) or _DOCUMENT_RE.match(path)
	if m:
		return "resource", _SAFE.sub("", unquote(m.group("dt")))[:140]
	return "other", _SAFE.sub("", path)[:200]


def matches(name: str, patterns) -> bool:
	for p in patterns or ():
		if not p:
			continue
		if p.endswith("*"):
			p = p[:-1]
			if name.startswith(p):
				return True
		elif p.endswith("."):
			if name.startswith(p):
				return True
		elif name == p:
			return True
	return False


def is_allowed(kind: str, name: str, extra=()) -> bool:
	if kind == "method":
		return matches(name, DEFAULT_GUEST_ALLOW) or matches(name, extra)
	if kind == "resource":
		return matches(f"resource:{name}", extra)
	# Unknown /api/* shapes are not dispatched to code as Guest in a way we can
	# name; treat them like methods so they show up in the inventory.
	return matches(name, extra)


def bucket_for(kind: str, name: str) -> str:
	if kind == "method" and matches(name, AUTH_METHODS):
		return "auth"
	return "general"


def sanitize_payload(payload: dict) -> dict:
	"""Remove traceback-bearing keys from a Frappe JSON error body.

	Keeps _server_messages (user-facing, already escaped), message and
	exc_type so the login page and web forms still show their messages.
	"""
	if not isinstance(payload, dict):
		return payload
	cleaned = {
		k: v for k, v in payload.items() if k not in ("exc", "exception", "_exc_source", "_debug_messages")
	}
	return cleaned


def _mode(key: str, default: str) -> str:
	value = str(frappe.conf.get(key) or default).strip().lower()
	return value if value in (MODE_OFF, MODE_MONITOR, MODE_ENFORCE) else default


def _rate_config() -> dict:
	cfg = dict(DEFAULT_RATE)
	user_cfg = frappe.conf.get("neotec_guest_rate_limit")
	if isinstance(user_cfg, dict):
		for k in cfg:
			try:
				if user_cfg.get(k) is not None:
					cfg[k] = max(1, int(user_cfg[k]))
			except (TypeError, ValueError):
				pass
	return cfg


def _cache():
	c = frappe.cache
	return c if hasattr(c, "get_value") else c()


def redis_cmd(cmd: str, *args, **kwargs):
	"""Run a raw Redis command, bypassing RedisWrapper's pickling overrides.

	RedisWrapper subclasses redis.Redis and pickles values in hset/hget/hgetall.
	Counters must stay plain integers, so every telemetry and throttle call goes
	through the unbound redis.Redis method with our own site-scoped key.
	"""
	import redis

	return getattr(redis.Redis, cmd)(_cache(), *args, **kwargs)


def _key(*parts) -> str:
	return "|".join(["neotec_hardening", frappe.local.site or "", *[str(p) for p in parts]])


def _is_guest() -> bool:
	session = getattr(frappe.local, "session", None)
	user = getattr(session, "user", None) if session else None
	return (user or "Guest") == "Guest"


# ---------------------------------------------------------------------------
# Telemetry (aggregated in Redis, flushed hourly to Neotec Guest Method Stat)
# ---------------------------------------------------------------------------


def _max_names() -> int:
	try:
		return max(5, int(frappe.conf.get("neotec_guest_stat_max_methods") or 300))
	except (TypeError, ValueError):
		return 300


def _record(name: str, field: str, ip: str):
	try:
		day = frappe.utils.today()
		hkey, ipkey = _key("gm", day), _key("gmip", day)
		# Cap distinct names per day: random method names must not grow Redis
		# and the stats table without bound.
		if not redis_cmd("hexists", ipkey, name) and int(redis_cmd("hlen", ipkey) or 0) >= _max_names():
			name = "(other)"
		redis_cmd("hincrby", hkey, f"{field}\t{name}", 1)
		redis_cmd("hset", ipkey, name, (ip or "")[:64])
		redis_cmd("expire", hkey, 3 * 86400)
		redis_cmd("expire", ipkey, 3 * 86400)
	except Exception:
		frappe.logger("neotec_hardening").debug("telemetry write failed", exc_info=True)


# ---------------------------------------------------------------------------
# auth_hook (runs after cookie AND token authentication)
# ---------------------------------------------------------------------------


def after_auth():
	if frappe.conf.get("neotec_hardening_disabled"):
		return
	request = getattr(frappe.local, "request", None)
	if request is None or request.method == "OPTIONS" or not _is_guest():
		return

	rate_mode = _mode("neotec_guest_rate_mode", MODE_ENFORCE)
	api_mode = _mode("neotec_guest_api_mode", MODE_MONITOR)
	if rate_mode == MODE_OFF and api_mode == MODE_OFF:
		return

	path = request.path or "/"
	kind, name = classify_path(path)
	cmd = (getattr(frappe.local, "form_dict", None) or {}).get("cmd")
	if (kind == "method" and name in PRE_AUTH_METHODS) or cmd in PRE_AUTH_METHODS:
		return

	from neotec_hardening import geo
	from neotec_hardening.settings import get_settings, line_list

	ip = geo.client_ip() or "unknown"
	trusted = ip != "unknown" and geo.ip_in_any(ip, line_list(get_settings().trusted_networks))

	if rate_mode != MODE_OFF and not trusted:
		_throttle(kind, name, ip, rate_mode)

	if kind and api_mode != MODE_OFF:
		label = name if kind == "method" else f"{kind}:{name}"
		extra = frappe.conf.get("neotec_guest_api_allow") or []
		if isinstance(extra, str):
			extra = [extra]
		allowed = is_allowed(kind, name, extra)
		_record(label, "hit" if allowed else "unlisted", ip)
		if not allowed and api_mode == MODE_ENFORCE:
			_record(label, "blocked", ip)
			from werkzeug.exceptions import Forbidden

			raise Forbidden("Not permitted")


def _throttle(kind, name, ip, mode):
	from werkzeug.exceptions import TooManyRequests

	cfg = _rate_config()
	bucket = bucket_for(kind, name) if kind else "general"
	limit = cfg["auth_per_minute"] if bucket == "auth" else cfg["per_minute"]
	window = int(time.time() // 60)
	try:
		key = _key("rl", bucket, ip, window)
		count = int(redis_cmd("incrby", key, 1))
		if count == 1:
			redis_cmd("expire", key, 120)
	except Exception:
		# Never fail closed because Redis hiccuped.
		frappe.logger("neotec_hardening").debug("throttle counter failed", exc_info=True)
		return

	if count > limit:
		_record(f"{bucket}-bucket", "throttled", ip)
		if mode == MODE_ENFORCE:
			retry_after = 60 - int(time.time() % 60)
			raise TooManyRequests(retry_after=retry_after)


# ---------------------------------------------------------------------------
# after_request -- error sanitiser
# ---------------------------------------------------------------------------


def sanitize_guest_error(response, request):
	if frappe.conf.get("neotec_hardening_disabled"):
		return
	scope = str(frappe.conf.get("neotec_guest_error_scope") or "guest").lower()
	if scope == "off" or response is None:
		return
	if scope == "guest" and not _is_guest():
		return
	if response.status_code < 400 or getattr(response, "direct_passthrough", False):
		return
	if getattr(response, "is_streamed", False) or response.mimetype != "application/json":
		return
	path = (request.path if request is not None else "") or ""
	if not path.startswith("/api/"):
		return
	data = response.get_data()
	if not data or len(data) > 1_000_000:
		return
	try:
		payload = json.loads(data)
	except ValueError:
		return
	cleaned = sanitize_payload(payload)
	if cleaned is not payload and cleaned != payload:
		response.set_data(json.dumps(cleaned))
