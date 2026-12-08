"""Login guard: restrict illegitimate sign-ins and log every sign-in with full metadata.

Where each check runs (verified against Frappe v15 and v16 source)
    before_login (v16 only)   before the password is checked: banned IPs and
                              blocked countries are refused without spending a
                              password check on them.
    on_login (v15 + v16)      after password and 2FA, before the session exists
                              (skipped for Guest: logout calls it too):
                              bans, countries, role-based country / IP rules,
                              impossible travel. Raising here aborts the login.
    on_session_creation       successful sign-in -> Neotec Login Event.
    after_request             failed sign-ins -> Neotec Login Event, password
                              spraying counters, automatic IP bans.
    auth_hooks (after_auth)   banned IPs get 403 on guest requests (and on
                              signed-in requests if Settings say so). Runs after
                              token authentication, so integrations are not guests.
    on_logout                 sign-out event.

Blocked sign-ins get Frappe's exact wrong-password response ("Invalid login
credentials", HTTP 401).
A different message would tell an attacker the password was correct. The real
reason is in the Login Event and the alert.

Modes (Settings > Login guard mode, overridable in site_config):
    Off       nothing logged or enforced
    Monitor   everything logged and alerted, nothing blocked ("Would Block")
    Enforce   rules block sign-ins
"""

import hashlib
import json

import frappe
from frappe import _
from frappe.utils import add_to_date, cint, get_datetime, now_datetime

from neotec_hardening import geo, ua
from neotec_hardening.settings import country_list, get_settings, guard_mode, line_list

# Frappe's own wrong-password message (LoginManager.fail, v15 and v16), untranslated
# exactly as Frappe sends it. A blocked sign-in must look identical.
GENERIC_FAIL = "Invalid login credentials"

LOGIN_PATHS = ("/api/method/login", "/api/v1/method/login", "/api/v2/method/login")
LOGIN_METHOD_PREFIXES = (
	"login",
	"frappe.www.login.login_via_token",
	"frappe.www.login.login_via_key",
	"frappe.integrations.oauth2_logins.",
)

# ---------------------------------------------------------------------------
# Context helpers
# ---------------------------------------------------------------------------


def _request_method_name() -> str:
	req = getattr(frappe.local, "request", None)
	path = (getattr(req, "path", "") or "") if req else ""
	cmd = (frappe.local.form_dict or {}).get("cmd") if getattr(frappe.local, "form_dict", None) else None
	if cmd:
		return str(cmd)
	for prefix in ("/api/method/", "/api/v1/method/", "/api/v2/method/"):
		if path.startswith(prefix):
			return path[len(prefix) :].strip("/")
	return ""


def is_login_request() -> bool:
	name = _request_method_name()
	return any(name == p or (p.endswith(".") and name.startswith(p)) for p in LOGIN_METHOD_PREFIXES)


def login_method_label(name: str, form: dict) -> str:
	if name == "login":
		return "Password + 2FA" if form.get("otp") else "Password"
	if name.endswith("login_via_token") or name.endswith("login_via_key"):
		return "Email link"
	if name.endswith(".impersonate"):
		return "Impersonation"
	if name.startswith("frappe.integrations.oauth2_logins."):
		return "OAuth: " + name.rsplit(".", 1)[-1].replace("login_via_", "")
	return name or "Other"


def collect_context(user=None) -> dict:
	"""Everything we know about this sign-in attempt. Never touches the password."""
	s = get_settings()
	meta = geo.network_meta()
	ip, fallback = geo.resolve_ip(meta, s.client_ip_source or "frappe")
	g = geo.lookup(ip) if ip else dict(geo.EMPTY)
	agent = geo._header("User-Agent")[:500]
	parsed = ua.parse(agent)
	form = frappe.local.form_dict or {}
	name = _request_method_name()
	return {
		"user": (user or form.get("usr") or "")[:140],
		"ip": ip,
		"ip_source": s.client_ip_source or "frappe",
		**{k: g.get(k) for k in geo.EMPTY},
		"user_agent": agent,
		**parsed,
		"device_key": ua.device_key(parsed),
		"accept_language": geo._header("Accept-Language")[:140],
		"referer": geo._header("Referer")[:300],
		"login_method": login_method_label(name, form),
		"network_meta": meta,
		"ip_fallback": fallback,
	}


# ---------------------------------------------------------------------------
# Rules (pure where possible)
# ---------------------------------------------------------------------------


def evaluate_country(country_code: str, allowed: set, denied: set, unknown_action: str):
	"""Return a reason string if the country is not allowed, else None."""
	if not country_code:
		return "unknown country" if unknown_action == "Block" and (allowed or denied) else None
	if country_code in denied:
		return f"country {country_code} is blocked"
	if allowed and country_code not in allowed:
		return f"country {country_code} is not in the allowed list"
	return None


def travel_speed_kmh(prev: dict, cur: dict):
	"""km/h between two located events, or None if either lacks coordinates."""
	try:
		km = geo.haversine_km(
			float(prev["latitude"]), float(prev["longitude"]), float(cur["latitude"]), float(cur["longitude"])
		)
	except (TypeError, ValueError, KeyError):
		return None
	hours = max(
		(get_datetime(cur["event_time"]) - get_datetime(prev["event_time"])).total_seconds() / 3600, 1 / 60
	)
	return km / hours


def _active_bans():
	from neotec_hardening.guard import _cache

	def load():
		now = now_datetime()
		rows = frappe.get_all(
			"Neotec IP Ban",
			filters={"enabled": 1},
			fields=["name", "ip_or_cidr", "expires_on"],
		)
		return [
			[r.name, r.ip_or_cidr, str(r.expires_on or "")]
			for r in rows
			if not r.expires_on or get_datetime(r.expires_on) > now
		]

	try:
		return _cache().get_value("neotec_ip_bans", generator=load) or []
	except Exception:
		return []


def clear_ban_cache(*args, **kwargs):
	from neotec_hardening.guard import _cache

	try:
		_cache().delete_value("neotec_ip_bans")
	except Exception:
		pass


def is_trusted(ip: str) -> bool:
	return bool(ip) and geo.ip_in_any(ip, line_list(get_settings().trusted_networks))


def banned(ip: str):
	"""Return the ban record name if the IP is banned. Trusted networks never are."""
	if not ip or is_trusted(ip):
		return None
	now = now_datetime()
	for name, net, expires in _active_bans():
		if expires and get_datetime(expires) <= now:
			continue
		if geo.ip_in_any(ip, [net]):
			return name
	return None


def _user_roles(user):
	try:
		return set(frappe.get_roles(user))
	except Exception:
		return set()


def evaluate(ctx: dict, user: str | None):
	"""All rules. Returns (block_reasons, risk_flags)."""
	s = get_settings()
	reasons, flags = [], []
	if ctx.get("ip_fallback"):
		flags.append("ip_fallback")
	unknown_action = s.unknown_country_action or "Allow"

	if ban := banned(ctx["ip"]):
		reasons.append(f"IP banned ({ban})")
		flags.append("banned_ip")

	if r := evaluate_country(
		ctx.get("country_code") or "",
		country_list(s.allowed_countries),
		country_list(s.denied_countries),
		unknown_action,
	):
		reasons.append(r)
		flags.append("blocked_country")

	if not user or user == "Guest":
		return reasons, flags

	roles = _user_roles(user)
	privileged = bool(roles & set(line_list(s.privileged_roles)))
	if privileged:
		flags.append("privileged")

	history = frappe.get_all(
		"Neotec Login Event",
		filters={
			"user": user,
			"event": "Login Success",
			"event_time": (">", add_to_date(now_datetime(), days=-90)),
		},
		fields=["country_code", "device_key", "latitude", "longitude", "event_time"],
		order_by="event_time desc",
		limit=200,
	)
	known_countries = {h.country_code for h in history if h.country_code}
	known_devices = {h.device_key for h in history if h.device_key}
	if history and ctx.get("country_code") and ctx["country_code"] not in known_countries:
		flags.append("new_country")
	if history and ctx.get("device_key") not in known_devices:
		flags.append("new_device")

	last_located = next((h for h in history if h.latitude is not None and h.longitude is not None), None)
	speed = None
	if last_located and ctx.get("latitude") is not None:
		speed = travel_speed_kmh(last_located, dict(ctx, event_time=now_datetime()))
		if speed and speed > cint(s.impossible_travel_kmh or 900):
			flags.append("impossible_travel")
			ctx["travel_kmh"] = round(speed)

	for pol in s.get("role_policies") or []:
		if pol.role not in roles:
			continue
		allowed = country_list(pol.allowed_countries)
		cc = ctx.get("country_code") or ""
		if allowed and not cc:
			# Unknown country (private IP, missing geo database, failed lookup):
			# follow Settings > When Country Is Unknown instead of failing closed.
			if unknown_action == "Block":
				reasons.append(f"role {pol.role}: country unknown")
			elif "geo_unknown" not in flags:
				flags.append("geo_unknown")
		elif allowed and cc not in allowed:
			reasons.append(f"role {pol.role}: country {cc} not allowed")
		cidrs = line_list(pol.allowed_cidrs)
		if cidrs and not geo.ip_in_any(ctx["ip"], cidrs):
			reasons.append(f"role {pol.role}: IP {ctx['ip'] or 'unknown'} outside allowed networks")
		if cint(pol.block_impossible_travel) and "impossible_travel" in flags:
			reasons.append(f"role {pol.role}: impossible travel ({ctx.get('travel_kmh')} km/h)")
	return reasons, flags


def risk_score(flags, reasons) -> int:
	weights = {
		"banned_ip": 60,
		"blocked_country": 40,
		"impossible_travel": 40,
		"new_country": 20,
		"new_device": 10,
		"spray_ip": 50,
		"privileged": 10,
	}
	return min(100, sum(weights.get(f, 0) for f in flags) + (20 if reasons else 0))


# ---------------------------------------------------------------------------
# Event writing
# ---------------------------------------------------------------------------


def _session_ref():
	sid = getattr(getattr(frappe.local, "session", None), "sid", None) or ""
	return hashlib.sha256(sid.encode()).hexdigest()[:16] if sid and sid != "Guest" else ""


def write_event(event: str, ctx: dict, reason="", flags=(), commit=False, **extra):
	if not cint(get_settings().log_login_events) or guard_mode() == "Off":
		return None
	try:
		doc = frappe.get_doc(
			{
				"doctype": "Neotec Login Event",
				"event": event,
				"event_time": now_datetime(),
				"user": ctx.get("user") or "",
				"reason": (reason or "")[:500],
				"risk_flags": ", ".join(sorted(set(flags))),
				"risk_score": risk_score(flags, [reason] if reason and event != "Login Success" else []),
				"network_meta": json.dumps(ctx.get("network_meta") or {}),
				**{
					k: ctx.get(k)
					for k in (
						"ip",
						"ip_source",
						"country_code",
						"country",
						"region",
						"city",
						"latitude",
						"longitude",
						"asn",
						"network_org",
						"geo_provider",
						"user_agent",
						"browser",
						"browser_version",
						"os",
						"os_version",
						"device_type",
						"device_key",
						"accept_language",
						"referer",
						"login_method",
					)
				},
				**extra,
			}
		)
		doc.insert(ignore_permissions=True)
		if commit:
			frappe.db.commit()
		return doc.name
	except Exception:
		frappe.logger("neotec_hardening").error("could not write login event", exc_info=True)
		return None


def _alert_for(ctx, event, reasons, flags):
	from neotec_hardening.alerts import raise_alert

	if reasons:
		raise_alert(
			"Login blocked" if event == "Login Blocked" else "Login would be blocked",
			"High" if "privileged" in flags else "Medium",
			f"{event}: {ctx.get('user') or 'unknown user'} from {ctx.get('ip')} ({ctx.get('country_code') or '??'})",
			user=ctx.get("user"),
			ip=ctx.get("ip"),
			country_code=ctx.get("country_code"),
			details={
				"reasons": reasons,
				"flags": flags,
				"city": ctx.get("city"),
				"device": ctx.get("device_key"),
			},
			dedupe=f"block|{ctx.get('user')}|{ctx.get('ip')}",
		)
		return
	interesting = {"impossible_travel", "new_country", "geo_unknown"} & set(flags)
	if "privileged" in flags:
		interesting |= {"new_device"} & set(flags)
	if interesting:
		raise_alert(
			"Unusual sign-in",
			"High" if "impossible_travel" in flags or "privileged" in flags else "Low",
			f"{ctx.get('user')} signed in from {ctx.get('city') or '?'}, {ctx.get('country') or '?'} ({', '.join(sorted(interesting))})",
			user=ctx.get("user"),
			ip=ctx.get("ip"),
			country_code=ctx.get("country_code"),
			details={"flags": flags, "travel_kmh": ctx.get("travel_kmh"), "device": ctx.get("device_key")},
			dedupe=f"unusual|{ctx.get('user')}|{ctx.get('country_code')}|{ctx.get('device_key')}",
		)


def _deny():
	frappe.local.response["message"] = GENERIC_FAIL
	raise frappe.AuthenticationError


# ---------------------------------------------------------------------------
# Hooks
# ---------------------------------------------------------------------------


def _fail_open(fn):
	"""A guard bug must never stop people signing in. Only deliberate denials
	(AuthenticationError) and deliberate HTTP refusals propagate."""
	import functools

	from werkzeug.exceptions import HTTPException

	@functools.wraps(fn)
	def wrapper(*args, **kwargs):
		try:
			return fn(*args, **kwargs)
		except (frappe.AuthenticationError, HTTPException):
			raise
		except Exception:
			frappe.logger("neotec_hardening").error(f"login guard {fn.__name__} failed open", exc_info=True)
			return None

	return wrapper


@_fail_open
def before_login(login_manager=None):
	"""Frappe v16: runs before the password check."""
	mode = guard_mode()
	if mode == "Off":
		return
	ctx = collect_context()
	reasons, flags = evaluate(ctx, None)
	if not reasons:
		return
	if mode == "Enforce":
		frappe.local.neotec_login_logged = True
		write_event("Login Blocked", ctx, "; ".join(reasons), flags, commit=True)
		_alert_for(ctx, "Login Blocked", reasons, flags)
		frappe.db.commit()
		_deny()
	# Monitor mode: on_login evaluates again with the user's roles and logs it.


@_fail_open
def on_login(login_manager=None):
	"""Runs after password + 2FA, before the session is created."""
	mode = guard_mode()
	if mode == "Off":
		return
	user = getattr(login_manager, "user", None) or (frappe.local.form_dict or {}).get("usr")
	if not user or user == "Guest":
		# Logout calls login_as("Guest") -> on_login; never block a sign-out.
		return
	ctx = collect_context(user)
	current = getattr(getattr(frappe.local, "session", None), "user", None)
	if current and current not in ("Guest", user):
		# impersonate(): on_login runs while the impersonator still owns the session.
		ctx["impersonated_by"] = current
	reasons, flags = evaluate(ctx, user)
	frappe.local.neotec_login_ctx = (ctx, flags, reasons)
	if reasons and mode == "Enforce":
		frappe.local.neotec_login_logged = True
		write_event("Login Blocked", ctx, "; ".join(reasons), flags, commit=True)
		_alert_for(ctx, "Login Blocked", reasons, flags)
		frappe.db.commit()
		_deny()


@_fail_open
def on_session_creation(login_manager=None):
	user = getattr(login_manager, "user", None) or getattr(frappe.session, "user", None)
	if not user or user == "Guest" or guard_mode() == "Off":
		return
	stash = getattr(frappe.local, "neotec_login_ctx", None)
	ctx, flags, reasons = stash if stash and stash[0].get("user") == user else (collect_context(user), [], [])
	try:
		from frappe.twofactor import should_run_2fa

		two_fa = 1 if should_run_2fa(user) else 0
	except Exception:
		two_fa = 0
	event = "Would Block" if reasons else "Login Success"
	reason = "; ".join(reasons)
	impersonator = ctx.get("impersonated_by") or ""
	write_event(
		event, ctx, reason, flags, two_factor=two_fa, session_ref=_session_ref(), impersonated_by=impersonator
	)
	if event == "Would Block":
		# Keep a success row too, so history-based rules still learn this login.
		write_event("Login Success", ctx, "", flags, two_factor=two_fa, session_ref=_session_ref())
	frappe.local.neotec_login_logged = True
	_alert_for(ctx, event, reasons, flags)


@_fail_open
def on_logout(login_manager=None):
	if guard_mode() == "Off":
		return
	user = getattr(frappe.session, "user", None)
	if user and user != "Guest":
		write_event("Logout", collect_context(user), session_ref=_session_ref())


# ---------------------------------------------------------------------------
# Request hooks
# ---------------------------------------------------------------------------


@_fail_open
def after_auth():
	"""auth_hook: refuse guest requests from banned IPs (and signed-in ones if configured).

	Runs after cookie and token authentication, so API-key integrations are
	seen as their user, not as guests (see guard.py)."""
	if guard_mode() != "Enforce":
		return
	req = getattr(frappe.local, "request", None)
	if req is None or req.method == "OPTIONS":
		return
	ip = geo.client_ip()
	ban = banned(ip)
	if not ban:
		return
	user = getattr(getattr(frappe.local, "session", None), "user", None) or "Guest"
	if user != "Guest" and not cint(get_settings().apply_bans_to_sessions):
		return
	_count_ban_hit(ban, ip)
	from werkzeug.exceptions import Forbidden

	raise Forbidden("Not permitted")


def _count_ban_hit(ban, ip):
	from neotec_hardening.guard import _key, redis_cmd

	try:
		k = _key("banhit", ban)
		n = int(redis_cmd("incrby", k, 1))
		if n == 1:
			redis_cmd("expire", k, 600)
			frappe.db.sql(
				"update `tabNeotec IP Ban` set hits = ifnull(hits,0) + 1, last_hit = %s where name = %s",
				(now_datetime(), ban),
			)
			frappe.db.commit()
	except Exception:
		pass


@_fail_open
def after_request(response=None, request=None):
	"""Log failed sign-ins and detect password spraying."""
	if response is None or guard_mode() == "Off":
		return
	if not is_login_request() or getattr(frappe.local, "neotec_login_logged", False):
		return
	if response.status_code < 400:
		return
	try:
		ctx = collect_context()
		message = ""
		try:
			message = (json.loads(response.get_data() or b"{}") or {}).get("message") or ""
		except Exception:
			pass
		flags = []
		if spray_check(ctx):
			flags.append("spray_ip")
		write_event(
			"Login Failed", ctx, str(message)[:300] or f"HTTP {response.status_code}", flags, commit=True
		)
	except Exception:
		frappe.logger("neotec_hardening").error("failed-login logging failed", exc_info=True)


def spray_check(ctx) -> bool:
	"""Count failures and distinct usernames per IP; auto-ban when thresholds are crossed."""
	from neotec_hardening.guard import _key, redis_cmd

	ip = ctx.get("ip")
	if not ip or is_trusted(ip):
		return False
	s = get_settings()
	window = max(1, cint(s.spray_window_minutes or 15)) * 60
	try:
		fk, uk = _key("spray_f", ip), _key("spray_u", ip)
		fails = int(redis_cmd("incrby", fk, 1))
		if fails == 1:
			redis_cmd("expire", fk, window)
		redis_cmd("sadd", uk, (ctx.get("user") or "?")[:140])
		redis_cmd("expire", uk, window)
		users = int(redis_cmd("scard", uk))
	except Exception:
		return False
	if fails < cint(s.spray_failures or 20) and users < cint(s.spray_distinct_users or 5):
		return False
	if not banned(ip):
		auto_ban(ip, f"{fails} failed sign-ins for {users} usernames in {window // 60} min", ctx)
	return True


def auto_ban(ip, reason, ctx=None):
	from neotec_hardening.alerts import raise_alert

	s = get_settings()
	mode = guard_mode()
	hours = cint(s.auto_ban_hours or 24)
	if is_trusted(ip):
		return
	if mode == "Enforce":
		frappe.get_doc(
			{
				"doctype": "Neotec IP Ban",
				"ip_or_cidr": ip,
				"source": "Auto",
				"reason": reason[:500],
				"enabled": 1,
				"expires_on": add_to_date(now_datetime(), hours=hours) if hours else None,
			}
		).insert(ignore_permissions=True)
		clear_ban_cache()
	raise_alert(
		"IP auto-banned" if mode == "Enforce" else "IP would be auto-banned",
		"High",
		f"Password spraying from {ip} ({(ctx or {}).get('country_code') or '??'}): {reason}",
		ip=ip,
		country_code=(ctx or {}).get("country_code"),
		details={"reason": reason, "hours": hours, "org": (ctx or {}).get("network_org")},
		dedupe=f"spray|{ip}",
	)
	frappe.db.commit()
