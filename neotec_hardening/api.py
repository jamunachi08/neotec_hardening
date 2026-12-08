"""Posture check and Desk endpoints. Every endpoint is System Manager only,
except csrf_probe, which any signed-in user may call (it changes nothing).

Statuses
    PASS   control verified from live settings
    FAIL   control missing or switched off
    WARN   partly covered; read the detail
    EDGE   cannot be closed by a site app; needs Frappe Cloud or an edge WAF
    INFO   no action; recorded for the assessor
"""

import json

import frappe
from frappe import _
from frappe.utils import add_days, cint, today

FINDING_TITLES = {
	"MUF-WA-001": "Verbose framework tracebacks",
	"MUF-WA-002": "Development / test pages exposed",
	"MUF-WA-003": "Content Security Policy not set",
	"MUF-WA-004": "No rate limiting on unauthenticated endpoints",
	"MUF-WA-005": "Guest-callable subscription endpoint",
	"MUF-WA-006": "CSRF enforcement",
	"MUF-WA-007": "Weak input validation",
	"MUF-WA-008": "Technology fingerprint disclosure",
	"MUF-WA-009": "Unauthenticated diagnostic endpoint (ping)",
	"MUF-WA-010": "GraphQL not exposed",
	"MUF-WA-011": "JavaScript source maps exposed",
	"MUF-WA-012": "Offensive attack simulation",
	"BASE-2FA": "Two-factor sign-in for System Managers",
	"BASE-GATE": "Guest API allowlist",
	"BASE-CONF": "Risky site_config keys",
	"BASE-LOGIN": "Login guard (location rules, spraying bans)",
	"BASE-GEO": "Sign-in geolocation",
	"BASE-ALERT": "Security alert delivery",
	"BASE-FLEET": "Fleet endpoint key",
}


def _check(finding, status, detail, owner="site"):
	return {
		"finding": finding,
		"title": FINDING_TITLES.get(finding, finding),
		"status": status,
		"detail": detail,
		"owner": owner,
	}


def _only_sm():
	if frappe.session.user != "Administrator" and "System Manager" not in frappe.get_roles():
		raise frappe.PermissionError(_("Not permitted"))


def collect_posture():
	from neotec_hardening.guard import MODE_ENFORCE, MODE_MONITOR, _mode, _rate_config
	from neotec_hardening.security import DEFAULT_BLOCKED_PATHS, _as_list

	conf = frappe.conf
	off = bool(conf.get("neotec_hardening_disabled"))
	r = []

	if off:
		r.append(_check("ALL", "FAIL", "neotec_hardening_disabled = 1: every request-layer control is off"))

	tb = cint(frappe.get_system_settings("allow_error_traceback"))
	scope = str(conf.get("neotec_guest_error_scope") or "guest")
	r.append(
		_check(
			"MUF-WA-001",
			"PASS" if not tb else "FAIL",
			f"System Settings > Allow Error Traceback = {tb}; guest error sanitiser scope = {scope}",
		)
	)

	blocked = _as_list(conf.get("neotec_blocked_paths"), DEFAULT_BLOCKED_PATHS)
	r.append(
		_check(
			"MUF-WA-002",
			"PASS" if (not off and any(p.rstrip("/") == "/_test" for p in blocked)) else "WARN",
			f"App blocks: {', '.join(blocked)} (Frappe Cloud also shipped a fix, ticket 76773)",
		)
	)

	if off or conf.get("neotec_csp_disabled"):
		r.append(_check("MUF-WA-003", "FAIL", "CSP header switched off"))
	else:
		enforce = bool(conf.get("neotec_csp_enforce"))
		r.append(
			_check(
				"MUF-WA-003",
				"PASS" if enforce else "WARN",
				"CSP enforced"
				if enforce
				else "CSP in report-only mode. Enforce after the observation window",
			)
		)

	attempts = cint(frappe.get_system_settings("allow_consecutive_login_attempts"))
	lockout = cint(frappe.get_system_settings("allow_login_after_fail"))
	rate_mode = _mode("neotec_guest_rate_mode", MODE_ENFORCE)
	cfg = _rate_config()
	budget = conf.get("rate_limit")
	r.append(
		_check(
			"MUF-WA-004",
			"WARN" if (rate_mode == MODE_ENFORCE and 0 < attempts <= 5 and not off) else "FAIL",
			f"Password sign-in: Frappe's own lockout after {attempts} consecutive failures for {lockout}s, "
			"counted per user and per client IP (the app cannot throttle /api/method/login: Frappe "
			f"processes it before any app hook). Other guest endpoints: app throttle {rate_mode}, "
			f"{cfg['per_minute']}/min per IP; password reset / email link / sign-up "
			f"{cfg['auth_per_minute']}/min per IP. "
			f"Site compute budget (Frappe Cloud rate_limit): {json.dumps(budget) if budget else 'not set'}. "
			"Per-IP limits at the proxy/WAF are still needed.",
			owner="site + Frappe Cloud",
		)
	)

	override = (frappe.get_hooks("override_whitelisted_methods") or {}).get(
		"frappe.email.doctype.newsletter.newsletter.subscribe"
	)
	target = override[-1] if isinstance(override, list) else override
	disabled_nl = bool(conf.get("neotec_disable_guest_newsletter"))
	import importlib.util

	try:
		newsletter_in_core = (
			importlib.util.find_spec("frappe.email.doctype.newsletter.newsletter") is not None
		)
	except ModuleNotFoundError:
		newsletter_in_core = False
	if not newsletter_in_core:
		na = "Not applicable: this Frappe version has no Newsletter in core (the guest endpoint does not exist)"
		r.append(_check("MUF-WA-005", "INFO", na, owner="-"))
	else:
		detail = (
			"Guest subscribe disabled (403)"
			if disabled_nl
			else f"subscribe -> {target}; "
			f"{cint(conf.get('neotec_newsletter_rate_limit') or 3)}/hour per IP, double opt-in kept"
		)
		r.append(_check("MUF-WA-005", "PASS" if target and not off else "FAIL", detail))

	r.append(
		_check(
			"MUF-WA-006",
			"PASS" if not conf.get("ignore_csrf") else "FAIL",
			f"site_config.ignore_csrf = {conf.get('ignore_csrf')}. Guests hold no CSRF token by design; "
			"run the signed-in CSRF self-test on the Neotec Security page for evidence",
		)
	)

	if newsletter_in_core:
		r.append(
			_check(
				"MUF-WA-007",
				"PASS" if target and not off else "FAIL",
				"RFC 5321 length + syntax validation runs before the confirmation email is queued",
			)
		)
	else:
		r.append(_check("MUF-WA-007", "INFO", "Not applicable: no Newsletter in core", owner="-"))

	r.append(
		_check(
			"MUF-WA-008",
			"EDGE",
			"App strips X-Page-Name / X-From-Cache / X-Powered-By. 'Server: Frappe Cloud' and "
			"x-proxy-upstream are added by the Frappe Cloud proxy",
			owner="Frappe Cloud",
		)
	)

	r.append(
		_check(
			"MUF-WA-009",
			"PASS" if rate_mode == MODE_ENFORCE and not off else "WARN",
			"/api/method/ping stays available (platform health checks may use it) and counts "
			"against the guest throttle",
		)
	)
	r.append(_check("MUF-WA-010", "INFO", "Negative result; nothing to remediate", owner="-"))
	r.append(
		_check(
			"MUF-WA-011",
			"EDGE",
			"/assets/**.map is served by nginx and never reaches Python. Needs a proxy rule",
			owner="Frappe Cloud",
		)
	)
	r.append(_check("MUF-WA-012", "INFO", "Not vulnerable within the tested scope", owner="-"))

	twofa = cint(frappe.db.get_single_value("System Settings", "enable_two_factor_auth"))
	role_2fa = (
		cint(frappe.db.get_value("Role", "System Manager", "two_factor_auth"))
		if frappe.get_meta("Role").has_field("two_factor_auth")
		else 0
	)
	r.append(
		_check(
			"BASE-2FA",
			"PASS" if twofa and role_2fa else "FAIL",
			f"System Settings 2FA = {twofa}; System Manager role requires 2FA = {role_2fa}",
		)
	)

	gate = _mode("neotec_guest_api_mode", MODE_MONITOR)
	r.append(
		_check(
			"BASE-GATE",
			{"enforce": "PASS", "monitor": "WARN"}.get(gate, "FAIL"),
			f"Guest API allowlist mode = {gate}. Review Guest Method Stats, then enforce",
		)
	)

	from neotec_hardening.audit import site_config_risks

	risks = site_config_risks()
	r.append(
		_check(
			"BASE-CONF",
			"FAIL" if risks else "PASS",
			"; ".join(f"{x['key']}: {x['why']}" for x in risks) or "No risky keys found",
		)
	)
	from neotec_hardening.settings import get_settings, guard_mode, line_list

	s = get_settings()
	mode = guard_mode()
	r.append(
		_check(
			"BASE-LOGIN",
			{"Enforce": "PASS", "Monitor": "WARN"}.get(mode, "FAIL"),
			f"Mode {mode}; allowed countries: {s.allowed_countries or 'any'}; blocked: {s.denied_countries or 'none'}; "
			f"{len(s.get('role_policies') or [])} role rule(s); spray ban at {s.spray_failures} failures / "
			f"{s.spray_distinct_users} usernames per {s.spray_window_minutes} min",
		)
	)
	geo_status = s.get("geo_db_status") or "no database status yet"
	r.append(
		_check(
			"BASE-GEO",
			"FAIL"
			if (s.geo_provider or "None") == "None"
			else ("WARN" if "failed" in geo_status or "missing" in geo_status else "PASS"),
			f"Provider {s.geo_provider}; client IP source {s.client_ip_source}; {geo_status}",
		)
	)
	r.append(
		_check(
			"BASE-ALERT",
			"PASS" if line_list(s.alert_recipients) else "WARN",
			f"Email recipients: {len(line_list(s.alert_recipients))}; Desk notifications to System Managers: "
			f"{'on' if cint(s.notify_system_managers) else 'off'}; minimum severity {s.alert_min_severity}",
		)
	)
	r.append(_fleet_key_check(conf))
	return r


def _fleet_key_check(conf):
	import os

	if not conf.get("neotec_fleet_key"):
		return _check("BASE-FLEET", "INFO", "No neotec_fleet_key: fleet endpoint is off (404)", owner="-")
	try:
		common = frappe.get_file_json(os.path.join(frappe.local.sites_path, "common_site_config.json"))
	except Exception:
		common = {}
	if common.get("neotec_fleet_key"):
		return _check(
			"BASE-FLEET",
			"WARN",
			"Fleet key is set in bench Config, so every site on the bench shares it: one leaked key "
			"lets anyone read every tenant's summary. Prefer a different key per site (Site Config) "
			"and store it on that tenant's Neotec Fleet Tenant record.",
		)
	return _check("BASE-FLEET", "PASS", "Per-site fleet key", owner="site")


@frappe.whitelist()
def posture():
	_only_sm()
	return collect_posture()


def print_posture():
	"""bench execute neotec_hardening.api.print_posture (dedicated servers / local benches)."""
	rows = collect_posture()
	width = max(len(r["title"]) for r in rows)
	print("\nNeotec Hardening - posture check\n" + "=" * (width + 34))
	for r in rows:
		print(f"{r['status']:<5} {r['finding']:<11} {r['title']:<{width}}  [{r['owner']}]")
		print(f"      {r['detail']}\n")
	return rows


# ---------------------------------------------------------------------------
# Guest API activity
# ---------------------------------------------------------------------------


@frappe.whitelist()
def guest_activity(days=14):
	_only_sm()
	from neotec_hardening.guard import is_allowed
	from neotec_hardening.tasks import flush_guest_stats

	flush_guest_stats()
	rows = frappe.db.sql(
		"""select method, sum(allowed_hits) as allowed_hits, sum(unlisted_hits) as unlisted_hits,
			sum(blocked) as blocked, sum(throttled) as throttled, max(day) as last_day,
			max(last_ip) as sample_ip
		from `tabNeotec Guest Method Stat` where day >= %s
		group by method order by (sum(unlisted_hits) + sum(allowed_hits)) desc limit 500""",
		add_days(today(), -cint(days)),
		as_dict=True,
	)
	extra = frappe.conf.get("neotec_guest_api_allow") or []
	for row in rows:
		kind, _sep, name = (
			row.method.partition(":") if row.method.startswith("resource:") else ("method", "", row.method)
		)
		row["allowed_now"] = is_allowed(kind, name, extra) if not row.method.endswith("-bucket") else None
	unlisted = sorted({r.method for r in rows if r.get("allowed_now") is False})
	return {"rows": rows, "unlisted": unlisted, "current_extra": extra}


# ---------------------------------------------------------------------------
# CSRF self-test target (MUF-WA-006 evidence for signed-in sessions)
# ---------------------------------------------------------------------------


@frappe.whitelist(methods=["POST"])
def csrf_probe():
	"""Does nothing. The Desk page calls it with a forged token and expects a rejection."""
	return {"ok": True, "user": frappe.session.user}


# ---------------------------------------------------------------------------
# Exposure audit
# ---------------------------------------------------------------------------


@frappe.whitelist(methods=["POST"])
def start_audit():
	_only_sm()
	frappe.enqueue(
		"neotec_hardening.audit.run_exposure_audit",
		queue="long",
		timeout=1800,
		job_id=f"neotec_hardening_audit::{frappe.local.site}",
		deduplicate=True,
	)
	return {"queued": True}


@frappe.whitelist()
def get_audit():
	_only_sm()
	from neotec_hardening.audit import CACHE_KEY
	from neotec_hardening.guard import _cache

	raw = _cache().get_value(CACHE_KEY)
	return json.loads(raw) if raw else None


@frappe.whitelist(methods=["POST"])
def files_make_private(doctypes, dry_run=1, include_images=0, limit=500):
	_only_sm()
	from neotec_hardening.audit import make_files_private

	return make_files_private(doctypes, dry_run=dry_run, include_images=include_images, limit=limit)


@frappe.whitelist(methods=["POST"])
def files_revert(log_name):
	_only_sm()
	from neotec_hardening.audit import revert_files_private

	return revert_files_private(log_name)


@frappe.whitelist(methods=["POST"])
def reapply_baseline():
	_only_sm()
	from neotec_hardening.install import apply_baseline

	return apply_baseline(force=True, trigger=frappe.session.user)


# ---------------------------------------------------------------------------
# 0.3.0: sign-in activity, alerts, bans, code scan, evidence, fleet, geo
# ---------------------------------------------------------------------------


@frappe.whitelist()
def login_summary(hours=24):  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	since = frappe.utils.add_to_date(frappe.utils.now_datetime(), hours=-cint(hours))
	if not frappe.db.table_exists("Neotec Login Event"):
		return {}
	by_event = frappe.db.sql(
		"select event, count(*) n from `tabNeotec Login Event` where event_time > %s group by event",
		since,
		as_dict=True,
	)
	by_country = frappe.db.sql(
		"""select ifnull(nullif(country_code,''),'??') cc, ifnull(nullif(country,''),'Unknown') country,
		sum(event='Login Success') ok, sum(event='Login Failed') failed,
		sum(event in ('Login Blocked','Would Block')) blocked
		from `tabNeotec Login Event` where event_time > %s group by cc, country order by count(*) desc limit 30""",
		since,
		as_dict=True,
	)
	recent = frappe.get_all(
		"Neotec Login Event",
		fields=[
			"name",
			"event_time",
			"event",
			"user",
			"ip",
			"country_code",
			"city",
			"network_org",
			"browser",
			"os",
			"device_type",
			"login_method",
			"two_factor",
			"risk_flags",
			"risk_score",
			"reason",
		],
		order_by="event_time desc",
		limit=100,
	)
	from neotec_hardening.settings import get_settings, guard_mode

	s = get_settings()
	return {
		"mode": guard_mode(),
		"geo_provider": s.geo_provider,
		"geo_status": s.get("geo_db_status"),
		"by_event": by_event,
		"by_country": by_country,
		"recent": recent,
	}


@frappe.whitelist()
def alerts_list(status="Open"):  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	filters = {} if status == "All" else {"status": status}
	return frappe.get_all(
		"Neotec Security Alert",
		filters=filters,
		fields=[
			"name",
			"alert_type",
			"severity",
			"status",
			"subject",
			"user",
			"ip",
			"country_code",
			"occurrences",
			"last_seen",
		],
		order_by="last_seen desc",
		limit=200,
	)


@frappe.whitelist(methods=["POST"])
def alert_set_status(name, status, note=None):  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	if status not in ("Open", "Acknowledged", "Closed"):
		frappe.throw("Invalid status")
	doc = frappe.get_doc("Neotec Security Alert", name)
	doc.status = status
	if note:
		doc.resolution_note = f"{doc.resolution_note or ''}\n{frappe.session.user}: {note}".strip()
	doc.save(ignore_permissions=True)
	return {"ok": True}


@frappe.whitelist()
def bans_list():  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	return frappe.get_all(
		"Neotec IP Ban",
		filters={"enabled": 1},
		fields=["name", "ip_or_cidr", "source", "reason", "expires_on", "hits", "last_hit"],
		order_by="creation desc",
		limit=500,
	)


@frappe.whitelist(methods=["POST"])
def ban_add(ip_or_cidr, reason="", hours=0):
	_only_sm()
	doc = frappe.get_doc(
		{
			"doctype": "Neotec IP Ban",
			"ip_or_cidr": ip_or_cidr,
			"reason": reason or f"Manual ban by {frappe.session.user}",
			"source": "Manual",
			"enabled": 1,
			"expires_on": frappe.utils.add_to_date(frappe.utils.now_datetime(), hours=cint(hours))
			if cint(hours)
			else None,
		}
	).insert()
	return {"name": doc.name}


@frappe.whitelist(methods=["POST"])
def ban_lift(name):
	_only_sm()
	frappe.db.set_value("Neotec IP Ban", name, "enabled", 0)
	from neotec_hardening.login_guard import clear_ban_cache

	clear_ban_cache()
	return {"ok": True}


@frappe.whitelist()
def geo_test(ip=None):
	_only_sm()
	from neotec_hardening import geo

	meta = geo.network_meta()
	ip = ip or geo.client_ip()
	return {"ip": ip, "network_meta": meta, "geo": geo.lookup(ip) if ip else None}


@frappe.whitelist(methods=["POST"])
def geo_update_now():
	_only_sm()
	frappe.enqueue("neotec_hardening.geo.ensure_db", queue="long", timeout=1800, force=1)
	return {"queued": True}


@frappe.whitelist(methods=["POST"])
def start_codescan():
	_only_sm()
	frappe.enqueue(
		"neotec_hardening.audit.run_codescan",
		queue="long",
		timeout=1800,
		job_id=f"neotec_hardening_codescan::{frappe.local.site}",
		deduplicate=True,
	)
	return {"queued": True}


@frappe.whitelist()
def get_codescan():
	_only_sm()
	from neotec_hardening.guard import _cache

	raw = _cache().get_value("neotec_hardening_last_codescan")
	return json.loads(raw) if raw else None


@frappe.whitelist(methods=["POST"])
def evidence_generate(period=None):
	_only_sm()
	from neotec_hardening.evidence import generate

	return generate(period=period or None, email=0)


@frappe.whitelist()
def evidence_list():  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	return frappe.get_all(
		"Neotec Evidence Pack",
		fields=["name", "period", "generated_on", "file"],
		order_by="creation desc",
		limit=24,
	)


@frappe.whitelist(methods=["POST"])
def log_csrf_result(result):
	_only_sm()
	from neotec_hardening.install import write_log

	return write_log(
		"CSRF self-test", frappe.session.user, json.loads(result) if isinstance(result, str) else result
	)


@frappe.whitelist()
def fleet_list():  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	return frappe.get_all(
		"Neotec Fleet Tenant",
		fields=[
			"name",
			"tenant_name",
			"site_url",
			"enabled",
			"pull_status",
			"last_pull",
			"last_error",
			"pass_count",
			"fail_count",
			"warn_count",
			"edge_count",
			"logins_24h",
			"failed_logins_24h",
			"blocked_24h",
			"open_alerts",
			"high_alerts",
			"active_bans",
			"app_version",
			"frappe_version",
		],
		order_by="tenant_name asc",
	)


@frappe.whitelist(methods=["POST"])
def fleet_pull_now(name=None):  # neotec-ignore: NH008, NH009 System Manager only (_only_sm)
	_only_sm()
	from neotec_hardening.fleet import pull_tenant

	names = [name] if name else frappe.get_all("Neotec Fleet Tenant", filters={"enabled": 1}, pluck="name")
	return [dict(pull_tenant(n), name=n) for n in names]
