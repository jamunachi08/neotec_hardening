"""Fleet view across tenant sites.

Every tenant exposes a signed, read-only summary at
    /api/method/neotec_hardening.fleet.report
A control site (Settings > Fleet role = Controller) pulls each Neotec Fleet
Tenant hourly and shows one status row per tenant.

Signing
    Shared secret: site_config "neotec_fleet_key" (set it once in the bench
    group Config so every tenant on the bench shares it), or a per-tenant key
    on the Neotec Fleet Tenant record.
    Headers: X-Neotec-Fleet-Ts (unix seconds), X-Neotec-Fleet-Nonce (random),
             X-Neotec-Fleet-Sig = hex HMAC-SHA256(key, "ts\\nnonce\\nneotec-fleet-v1")
    Requests older than 5 minutes or with a reused nonce are rejected.
    With no key configured the endpoint answers 404, so it is off by default.

The summary carries counts and statuses only. No user names, no emails, no IPs.
"""

import hashlib
import hmac
import json
import secrets
import time

import frappe
from frappe.rate_limiter import rate_limit
from frappe.utils import add_to_date, cint, now_datetime

SIG_CONTEXT = "neotec-fleet-v1"
MAX_SKEW = 300


def sign(key: str, ts: str, nonce: str) -> str:
	return hmac.new(key.encode(), f"{ts}\n{nonce}\n{SIG_CONTEXT}".encode(), hashlib.sha256).hexdigest()


def verify(key: str, ts: str, nonce: str, sig: str, now: float | None = None) -> bool:
	"""Pure signature + freshness check (nonce replay is checked separately)."""
	if not key or not ts or not nonce or not sig:
		return False
	try:
		skew = abs((now or time.time()) - int(ts))
	except ValueError:
		return False
	if skew > MAX_SKEW:
		return False
	return hmac.compare_digest(sign(key, ts, nonce), sig)


def _not_found():
	from werkzeug.exceptions import NotFound

	raise NotFound


@frappe.whitelist(allow_guest=True, methods=["GET"])
@rate_limit(limit=60, seconds=3600, methods=["GET"])
def report():
	key = frappe.conf.get("neotec_fleet_key")
	if not key:
		_not_found()
	h = frappe.get_request_header
	ts, nonce, sig = (
		h("X-Neotec-Fleet-Ts") or "",
		h("X-Neotec-Fleet-Nonce") or "",
		h("X-Neotec-Fleet-Sig") or "",
	)
	if not verify(key, ts, nonce, sig):
		_not_found()
	from neotec_hardening.guard import _key, redis_cmd

	if not redis_cmd("set", _key("fleet_nonce", nonce[:64]), 1, ex=MAX_SKEW * 2, nx=True):
		_not_found()
	return summary()


def summary():
	from neotec_hardening import __version__
	from neotec_hardening.api import collect_posture

	posture = collect_posture()
	counts = {}
	for p in posture:
		counts[p["status"]] = counts.get(p["status"], 0) + 1
	since = add_to_date(now_datetime(), hours=-24)
	events = {}
	countries = {}
	if frappe.db.table_exists("Neotec Login Event"):
		for r in frappe.db.sql(
			"select event, count(*) n from `tabNeotec Login Event` where event_time > %s group by event",
			since,
			as_dict=True,
		):
			events[r.event] = r.n
		for r in frappe.db.sql(
			"""select ifnull(country_code,'') cc, count(*) n from `tabNeotec Login Event`
			where event_time > %s and event = 'Login Success' group by cc order by n desc limit 8""",
			since,
			as_dict=True,
		):
			countries[r.cc or "??"] = r.n
	alerts = {}
	if frappe.db.table_exists("Neotec Security Alert"):
		for r in frappe.db.sql(
			"select severity, count(*) n from `tabNeotec Security Alert` where status = 'Open' group by severity",
			as_dict=True,
		):
			alerts[r.severity] = r.n
	bans = frappe.db.count("Neotec IP Ban", {"enabled": 1}) if frappe.db.table_exists("Neotec IP Ban") else 0
	last_pack = (
		frappe.db.get_value("Neotec Evidence Pack", {}, "period", order_by="creation desc")
		if frappe.db.table_exists("Neotec Evidence Pack")
		else None
	)
	return {
		"site": frappe.local.site,
		"app_version": __version__,
		"frappe_version": frappe.__version__,
		"generated": str(now_datetime()),
		"posture_counts": counts,
		"posture": [{k: p[k] for k in ("finding", "status")} for p in posture],
		"login_24h": events,
		"login_countries_24h": countries,
		"open_alerts": alerts,
		"active_bans": bans,
		"last_evidence_pack": last_pack,
	}


# ---------------------------------------------------------------------------
# Controller side
# ---------------------------------------------------------------------------


def pull_tenant(name):
	import requests

	t = frappe.get_doc("Neotec Fleet Tenant", name)
	key = t.get_password("fleet_key", raise_exception=False) or frappe.conf.get("neotec_fleet_key")
	url = t.site_url.rstrip("/")
	if not url.startswith("https://"):
		url = "https://" + url.split("://")[-1]
	values = {"last_pull": now_datetime()}
	try:
		if not key:
			raise ValueError("no fleet key (set neotec_fleet_key or the tenant key)")
		ts, nonce = str(int(time.time())), secrets.token_hex(16)
		r = requests.get(
			f"{url}/api/method/neotec_hardening.fleet.report",
			headers={
				"X-Neotec-Fleet-Ts": ts,
				"X-Neotec-Fleet-Nonce": nonce,
				"X-Neotec-Fleet-Sig": sign(key, ts, nonce),
				"Accept": "application/json",
			},
			timeout=20,
		)
		if r.status_code != 200:
			raise ValueError(f"HTTP {r.status_code} (404 = app missing, key missing or signature rejected)")
		data = r.json().get("message") or {}
		pc, logins, alerts = (
			data.get("posture_counts", {}),
			data.get("login_24h", {}),
			data.get("open_alerts", {}),
		)
		values.update(
			{
				"pull_status": "OK",
				"last_error": "",
				"pass_count": pc.get("PASS", 0),
				"fail_count": pc.get("FAIL", 0),
				"warn_count": pc.get("WARN", 0),
				"edge_count": pc.get("EDGE", 0),
				"logins_24h": logins.get("Login Success", 0),
				"failed_logins_24h": logins.get("Login Failed", 0),
				"blocked_24h": logins.get("Login Blocked", 0) + logins.get("Would Block", 0),
				"open_alerts": sum(alerts.values()),
				"high_alerts": alerts.get("High", 0) + alerts.get("Critical", 0),
				"active_bans": data.get("active_bans", 0),
				"app_version": data.get("app_version", ""),
				"frappe_version": data.get("frappe_version", ""),
				"payload": json.dumps(data, indent=1),
			}
		)
	except Exception as e:
		values.update({"pull_status": "Error", "last_error": f"{type(e).__name__}: {e}"[:500]})
	frappe.db.set_value("Neotec Fleet Tenant", name, values, update_modified=False)
	frappe.db.commit()
	return values


def pull_all():
	from neotec_hardening.settings import get_settings

	if (get_settings().fleet_role or "Tenant") != "Controller" or not frappe.db.table_exists(
		"Neotec Fleet Tenant"
	):
		return
	for name in frappe.get_all("Neotec Fleet Tenant", filters={"enabled": 1}, pluck="name"):
		pull_tenant(name)
