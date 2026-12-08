"""Access to Neotec Security Settings with safe defaults.

site_config can override the login guard mode for emergencies, because Site
Config is reachable from the Frappe Cloud dashboard even when nobody can sign
in to the site:

    "neotec_login_guard_mode": "monitor"   (or "off")
"""

import frappe

DEFAULTS = {
	"login_guard_mode": "Monitor",
	"log_login_events": 1,
	"allowed_countries": "",
	"denied_countries": "",
	"unknown_country_action": "Allow",
	"apply_bans_to_sessions": 0,
	"trusted_networks": "",
	"spray_failures": 20,
	"spray_distinct_users": 5,
	"spray_window_minutes": 15,
	"auto_ban_hours": 24,
	"impossible_travel_kmh": 900,
	"privileged_roles": "System Manager\nAdministrator",
	"geo_provider": "DB-IP Lite",
	"client_ip_source": "frappe",
	"mmdb_city_path": "",
	"mmdb_asn_path": "",
	"alert_recipients": "",
	"alert_min_severity": "Medium",
	"notify_system_managers": 1,
	"failed_login_burst": 50,
	"throttle_spike": 500,
	"export_threshold": 20,
	"login_event_retention_days": 365,
	"alert_retention_days": 730,
	"evidence_monthly": 1,
	"evidence_recipients": "",
	"fleet_role": "Tenant",
}


class _Defaults(frappe._dict):
	role_policies = ()

	def get_password(self, *a, **k):
		return None


def get_settings():
	try:
		# Cached per request and in Redis; raises before the DocType is migrated.
		doc = frappe.get_cached_doc("Neotec Security Settings")
		for k, v in DEFAULTS.items():
			if v not in ("", None) and doc.get(k) in (None, ""):
				doc.set(k, v)
		return doc
	except Exception:
		pass
	return _Defaults(DEFAULTS)


def guard_mode() -> str:
	"""Off / Monitor / Enforce, with the site_config emergency override."""
	if frappe.conf.get("neotec_hardening_disabled"):
		return "Off"
	override = str(frappe.conf.get("neotec_login_guard_mode") or "").strip().lower()
	if override in ("off", "monitor", "enforce"):
		return override.capitalize()
	return get_settings().login_guard_mode or "Monitor"


def country_list(text) -> set:
	"""Pure: 'SA, ae\\nIN' -> {'SA', 'AE', 'IN'}."""
	return {c.strip().upper() for c in str(text or "").replace("\n", ",").split(",") if c.strip()}


def line_list(text) -> list:
	return [x.strip() for x in str(text or "").replace(",", "\n").splitlines() if x.strip()]
