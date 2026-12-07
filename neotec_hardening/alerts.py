"""Security alerts: creation with de-duplication, notification, and scheduled checks.

Sources
    login_guard     blocked / would-block sign-ins, unusual sign-ins, spraying
    doc_events      privileged role granted, API key generated, security
                    settings weakened (System Settings)
    hourly_checks   failed sign-in bursts, throttle (429) spikes, export or
                    download bursts per user (Frappe's Access Log)

An alert with the same dedupe key within an hour updates the existing row
(occurrences + 1) instead of creating a new one and re-notifying.
"""

import json

import frappe
from frappe.utils import add_to_date, cint, now_datetime, today

from neotec_hardening.settings import get_settings, line_list

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# System Settings fields and the direction that weakens security.
WEAKENING = {
	"allow_error_traceback": lambda old, new: cint(new) == 1 and cint(old) == 0,
	"enable_two_factor_auth": lambda old, new: cint(new) == 0 and cint(old) == 1,
	"enable_password_policy": lambda old, new: cint(new) == 0 and cint(old) == 1,
	"allow_guests_to_upload_files": lambda old, new: cint(new) == 1 and cint(old) == 0,
	"allow_consecutive_login_attempts": lambda old, new: cint(new) == 0 or cint(new) > cint(old),
	"allow_login_after_fail": lambda old, new: cint(new) < cint(old),
	"minimum_password_score": lambda old, new: cint(new) < cint(old),
	"disable_user_pass_login": lambda old, new: False,
}


def raise_alert(
	alert_type, severity, subject, user=None, ip=None, country_code=None, details=None, dedupe=None
):
	try:
		if not frappe.db.table_exists("Neotec Security Alert"):
			return None
		now = now_datetime()
		key = (dedupe or f"{alert_type}|{user}|{ip}")[:140]
		existing = frappe.db.get_value(
			"Neotec Security Alert",
			{"dedupe_key": key, "status": ("!=", "Closed"), "last_seen": (">", add_to_date(now, hours=-1))},
			"name",
		)
		if existing:
			frappe.db.sql(
				"""update `tabNeotec Security Alert`
				set occurrences = ifnull(occurrences,1) + 1, last_seen = %s where name = %s""",
				(now, existing),
			)
			return existing
		doc = frappe.get_doc(
			{
				"doctype": "Neotec Security Alert",
				"alert_type": alert_type[:140],
				"severity": severity if severity in SEVERITY_ORDER else "Medium",
				"status": "Open",
				"subject": subject[:500],
				"user": (user or "")[:140],
				"ip": (ip or "")[:64],
				"country_code": (country_code or "")[:8],
				"details": json.dumps(details or {}, default=str, indent=1),
				"occurrences": 1,
				"first_seen": now,
				"last_seen": now,
				"dedupe_key": key,
			}
		).insert(ignore_permissions=True)
		_notify(doc)
		return doc.name
	except Exception:
		frappe.logger("neotec_hardening").error("could not raise alert", exc_info=True)
		return None


def _notify(doc):
	s = get_settings()
	if SEVERITY_ORDER.get(doc.severity, 2) < SEVERITY_ORDER.get(s.alert_min_severity or "Medium", 2):
		return
	site = frappe.local.site
	subject = f"[{doc.severity}] {site}: {doc.alert_type}"
	body = (
		f"<p><b>{frappe.utils.escape_html(doc.subject)}</b></p>"
		f"<p>Site: {site}<br>User: {frappe.utils.escape_html(doc.user or '-')}<br>"
		f"IP: {doc.ip or '-'} ({doc.country_code or '??'})<br>Time: {doc.first_seen}</p>"
		f"<pre>{frappe.utils.escape_html(doc.details or '')}</pre>"
		f"<p>Review: /app/neotec-security-alert/{doc.name}</p>"
	)
	recipients = line_list(s.alert_recipients)
	if recipients:
		try:
			frappe.sendmail(recipients=recipients, subject=subject, message=body, delayed=True)
		except Exception:
			frappe.logger("neotec_hardening").warning("alert email failed", exc_info=True)
	if cint(s.notify_system_managers):
		users = frappe.get_all(
			"Has Role",
			filters={"role": "System Manager", "parenttype": "User"},
			pluck="parent",
			limit=25,
		)
		enabled = frappe.get_all(
			"User",
			filters={"name": ("in", users or [""]), "enabled": 1, "user_type": "System User"},
			pluck="name",
		)
		for u in enabled:
			if u in ("Administrator", "Guest"):
				continue
			try:
				frappe.get_doc(
					{
						"doctype": "Notification Log",
						"subject": subject,
						"for_user": u,
						"type": "Alert",
						"document_type": "Neotec Security Alert",
						"document_name": doc.name,
						"email_content": body,
					}
				).insert(ignore_permissions=True)
			except Exception:
				pass


# ---------------------------------------------------------------------------
# doc_events
# ---------------------------------------------------------------------------


def on_user_update(doc, method=None):
	before = doc.get_doc_before_save()
	privileged = set(line_list(get_settings().privileged_roles)) | {"System Manager"}
	new_roles = {r.role for r in doc.get("roles") or []}
	old_roles = {r.role for r in (before.get("roles") or [])} if before else set()
	granted = (new_roles - old_roles) & privileged
	if granted:
		raise_alert(
			"Privileged role granted",
			"High",
			f"{', '.join(sorted(granted))} granted to {doc.name} by {frappe.session.user}",
			user=doc.name,
			details={"granted": sorted(granted), "by": frappe.session.user},
			dedupe=f"role|{doc.name}|{','.join(sorted(granted))}",
		)
	if doc.get("api_key") and (not before or before.get("api_key") != doc.get("api_key")):
		raise_alert(
			"API key generated",
			"High" if new_roles & privileged else "Medium",
			f"API key generated for {doc.name} by {frappe.session.user}",
			user=doc.name,
			details={"by": frappe.session.user, "privileged": bool(new_roles & privileged)},
			dedupe=f"apikey|{doc.name}|{doc.get('api_key')}",
		)


def on_system_settings_update(doc, method=None):
	before = doc.get_doc_before_save()
	if not before:
		return
	changes = {}
	for field, weaker in WEAKENING.items():
		old, new = before.get(field), doc.get(field)
		if old != new and weaker(old, new):
			changes[field] = {"from": old, "to": new}
	if changes:
		raise_alert(
			"Security setting weakened",
			"High",
			f"System Settings weakened by {frappe.session.user}: {', '.join(changes)}",
			user=frappe.session.user,
			details=changes,
			dedupe=f"settings|{','.join(sorted(changes))}",
		)


# ---------------------------------------------------------------------------
# Scheduled checks
# ---------------------------------------------------------------------------


def hourly_checks():
	if not frappe.db.table_exists("Neotec Security Alert"):
		return
	s = get_settings()
	since = add_to_date(now_datetime(), hours=-1)

	failed = frappe.db.count("Neotec Login Event", {"event": "Login Failed", "event_time": (">", since)})
	if failed >= cint(s.failed_login_burst or 50):
		raise_alert(
			"Failed sign-in burst",
			"High",
			f"{failed} failed sign-ins in the last hour",
			details={"failed_last_hour": failed},
			dedupe="burst",
		)

	_throttle_spike(cint(s.throttle_spike or 500))

	if frappe.db.table_exists("Access Log"):
		rows = frappe.db.sql(
			"""select user, count(*) as n from `tabAccess Log`
			where creation > %s group by user having n >= %s""",
			(since, cint(s.export_threshold or 20)),
			as_dict=True,
		)
		for r in rows:
			raise_alert(
				"Export / download burst",
				"Medium",
				f"{r.user} exported or downloaded {r.n} times in the last hour (Access Log)",
				user=r.user,
				details={"count_last_hour": r.n},
				dedupe=f"export|{r.user}",
			)

	expire_bans()
	frappe.db.commit()


def _throttle_spike(threshold):
	from neotec_hardening.guard import _cache, _key, redis_cmd

	try:
		raw = redis_cmd("hgetall", _key("gm", today())) or {}
		total = 0
		for k, v in raw.items():
			k = k.decode() if isinstance(k, bytes) else str(k)
			if k.startswith("throttled\t"):
				total += int(v)
		cache = _cache()
		last = cache.get_value("neotec_throttle_last") or {}
		prev = last.get("total", 0) if last.get("day") == today() else 0
		cache.set_value("neotec_throttle_last", {"day": today(), "total": total})
		delta = total - prev
		if delta >= threshold:
			raise_alert(
				"Throttle spike",
				"High",
				f"{delta} requests throttled (HTTP 429) in the last hour",
				details={"throttled_last_hour": delta},
				dedupe="throttle",
			)
	except Exception:
		frappe.logger("neotec_hardening").warning("throttle spike check failed", exc_info=True)


def expire_bans():
	from neotec_hardening.login_guard import clear_ban_cache

	if not frappe.db.table_exists("Neotec IP Ban"):
		return
	expired = frappe.get_all(
		"Neotec IP Ban",
		filters={"enabled": 1, "expires_on": ("<", now_datetime())},
		pluck="name",
	)
	for name in expired:
		frappe.db.set_value("Neotec IP Ban", name, "enabled", 0)
	if expired:
		clear_ban_cache()


def daily_maintenance():
	s = get_settings()
	if frappe.db.table_exists("Neotec Login Event"):
		frappe.db.delete(
			"Neotec Login Event",
			{
				"event_time": (
					"<",
					add_to_date(now_datetime(), days=-cint(s.login_event_retention_days or 365)),
				)
			},
		)
	if frappe.db.table_exists("Neotec Security Alert"):
		frappe.db.delete(
			"Neotec Security Alert",
			{
				"status": "Closed",
				"last_seen": ("<", add_to_date(now_datetime(), days=-cint(s.alert_retention_days or 730))),
			},
		)
	frappe.db.commit()
