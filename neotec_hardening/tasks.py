"""Scheduled jobs."""

import frappe
from frappe.utils import add_days, today

STAT = "Neotec Guest Method Stat"
FIELDS = {"hit": "allowed_hits", "unlisted": "unlisted_hits", "blocked": "blocked", "throttled": "throttled"}


def _s(value):
	return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def flush_guest_stats(days=2):
	"""Copy today's and yesterday's Redis counters into Neotec Guest Method Stat.

	Counters are cumulative per day, so the copy is an idempotent overwrite.
	Runs hourly; at most one row per (method, day).
	"""
	if not frappe.db.table_exists(STAT):
		return
	from neotec_hardening.guard import _key, redis_cmd

	for offset in range(int(days)):
		day = add_days(today(), -offset)
		try:
			raw = redis_cmd("hgetall", _key("gm", day)) or {}
			ips = {_s(k): _s(v) for k, v in (redis_cmd("hgetall", _key("gmip", day)) or {}).items()}
		except Exception:
			frappe.log_error(title="neotec_hardening: guest stats flush failed")
			return

		rows = {}
		for k, v in raw.items():
			field, _sep, name = _s(k).partition("\t")
			if field in FIELDS and name:
				rows.setdefault(name, {})[FIELDS[field]] = int(_s(v))

		for name, counts in rows.items():
			values = {f: counts.get(f, 0) for f in FIELDS.values()}
			values["last_ip"] = ips.get(name, "")[:64]
			existing = frappe.db.get_value(STAT, {"method": name[:255], "day": day}, "name")
			if existing:
				frappe.db.set_value(STAT, existing, values, update_modified=True)
			else:
				frappe.get_doc({"doctype": STAT, "method": name[:255], "day": day, **values}).insert(
					ignore_permissions=True
				)
	frappe.db.commit()


def purge_old_stats(keep_days=90):
	frappe.db.delete(STAT, {"day": ("<", add_days(today(), -int(keep_days)))})
	frappe.db.commit()
