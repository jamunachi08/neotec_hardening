"""Monthly evidence pack: one branded PDF per tenant per month.

Generated on the 1st of each month for the previous month (Settings >
Evidence monthly), or on demand from the Desk page. Stored as a private File
on a Neotec Evidence Pack record and optionally emailed.
"""

import json

import frappe
from frappe.utils import add_months, cint, escape_html, get_first_day, get_last_day, getdate, now_datetime

from neotec_hardening.settings import get_settings, line_list

CSS = """
body{font-family:Arial,Helvetica,sans-serif;font-size:10pt;color:#222}
h1{color:#20466A;font-size:20pt;margin:0 0 4px}
h2{color:#20466A;font-size:13pt;border-bottom:2px solid #20466A;padding-bottom:3px;margin-top:22px}
table{border-collapse:collapse;width:100%;margin:6px 0}
th{background:#20466A;color:#fff;text-align:left;padding:4px;font-size:9pt}
td{border:1px solid #ccc;padding:4px;font-size:9pt;vertical-align:top}
.muted{color:#777;font-size:8.5pt}
.PASS{color:#1a7f37;font-weight:bold}.FAIL{color:#c0392b;font-weight:bold}
.WARN{color:#b9770e;font-weight:bold}.EDGE{color:#2471a3;font-weight:bold}
"""


def _table(headers, rows):
	h = "".join(f"<th>{escape_html(str(x))}</th>" for x in headers)
	body = (
		"".join(
			"<tr>"
			+ "".join(
				f"<td>{c if str(c).startswith('<span') else escape_html(str(c if c is not None else ''))}</td>"
				for c in r
			)
			+ "</tr>"
			for r in rows
		)
		or f"<tr><td colspan='{len(headers)}'>None</td></tr>"
	)
	return f"<table><tr>{h}</tr>{body}</table>"


def period_bounds(period: str):
	start = get_first_day(getdate(f"{period}-01"))
	return start, get_last_day(start)


def build_html(period: str) -> str:
	from neotec_hardening import __version__
	from neotec_hardening.api import collect_posture
	from neotec_hardening.guard import _cache

	start, end = period_bounds(period)
	rng = (f"{start} 00:00:00", f"{end} 23:59:59")
	site = frappe.local.site
	parts = [
		f"<h1>Security Evidence Pack</h1><div>{escape_html(site)} &middot; {period}</div>",
		f"<div class='muted'>Generated {now_datetime():%Y-%m-%d %H:%M} &middot; neotec_hardening {__version__} &middot; Frappe {frappe.__version__}</div>",
	]

	posture = collect_posture()
	parts.append("<h2>1. Control posture (at generation time)</h2>")
	parts.append(
		_table(
			["Ref", "Control", "Status", "Owner", "Detail"],
			[
				[
					p["finding"],
					p["title"],
					f"<span class='{p['status']}'>{p['status']}</span>",
					p["owner"],
					p["detail"],
				]
				for p in posture
			],
		)
	)

	parts.append("<h2>2. Sign-in activity</h2>")
	if frappe.db.table_exists("Neotec Login Event"):
		ev = frappe.db.sql(
			"select event, count(*) n from `tabNeotec Login Event` where event_time between %s and %s group by event order by n desc",
			rng,
		)
		parts.append(_table(["Event", "Count"], ev))
		cc = frappe.db.sql(
			"""select ifnull(nullif(country,''),'Unknown'), ifnull(country_code,''), count(*) n
			from `tabNeotec Login Event` where event='Login Success' and event_time between %s and %s
			group by 1, 2 order by n desc limit 15""",
			rng,
		)
		parts.append(
			"<p><b>Successful sign-ins by country</b></p>" + _table(["Country", "Code", "Count"], cc)
		)
		blk = frappe.db.sql(
			"""select reason, count(*) n from `tabNeotec Login Event`
			where event in ('Login Blocked','Would Block') and event_time between %s and %s
			group by reason order by n desc limit 15""",
			rng,
		)
		parts.append("<p><b>Blocked or would-block reasons</b></p>" + _table(["Reason", "Count"], blk))
		dev = frappe.db.sql(
			"""select browser, os, device_type, count(*) n from `tabNeotec Login Event`
			where event='Login Success' and event_time between %s and %s group by 1,2,3 order by n desc limit 10""",
			rng,
		)
		parts.append("<p><b>Devices</b></p>" + _table(["Browser", "OS", "Device", "Count"], dev))

	parts.append("<h2>3. Security alerts</h2>")
	if frappe.db.table_exists("Neotec Security Alert"):
		al = frappe.db.sql(
			"""select alert_type, severity, count(*) n, sum(occurrences) occ,
			sum(status='Open') open_n from `tabNeotec Security Alert`
			where first_seen between %s and %s group by 1,2 order by n desc""",
			rng,
		)
		parts.append(_table(["Type", "Severity", "Alerts", "Occurrences", "Still open"], al))

	parts.append("<h2>4. IP bans</h2>")
	if frappe.db.table_exists("Neotec IP Ban"):
		bans = frappe.get_all(
			"Neotec IP Ban",
			filters={"creation": ("between", rng)},
			fields=["ip_or_cidr", "source", "reason", "expires_on", "hits"],
			limit=50,
		)
		parts.append(
			_table(["IP / range", "Source", "Reason", "Expires", "Hits"], [list(b.values()) for b in bans])
		)

	parts.append("<h2>5. Guest API activity</h2>")
	if frappe.db.table_exists("Neotec Guest Method Stat"):
		gm = frappe.db.sql(
			"""select method, sum(allowed_hits), sum(unlisted_hits), sum(blocked), sum(throttled)
			from `tabNeotec Guest Method Stat` where day between %s and %s group by method
			order by sum(unlisted_hits)+sum(blocked)+sum(throttled) desc limit 20""",
			(start, end),
		)
		parts.append(_table(["Method", "Allowed", "Unlisted", "Blocked", "Throttled"], gm))

	parts.append("<h2>6. Exposure audit and code scan (latest run)</h2>")
	cache = _cache()
	audit = cache.get_value("neotec_hardening_last_audit")
	if audit:
		a = json.loads(audit)
		rows = []
		for k in (
			"role_read",
			"export_rights",
			"reports",
			"api_keys",
			"guest_methods",
			"anonymous_webforms",
			"company_isolation",
		):
			v = a.get(k)
			rows.append(
				[
					k,
					len(v)
					if isinstance(v, list)
					else (len(v.get("users_without_restriction", [])) if isinstance(v, dict) else "-"),
				]
			)
		parts.append(
			f"<p class='muted'>Audit run {escape_html(a.get('generated', ''))}</p>"
			+ _table(["Section", "Items to review"], rows)
		)
	else:
		parts.append("<p>No exposure audit on record.</p>")
	scan = cache.get_value("neotec_hardening_last_codescan")
	if scan:
		s = json.loads(scan)
		parts.append(
			f"<p class='muted'>Code scan {escape_html(s.get('generated', ''))}: apps {escape_html(', '.join(s.get('apps', [])))}</p>"
		)
		parts.append(_table(["Severity", "Findings"], list((s.get("summary") or {}).items())))

	parts.append("<h2>7. Change log</h2>")
	if frappe.db.table_exists("Neotec Hardening Log"):
		lg = frappe.get_all(
			"Neotec Hardening Log",
			filters={"creation": ("between", rng)},
			fields=["creation", "action", "reference", "owner"],
			order_by="creation asc",
			limit=100,
		)
		parts.append(_table(["When", "Action", "Reference", "By"], [list(x.values()) for x in lg]))

	if (get_settings().geo_provider or "") == "DB-IP Lite":
		parts.append("<p class='muted'>IP geolocation by DB-IP (db-ip.com), licensed CC BY 4.0.</p>")
	parts.append(
		"<p class='muted'>Neotec Integrated Solutions / IRSAA Business Solution &middot; Confidential</p>"
	)
	return (
		f"<html><head><meta charset='utf-8'><style>{CSS}</style></head><body>{''.join(parts)}</body></html>"
	)


def generate(period: str | None = None, email: int = 1):
	from frappe.utils.pdf import get_pdf

	period = period or str(add_months(getdate(), -1))[:7]
	html = build_html(period)
	pdf = get_pdf(html, {"page-size": "A4", "margin-top": "12mm", "margin-bottom": "12mm"})
	pack = frappe.get_doc(
		{
			"doctype": "Neotec Evidence Pack",
			"period": period,
			"generated_on": now_datetime(),
			"summary": f"{len(pdf)} bytes",
		}
	).insert(ignore_permissions=True)
	f = frappe.get_doc(
		{
			"doctype": "File",
			"file_name": f"security-evidence-{frappe.local.site}-{period}.pdf",
			"content": pdf,
			"is_private": 1,
			"attached_to_doctype": "Neotec Evidence Pack",
			"attached_to_name": pack.name,
			"attached_to_field": "file",
		}
	).insert(ignore_permissions=True)
	pack.db_set("file", f.file_url)
	recipients = line_list(get_settings().evidence_recipients)
	if cint(email) and recipients:
		frappe.sendmail(
			recipients=recipients,
			subject=f"Security evidence pack {period}: {frappe.local.site}",
			message=f"<p>Attached: security evidence pack for {escape_html(frappe.local.site)}, {period}.</p>",
			attachments=[{"fname": f.file_name, "fcontent": pdf}],
			delayed=True,
		)
	frappe.db.commit()
	return {"name": pack.name, "file_url": f.file_url, "period": period}


def monthly():
	if cint(get_settings().evidence_monthly) and frappe.db.table_exists("Neotec Evidence Pack"):
		try:
			generate()
		except Exception:
			frappe.log_error(title="neotec_hardening: evidence pack failed")
