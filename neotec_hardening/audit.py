"""Read-only exposure audit plus one reversible remediation (make public files private).

The WAPT was unauthenticated, so it says nothing about what a signed-in user, a
portal user or an API key can reach. This audit inventories those paths using
standard Frappe metadata. It reads only; nothing changes unless
make_files_private() is called with dry_run=0.

Sections
    guest_methods      every @frappe.whitelist(allow_guest=True) in installed apps
    guest_server_api   Server Scripts of type API with allow_guest
    anonymous_webforms published Web Forms that do not require login
    role_read          DocTypes readable by Guest, All (every signed-in user,
                       including portal users) or Website-type roles
    export_rights      roles allowed to export, per DocType count
    reports            custom and Query Reports with their roles
    api_keys           users holding API keys
    admins             System Manager holders, last login, 2FA posture
    public_files       public files attached to business records
    site_config        risky keys in site config
"""

import ast
import json
import os

import frappe
from frappe.utils import cint, now_datetime

CACHE_KEY = "neotec_hardening_last_audit"

# Attachments on these DocTypes are expected to be public (website, branding).
PUBLIC_OK_DOCTYPES = {
	"Website Settings",
	"Web Page",
	"Web Form",
	"Blog Post",
	"Blogger",
	"Website Slideshow",
	"Website Theme",
	"Homepage",
	"Homepage Section",
	"About Us Settings",
	"Contact Us Settings",
	"Navbar Settings",
	"Letter Head",
	"Print Format",
	"Print Settings",
	"Company",
	"Brand",
	"Item Group",
	"Website Item",
	"Help Article",
	"Portal Settings",
	"Email Template",
	"Newsletter",
}

IMAGE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp")

RISKY_CONF = {
	"ignore_csrf": "CSRF protection disabled for the whole site",
	"developer_mode": "Developer mode on a production site",
	"allow_tests": "Test runner enabled",
	"server_script_enabled": "Server Scripts can run on this site; review who can create them",
	"disable_session_cache": "Session cache disabled",
	"allowed_referrers": "Frappe v16 skips the CSRF check for requests from these referrers; keep the list minimal",
}

# ---------------------------------------------------------------------------
# Guest-callable method inventory (static scan, no imports executed)
# ---------------------------------------------------------------------------


def _is_guest_whitelist(dec) -> bool:
	if not isinstance(dec, ast.Call):
		return False
	func = dec.func
	name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
	if name != "whitelist":
		return False
	for kw in dec.keywords:
		if kw.arg == "allow_guest" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
			return True
	return False


def scan_source_for_guest_methods(source: str, dotted_module: str):
	"""Return [(dotted.name, methods_restriction)] for guest-whitelisted functions."""
	try:
		tree = ast.parse(source)
	except SyntaxError:
		return []
	found = []
	for node in tree.body:
		if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
			continue
		for dec in node.decorator_list:
			if _is_guest_whitelist(dec):
				methods = ""
				for kw in dec.keywords:
					if kw.arg == "methods":
						try:
							methods = ",".join(ast.literal_eval(kw.value))
						except Exception:
							methods = "?"
				found.append((f"{dotted_module}.{node.name}", methods or "ANY"))
	return found


def scan_guest_methods(apps=None):
	apps = apps or frappe.get_installed_apps()
	results = []
	for app in apps:
		try:
			root = frappe.get_app_path(app)
		except Exception:
			continue
		for dirpath, dirnames, filenames in os.walk(root):
			dirnames[:] = [
				d for d in dirnames if d not in ("node_modules", "__pycache__", "tests", "test", "public")
			]
			for fn in filenames:
				if not fn.endswith(".py") or fn.startswith("test_"):
					continue
				path = os.path.join(dirpath, fn)
				rel = os.path.relpath(path, root)[:-3].replace(os.sep, ".")
				dotted = app if rel == "__init__" else f"{app}.{rel.removesuffix('.__init__')}"
				try:
					with open(path, encoding="utf-8") as f:
						src = f.read()
				except Exception:
					continue
				if "allow_guest" not in src:
					continue
				for name, methods in scan_source_for_guest_methods(src, dotted):
					results.append({"app": app, "method": name, "http_methods": methods})
	overrides = frappe.get_hooks("override_whitelisted_methods") or {}
	for row in results:
		target = overrides.get(row["method"])
		row["overridden_by"] = (target[-1] if isinstance(target, list) else target) or ""
	return sorted(results, key=lambda r: r["method"])


# ---------------------------------------------------------------------------
# Permission-based sections
# ---------------------------------------------------------------------------


def _perm_rows(where_sql, params):
	rows = []
	for table, source in (("tabDocPerm", "standard"), ("tabCustom DocPerm", "custom")):
		rows += frappe.db.sql(  # neotec-ignore: NH001 table name from a fixed tuple
			f"""select parent as doctype, role, permlevel, `read`, `write`, `create`, `delete`,
				`export`, `print`, `report`, %(source)s as source
			from `{table}` where {where_sql}""",
			dict(params, source=source),
			as_dict=True,
		)
	# Custom DocPerm replaces standard perms for a DocType that has any.
	custom_dts = {r.doctype for r in rows if r.source == "custom"}
	return [r for r in rows if r.source == "custom" or r.doctype not in custom_dts]


def role_read_exposure():
	website_roles = (
		frappe.get_all("Role", filters={"desk_access": 0}, pluck="name")
		if frappe.get_meta("Role").has_field("desk_access")
		else []
	)
	roles = ["Guest", "All", *[r for r in website_roles if r not in ("Guest", "All")]]
	rows = _perm_rows("role in %(roles)s and `read` = 1 and permlevel = 0", {"roles": tuple(roles)})
	single = set(frappe.get_all("DocType", filters={"issingle": 1}, pluck="name"))
	out = []
	for r in rows:
		severity = "high" if r.role == "Guest" else ("review" if r.role == "All" else "portal")
		out.append(
			{
				"doctype": r.doctype,
				"role": r.role,
				"write": r.write,
				"export": r.export,
				"source": r.source,
				"single": r.doctype in single,
				"severity": severity,
			}
		)
	return sorted(out, key=lambda x: (x["severity"] != "high", x["role"], x["doctype"]))


def export_rights():
	rows = _perm_rows("`export` = 1 and permlevel = 0", {})
	counts = {}
	for r in rows:
		counts.setdefault(r.role, set()).add(r.doctype)
	return sorted(
		({"role": k, "doctypes": len(v), "sample": sorted(v)[:12]} for k, v in counts.items()),
		key=lambda x: -x["doctypes"],
	)


def report_exposure():
	reports = frappe.get_all(
		"Report",
		filters={"disabled": 0},
		fields=["name", "report_type", "ref_doctype", "is_standard", "module"],
	)
	roles = {}
	for r in frappe.get_all("Has Role", filters={"parenttype": "Report"}, fields=["parent", "role"]):
		roles.setdefault(r.parent, []).append(r.role)
	out = []
	for r in reports:
		rl = roles.get(r.name, [])
		flags = []
		if r.report_type == "Query Report":
			flags.append("raw SQL: rows are not filtered by User Permissions")
		if {"All", "Guest"} & set(rl):
			flags.append("granted to All/Guest")
		if r.is_standard == "No" and not rl:
			flags.append("custom report with no roles")
		if r.is_standard == "No" or flags:
			out.append({**r, "roles": ", ".join(sorted(rl)), "flags": "; ".join(flags)})
	return sorted(out, key=lambda x: (not x["flags"], x["name"]))


def api_key_holders():
	users = frappe.get_all(
		"User",
		filters={"api_key": ("is", "set")},
		fields=["name", "enabled", "user_type", "last_login", "last_active"],
	)
	sm = set(
		frappe.get_all("Has Role", filters={"role": "System Manager", "parenttype": "User"}, pluck="parent")
	)
	for u in users:
		u["system_manager"] = u.name in sm
	return users


def admins():
	sm = frappe.get_all("Has Role", filters={"role": "System Manager", "parenttype": "User"}, pluck="parent")
	users = frappe.get_all(
		"User",
		filters={"name": ("in", sm or [""])},
		fields=["name", "enabled", "last_login", "last_ip", "user_type"],
	)
	twofa_on = cint(frappe.db.get_single_value("System Settings", "enable_two_factor_auth"))
	role_2fa = (
		cint(frappe.db.get_value("Role", "System Manager", "two_factor_auth"))
		if frappe.get_meta("Role").has_field("two_factor_auth")
		else 0
	)
	return {"users": users, "two_factor_enabled": twofa_on, "system_manager_2fa": role_2fa}


def guest_server_api():
	if not frappe.db.table_exists("Server Script"):
		return []
	meta = frappe.get_meta("Server Script")
	filters = {"script_type": "API", "disabled": 0}
	if meta.has_field("allow_guest"):
		filters["allow_guest"] = 1
	return frappe.get_all("Server Script", filters=filters, fields=["name", "api_method", "modified"])


def anonymous_webforms():
	return frappe.get_all(
		"Web Form",
		filters={"published": 1, "login_required": 0},
		fields=["name", "doc_type", "route", "allow_edit", "allow_multiple", "modified"],
	)


def public_files(include_images=False, sample=15):
	exclude = tuple(PUBLIC_OK_DOCTYPES) or ("",)
	rows = frappe.db.sql(
		"""select attached_to_doctype as doctype, count(*) as files
		from `tabFile`
		where ifnull(is_private,0)=0 and ifnull(is_folder,0)=0
		  and ifnull(attached_to_doctype,'') != ''
		  and attached_to_doctype not in %(exclude)s
		  and file_url like '/files/%%'
		group by attached_to_doctype order by files desc""",
		{"exclude": exclude},
		as_dict=True,
	)
	out = []
	for r in rows:
		names = frappe.get_all(
			"File",
			filters={
				"is_private": 0,
				"is_folder": 0,
				"attached_to_doctype": r.doctype,
				"file_url": ("like", "/files/%"),
			},
			fields=["name", "file_name", "file_url", "attached_to_name"],
			limit=200,
		)
		docs = [n for n in names if include_images or not n.file_url.lower().endswith(IMAGE_EXT)]
		out.append({"doctype": r.doctype, "files": r.files, "non_image": len(docs), "sample": docs[:sample]})
	unattached = frappe.db.count(
		"File", {"is_private": 0, "is_folder": 0, "attached_to_doctype": ("is", "not set")}
	)
	return {"by_doctype": out, "unattached_public": unattached}


def company_isolation():
	"""Multi-company sites: who can see every company's data."""
	if not frappe.db.table_exists("Company"):
		return {"companies": 0, "users_without_restriction": [], "multi_company_users": []}
	companies = frappe.get_all("Company", pluck="name")
	if len(companies) <= 1:
		return {
			"companies": len(companies),
			"users_without_restriction": [],
			"multi_company_users": [],
			"note": "Single company: no cross-company exposure",
		}
	perms = frappe.get_all("User Permission", filters={"allow": "Company"}, fields=["user", "for_value"])
	by_user = {}
	for p in perms:
		by_user.setdefault(p.user, set()).add(p.for_value)
	sm = set(
		frappe.get_all("Has Role", filters={"role": "System Manager", "parenttype": "User"}, pluck="parent")
	)
	users = frappe.get_all(
		"User",
		filters={"enabled": 1, "user_type": "System User", "name": ("not in", ["Administrator", "Guest"])},
		fields=["name", "last_login"],
	)
	without = [
		{"user": u.name, "system_manager": u.name in sm, "last_login": u.last_login}
		for u in users
		if u.name not in by_user
	]
	multi = [{"user": k, "companies": len(v)} for k, v in by_user.items() if len(v) > 1]
	return {
		"companies": len(companies),
		"users_without_restriction": without,
		"multi_company_users": sorted(multi, key=lambda x: -x["companies"]),
		"note": "Users without a Company User Permission can read every company's records their roles allow. "
		"Query Reports (raw SQL) ignore User Permissions entirely.",
	}


OFFICIAL_APPS = {
	"frappe",
	"erpnext",
	"hrms",
	"payments",
	"crm",
	"helpdesk",
	"insights",
	"lms",
	"webshop",
	"print_designer",
	"wiki",
	"builder",
	"drive",
	"gameplan",
	"lending",
	"education",
	"healthcare",
	"ecommerce_integrations",
	"india_compliance",
	"raven",
	"press",
}


def run_codescan(apps=None):
	"""Scan installed custom apps with codescan and cache the result for 30 days."""
	from neotec_hardening import codescan
	from neotec_hardening.guard import _cache

	installed = frappe.get_installed_apps()
	extra_skip = set(frappe.conf.get("neotec_codescan_skip") or [])
	apps = apps or [a for a in installed if a not in OFFICIAL_APPS and a not in extra_skip]
	findings = []
	for app in apps:
		try:
			findings += codescan.scan_path(frappe.get_app_path(app), app)
		except Exception as e:
			findings.append(
				{
					"app": app,
					"rule": "NH000",
					"severity": "Low",
					"file": "",
					"line": 0,
					"message": f"scan failed: {type(e).__name__}",
					"snippet": "",
				}
			)
	result = {
		"generated": str(now_datetime()),
		"apps": apps,
		"summary": codescan.summarise(findings),
		"findings": findings[:2000],
	}
	_cache().set_value(
		"neotec_hardening_last_codescan", json.dumps(result, default=str), expires_in_sec=30 * 86400
	)
	return result


def site_config_risks():
	out = []
	for key, why in RISKY_CONF.items():
		if frappe.conf.get(key):
			out.append({"key": key, "value": frappe.conf.get(key), "why": why})
	cors = frappe.conf.get("allow_cors")
	if cors == "*" or (isinstance(cors, list) and "*" in cors):
		out.append(
			{"key": "allow_cors", "value": cors, "why": "Any origin may call the API with credentials"}
		)
	return out


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def run_exposure_audit():
	sections = {
		"guest_methods": scan_guest_methods,
		"guest_server_api": guest_server_api,
		"anonymous_webforms": anonymous_webforms,
		"role_read": role_read_exposure,
		"export_rights": export_rights,
		"reports": report_exposure,
		"api_keys": api_key_holders,
		"admins": admins,
		"public_files": public_files,
		"site_config": site_config_risks,
		"company_isolation": company_isolation,
	}
	result = {"generated": str(now_datetime()), "site": frappe.local.site, "errors": {}}
	for key, fn in sections.items():
		try:
			result[key] = fn()
		except Exception as e:
			result[key] = None
			result["errors"][key] = f"{type(e).__name__}: {e}"
	from neotec_hardening.guard import _cache

	_cache().set_value(CACHE_KEY, json.dumps(result, default=str), expires_in_sec=7 * 86400)
	return result


# ---------------------------------------------------------------------------
# Reversible remediation: public files on business records -> private
# ---------------------------------------------------------------------------


def make_files_private(doctypes, dry_run=1, include_images=0, limit=500):
	"""Flip is_private on public files attached to the given DocTypes.

	Uses the standard File controller: Frappe moves the file from public/ to
	private/ and rewrites file_url and the attaching Attach field. Images are
	skipped by default because they are often embedded in rich text, where the
	old /files/ URL would break. Every change is logged so it can be reverted.
	"""
	if isinstance(doctypes, str):
		doctypes = json.loads(doctypes) if doctypes.startswith("[") else [doctypes]
	bad = [d for d in doctypes if d in PUBLIC_OK_DOCTYPES]
	if bad:
		frappe.throw(f"Refusing website/branding DocTypes: {', '.join(bad)}")

	files = frappe.get_all(
		"File",
		filters={
			"is_private": 0,
			"is_folder": 0,
			"attached_to_doctype": ("in", doctypes),
			"file_url": ("like", "/files/%"),
		},
		fields=["name", "file_url", "attached_to_doctype", "attached_to_name"],
		limit=cint(limit) or 500,
	)
	if not cint(include_images):
		files = [f for f in files if not f.file_url.lower().endswith(IMAGE_EXT)]

	if cint(dry_run):
		return {"dry_run": True, "count": len(files), "files": files[:100]}

	# The log is written BEFORE any file moves and updated after each one, so a
	# timeout or worker restart mid-batch still leaves a revertible record.
	log_doc = None
	if frappe.db.table_exists("Neotec Hardening Log"):
		log_doc = frappe.get_doc(
			{
				"doctype": "Neotec Hardening Log",
				"action": "Files made private",
				"reference": ",".join(doctypes)[:140],
				"payload": json.dumps(
					{"status": "in progress", "planned": len(files), "done": [], "failed": []}
				),
			}
		).insert(ignore_permissions=True)
		frappe.db.commit()

	done, failed = [], []

	def _save_log(status):
		if log_doc:
			payload = {"status": status, "planned": len(files), "done": done, "failed": failed}
			frappe.db.set_value(
				"Neotec Hardening Log", log_doc.name, "payload", json.dumps(payload, indent=1)
			)
			frappe.db.commit()

	for f in files:
		try:
			doc = frappe.get_doc("File", f.name)
			doc.is_private = 1
			doc.save(ignore_permissions=True)
			frappe.db.commit()
			done.append({"name": f.name, "old_url": f.file_url, "new_url": doc.file_url})
		except Exception as e:
			frappe.db.rollback()
			failed.append({"name": f.name, "error": f"{type(e).__name__}: {e}"[:300]})
		_save_log("in progress")

	_save_log("complete")
	return {"dry_run": False, "count": len(done), "failed": failed, "log": log_doc.name if log_doc else None}


def revert_files_private(log_name):
	"""Undo one make_files_private batch using its Neotec Hardening Log entry."""
	from neotec_hardening.install import write_log

	log = frappe.get_doc("Neotec Hardening Log", log_name)
	if log.action != "Files made private":
		frappe.throw("This log entry is not a file batch")
	payload = json.loads(log.payload or "{}")
	reverted, failed = [], []
	for row in payload.get("done", []):
		try:
			doc = frappe.get_doc("File", row["name"])
			if cint(doc.is_private):
				doc.is_private = 0
				doc.save(ignore_permissions=True)
				frappe.db.commit()
			reverted.append(row["name"])
		except Exception as e:
			frappe.db.rollback()
			failed.append({"name": row["name"], "error": str(e)[:300]})
	write_log("Files reverted to public", log_name, {"reverted": reverted, "failed": failed})
	frappe.db.commit()
	return {"reverted": len(reverted), "failed": failed}
