#!/usr/bin/env python3
"""Structural guard for neotec_hardening.

Runs with no dependencies and without frappe importable, so it can gate a
commit locally or in CI before Frappe Cloud attempts a deploy.

    python3 verify_tree.py
"""

import ast
import json as _json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent
APP = ROOT / "neotec_hardening"

REQUIRED_FILES = [
	"pyproject.toml",
	"README.md",
	"license.txt",
	"neotec_hardening/__init__.py",
	"neotec_hardening/hooks.py",
	"neotec_hardening/modules.txt",
	"neotec_hardening/patches.txt",
	"neotec_hardening/security.py",
	"neotec_hardening/install.py",
	"neotec_hardening/api.py",
	"neotec_hardening/guard.py",
	"neotec_hardening/audit.py",
	"neotec_hardening/tasks.py",
	"neotec_hardening/neotec_hardening/__init__.py",
	"neotec_hardening/neotec_hardening/doctype/neotec_guest_method_stat/neotec_guest_method_stat.json",
	"neotec_hardening/neotec_hardening/doctype/neotec_hardening_log/neotec_hardening_log.json",
	"neotec_hardening/neotec_hardening/page/neotec_security/neotec_security.json",
	"neotec_hardening/neotec_hardening/page/neotec_security/neotec_security.js",
	"tests_offline/test_pure.py",
	"CHANGELOG.md",
	"scan_app.py",
	"neotec_hardening/login_guard.py",
	"neotec_hardening/geo.py",
	"neotec_hardening/ua.py",
	"neotec_hardening/settings.py",
	"neotec_hardening/alerts.py",
	"neotec_hardening/fleet.py",
	"neotec_hardening/codescan.py",
	"neotec_hardening/evidence.py",
]

# hook name -> dotted paths it must resolve to
REQUIRED_HOOKS = {
	"before_request": ["neotec_hardening.security.before_request"],
	# Must run after token auth (review 0.3.0 item 1): never in before_request.
	"auth_hooks": [
		"neotec_hardening.login_guard.after_auth",
		"neotec_hardening.guard.after_auth",
	],
	"after_request": ["neotec_hardening.security.after_request"],
	"after_install": ["neotec_hardening.install.after_install"],
	"after_migrate": ["neotec_hardening.install.after_migrate"],
}

errors = []
warnings = []


def err(msg):
	errors.append(msg)


def warn(msg):
	warnings.append(msg)


def load_module_ast(path):
	return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def literal_assignments(tree):
	out = {}
	for node in tree.body:
		if not isinstance(node, ast.Assign):
			continue
		for target in node.targets:
			if isinstance(target, ast.Name):
				try:
					out[target.id] = ast.literal_eval(node.value)
				except (ValueError, SyntaxError):
					pass
	return out


def top_level_defs(path):
	if not path.exists():
		return set()
	tree = load_module_ast(path)
	names = set()
	for node in tree.body:
		if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
			names.add(node.name)
		elif isinstance(node, ast.Assign):
			for t in node.targets:
				if isinstance(t, ast.Name):
					names.add(t.id)
	return names


# --- 1. required files -------------------------------------------------------
for rel in REQUIRED_FILES:
	if not (ROOT / rel).exists():
		err(f"missing required file: {rel}")

# --- 2. every python file parses --------------------------------------------
py_files = sorted(ROOT.rglob("*.py"))
for path in py_files:
	if "__pycache__" in path.parts:
		continue
	try:
		load_module_ast(path)
	except SyntaxError as e:
		err(f"syntax error in {path.relative_to(ROOT)}: {e}")

if errors:
	print("\n".join(f"FAIL  {e}" for e in errors))
	sys.exit(1)

# --- 3. hooks.py sanity ------------------------------------------------------
hooks_path = APP / "hooks.py"
hooks = literal_assignments(load_module_ast(hooks_path))

for key in ("app_name", "app_title", "app_publisher", "app_description", "app_email", "app_license"):
	if not hooks.get(key):
		err(f"hooks.py: {key} is missing or empty")

if hooks.get("app_name") != "neotec_hardening":
	err(f"hooks.py: app_name must be 'neotec_hardening', got {hooks.get('app_name')!r}")

if hooks.get("required_apps") != ["frappe"]:
	warn(f"hooks.py: required_apps is {hooks.get('required_apps')!r}")

# --- 4. hook targets resolve to real callables -------------------------------
module_defs = {
	"neotec_hardening.security": top_level_defs(APP / "security.py"),
	"neotec_hardening.install": top_level_defs(APP / "install.py"),
	"neotec_hardening.api": top_level_defs(APP / "api.py"),
	"neotec_hardening.guard": top_level_defs(APP / "guard.py"),
	"neotec_hardening.audit": top_level_defs(APP / "audit.py"),
	"neotec_hardening.tasks": top_level_defs(APP / "tasks.py"),
	"neotec_hardening.login_guard": top_level_defs(APP / "login_guard.py"),
	"neotec_hardening.alerts": top_level_defs(APP / "alerts.py"),
	"neotec_hardening.fleet": top_level_defs(APP / "fleet.py"),
	"neotec_hardening.geo": top_level_defs(APP / "geo.py"),
	"neotec_hardening.evidence": top_level_defs(APP / "evidence.py"),
}


def resolve(dotted):
	module, _, attr = dotted.rpartition(".")
	if module not in module_defs:
		err(f"hook target points at unknown module: {dotted}")
		return
	if attr not in module_defs[module]:
		err(f"hook target does not exist: {dotted}")


for hook, expected in REQUIRED_HOOKS.items():
	value = hooks.get(hook)
	if value is None:
		err(f"hooks.py: {hook} is not defined")
		continue
	targets = value if isinstance(value, list) else [value]
	for t in targets:
		resolve(t)
	for e in expected:
		if e not in targets:
			err(f"hooks.py: {hook} must include {e}")

overrides = hooks.get("override_whitelisted_methods") or {}
subscribe_key = "frappe.email.doctype.newsletter.newsletter.subscribe"
if subscribe_key not in overrides:
	err(f"hooks.py: override_whitelisted_methods must override {subscribe_key}")
else:
	resolve(overrides[subscribe_key])

for _freq, targets in (hooks.get("scheduler_events") or {}).items():
	for t in targets:
		resolve(t)

for hook in ("before_login", "on_login", "on_session_creation", "on_logout"):
	for t in hooks.get(hook) or []:
		resolve(t)
	if not hooks.get(hook):
		err(f"hooks.py: {hook} must be registered (login guard)")
for _dt, events in (hooks.get("doc_events") or {}).items():
	for _ev, t in events.items():
		for x in t if isinstance(t, list) else [t]:
			resolve(x)

# --- 4a. DocType JSON sanity ------------------------------------------------------

dt_root = APP / "neotec_hardening" / "doctype"
doctype_names = set()
for jf in sorted(dt_root.glob("*/*.json")):
	d = _json.loads(jf.read_text(encoding="utf-8"))
	doctype_names.add(d["name"])
	if d.get("module") != "Neotec Hardening":
		err(f"{jf.name}: module must be 'Neotec Hardening'")
	if jf.parent.name != d["name"].lower().replace(" ", "_"):
		err(f"{jf}: folder name does not match DocType name {d['name']!r}")
	names = [f["fieldname"] for f in d["fields"]]
	if len(names) != len(set(names)):
		err(f"{jf.name}: duplicate fieldnames")
	if d.get("field_order") != names:
		err(f"{jf.name}: field_order out of sync")
	cls = "".join(w.capitalize() if w.islower() else w for w in d["name"].split(" ")).replace(" ", "")
	if f"class {cls}(Document)" not in (jf.parent / (jf.parent.name + ".py")).read_text(encoding="utf-8"):
		err(f"{jf.name}: controller class {cls} missing")
for jf in sorted(dt_root.glob("*/*.json")):
	for f in _json.loads(jf.read_text(encoding="utf-8"))["fields"]:
		if f["fieldtype"] == "Table" and f.get("options") not in doctype_names:
			err(f"{jf.name}: Table field {f['fieldname']} points at unknown DocType {f.get('options')!r}")

# --- 4c. regressions fixed in 0.3.1 must stay fixed --------------------------------
for t in hooks.get("before_request") or []:
	if t.startswith("neotec_hardening.guard.") or t.startswith("neotec_hardening.login_guard."):
		err(f"hooks.py: {t} must be an auth_hook (before_request runs before API-key auth)")
lg_consts = literal_assignments(load_module_ast(APP / "login_guard.py"))
if lg_consts.get("GENERIC_FAIL") != "Invalid login credentials":
	err("login_guard.py: GENERIC_FAIL must equal Frappe's wrong-password message 'Invalid login credentials'")
if "login" in (literal_assignments(load_module_ast(APP / "guard.py")).get("AUTH_METHODS") or ()):
	err("guard.py: 'login' must not be throttled (Frappe processes it before any hook)")
for banned_feature in ("camera=()", "geolocation=()", "microphone=()", "payment=()"):
	if banned_feature in str(sec_consts_early := literal_assignments(load_module_ast(APP / "security.py"))):
		err(f"security.py: Permissions-Policy must not deny {banned_feature} (breaks Desk features)")

# --- 4b. regressions fixed in 0.2.0 must stay fixed ----------------------------
sec_consts = literal_assignments(load_module_ast(APP / "security.py"))
if any("download_multi_pdf" in p for p in sec_consts.get("DEFAULT_BLOCKED_PATHS", ())):
	err("security.py: do not block download_multi_pdf by default (breaks bulk print for signed-in users)")
if "Cross-Origin-Opener-Policy" in sec_consts.get("STATIC_HEADERS", {}):
	err("security.py: COOP must stay opt-in (neotec_coop) - it can break OAuth pop-ups")
if "/desk" not in sec_consts.get("DESK_PREFIXES", ()):
	err("security.py: DESK_PREFIXES must include /desk (Frappe v16)")
if "_safe_apply" not in top_level_defs(APP / "install.py"):
	err("install.py: after_migrate must go through _safe_apply so a seeder error never fails a deploy")

# every whitelisted endpoint in api.py except csrf_probe must call _only_sm()
api_tree = load_module_ast(APP / "api.py")
for node in api_tree.body:
	if isinstance(node, ast.FunctionDef) and any("whitelist" in ast.unparse(d) for d in node.decorator_list):
		if node.name == "csrf_probe":
			continue
		if "_only_sm()" not in ast.unparse(node):
			err(f"api.py: whitelisted {node.name}() must call _only_sm()")

# --- 5. no fixture JSON (house rule: code-driven seeders only) ---------------
fixtures_dir = APP / "fixtures"
if fixtures_dir.exists() and any(fixtures_dir.glob("*.json")):
	err("fixtures/*.json found -- baseline must stay code-driven in install.py")
if "fixtures" in hooks:
	err("hooks.py declares `fixtures` -- use install.apply_baseline() instead")

# --- 6. no Server Script dependency in app code ------------------------------
for path in py_files:
	if "__pycache__" in path.parts or path.name == "verify_tree.py":
		continue
	text = path.read_text(encoding="utf-8")
	if re.search(r"""get_doc\(\s*["']Server Script["']""", text):
		err(f"{path.relative_to(ROOT)}: app code must not depend on Server Script")

# --- 7. modules.txt matches the module folder --------------------------------
modules = [m.strip() for m in (APP / "modules.txt").read_text(encoding="utf-8").splitlines() if m.strip()]
if modules != ["Neotec Hardening"]:
	err(f"modules.txt should contain exactly 'Neotec Hardening', got {modules}")
for module in modules:
	folder = APP / module.lower().replace(" ", "_")
	if not (folder / "__init__.py").exists():
		err(f"modules.txt lists {module!r} but {folder.relative_to(ROOT)}/__init__.py is missing")

# --- 8. patches.txt has the expected section headers -------------------------
patches = (APP / "patches.txt").read_text(encoding="utf-8")
for section in ("[pre_model_sync]", "[post_model_sync]"):
	if section not in patches:
		err(f"patches.txt missing {section}")

# --- 9. pyproject is deployable on Frappe Cloud ------------------------------
pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
for needle, message in [
	('name = "neotec_hardening"', "pyproject.toml: project name must be neotec_hardening"),
	("flit_core", "pyproject.toml: build-backend must be flit_core"),
	('dynamic = ["version"]', "pyproject.toml: version must be dynamic (read from __init__)"),
	("[tool.bench.frappe-dependencies]", "pyproject.toml: missing [tool.bench.frappe-dependencies]"),
]:
	if needle not in pyproject:
		err(message)

init_text = (APP / "__init__.py").read_text(encoding="utf-8")
if "__version__" not in init_text:
	err("neotec_hardening/__init__.py must define __version__ (flit reads it)")

# --- 10. install.py baseline is well formed ----------------------------------
install_defs = module_defs["neotec_hardening.install"]
for required in ("apply_baseline", "SYSTEM_SETTINGS_BASELINE", "after_install", "after_migrate"):
	if required not in install_defs:
		err(f"install.py: missing {required}")

install_consts = literal_assignments(load_module_ast(APP / "install.py"))
baseline = install_consts.get("SYSTEM_SETTINGS_BASELINE", {})
if baseline.get("allow_error_traceback") != (0, "force"):
	err("install.py: allow_error_traceback must be forced to 0 (this is the MUF-WA-001 fix)")
for field, (_target, policy) in baseline.items():
	if policy not in ("force", "at_most", "at_least"):
		err(f"install.py: unknown comparison policy {policy!r} for {field}")

# --- report ------------------------------------------------------------------
for w in warnings:
	print(f"WARN  {w}")
if errors:
	for e in errors:
		print(f"FAIL  {e}")
	print(f"\n{len(errors)} structural error(s)")
	sys.exit(1)

print(f"OK    {len(py_files)} python file(s), {len(REQUIRED_FILES)} required path(s), hooks resolved")
print("OK    neotec_hardening tree is structurally sound")
