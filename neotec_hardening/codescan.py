"""Static security scan for Frappe custom apps. Pure Python: no Frappe import.

Run before every release (CLI, works on a laptop or in CI):
    python3 scan_app.py /path/to/apps/alphax_pos_suite [--fail-on High]
or from the Desk page on a site (scans installed custom apps).

Rules
    NH001 High    SQL built with f-string / % / + / .format passed to frappe.db.sql
    NH002 High    whitelisted method takes a doctype argument and reads/writes
                  documents without a permission check
    NH003 High    dangerous call: eval/exec, os.system, subprocess, pickle.loads,
                  marshal.loads, yaml.load without SafeLoader
    NH004 High    frappe.set_user("Administrator")
    NH005 High    hard-coded secret or private key
    NH006 Medium  guest method (allow_guest=True) that writes data or sends mail
                  without @rate_limit
    NH007 Low     guest method without an HTTP methods= restriction
    NH008 Medium  ignore_permissions=True inside a whitelisted method
    NH009 Medium  frappe.get_all inside a whitelisted method (skips permissions)
    NH010 Medium  whitelist(xss_safe=True)
These are review prompts, not verdicts: each hit needs a person to confirm.

Suppress a reviewed hit with a comment on the flagged line (or the def line)
naming the rule and the reason, e.g.
    rows = frappe.db.sql(f"... `{table}` ...")  # neotec-ignore: NH001 table from fixed tuple
"""

import ast
import os
import re

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

SKIP_DIRS = {"node_modules", "__pycache__", ".git", "dist", "build", ".venv", "tests", "test"}

SECRET_PATTERNS = (
	re.compile(
		r"""(?i)\b(api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|password|passwd|token|auth[_-]?token)\b\s*[:=]\s*["']([A-Za-z0-9_\-/+=.]{16,})["']"""
	),
	re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
	re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
	re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
	re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
)
SECRET_ALLOW = re.compile(r"(?i)(example|placeholder|dummy|changeme|xxxx|your[_-]?|<|\{\{)")

WRITE_CALLS = {
	"insert",
	"save",
	"submit",
	"delete_doc",
	"set_value",
	"db_insert",
	"sendmail",
	"delete",
	"new_doc",
	"rename_doc",
}
READ_DOC_CALLS = {
	"get_doc",
	"get_list",
	"get_value",
	"get_all",
	"delete_doc",
	"set_value",
	"get_cached_doc",
	"new_doc",
	"rename_doc",
}
PERM_CALLS = {
	"has_permission",
	"check_permission",
	"only_for",
	"is_permitted",
	"has_role",
	"get_roles",
	"validate_permission",
}

IGNORE_RX = re.compile(r"neotec-ignore:\s*((?:NH\d{3}[\s,]*)+)")


def _dotted(node) -> str:
	parts = []
	while isinstance(node, ast.Attribute):
		parts.append(node.attr)
		node = node.value
	if isinstance(node, ast.Name):
		parts.append(node.id)
	return ".".join(reversed(parts))


def _whitelist_info(fn):
	"""Return None if not whitelisted, else dict(guest, methods, xss_safe, rate_limited)."""
	info = None
	rate_limited = False
	for dec in fn.decorator_list:
		target = dec.func if isinstance(dec, ast.Call) else dec
		name = _dotted(target)
		if name.endswith("rate_limit"):
			rate_limited = True
		if name.endswith("whitelist"):
			info = {"guest": False, "methods": None, "xss_safe": False}
			if isinstance(dec, ast.Call):
				for kw in dec.keywords:
					val = kw.value.value if isinstance(kw.value, ast.Constant) else None
					if kw.arg == "allow_guest" and val is True:
						info["guest"] = True
					elif kw.arg == "xss_safe" and val is True:
						info["xss_safe"] = True
					elif kw.arg == "methods":
						info["methods"] = ast.unparse(kw.value)
	if info is not None:
		info["rate_limited"] = rate_limited
	return info


def _is_string_built(node) -> bool:
	if isinstance(node, ast.JoinedStr):
		return any(isinstance(v, ast.FormattedValue) for v in node.values)
	if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod | ast.Add):
		return True
	if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
		return True
	return False


def _finding(rule, severity, path, line, message, snippet=""):
	return {
		"rule": rule,
		"severity": severity,
		"file": path,
		"line": line,
		"message": message,
		"snippet": snippet[:200],
	}


def scan_python(source: str, path: str) -> list:
	try:
		tree = ast.parse(source)
	except SyntaxError as e:
		return [_finding("NH000", "Low", path, e.lineno or 0, f"could not parse: {e.msg}")]
	lines = source.splitlines()
	snip = lambda n: lines[n.lineno - 1].strip() if getattr(n, "lineno", 0) and n.lineno <= len(lines) else ""  # noqa: E731
	out = []

	# Module-wide call rules
	for node in ast.walk(tree):
		if not isinstance(node, ast.Call):
			continue
		name = _dotted(node.func)
		short = name.rsplit(".", 1)[-1]
		if name.endswith("db.sql") or name.endswith("db.multisql") or name.endswith("db.sql_list"):
			if node.args and _is_string_built(node.args[0]):
				out.append(
					_finding(
						"NH001",
						"High",
						path,
						node.lineno,
						"SQL text built from variables; pass values as parameters",
						snip(node),
					)
				)
		if name in (
			"eval",
			"exec",
			"os.system",
			"os.popen",
			"pickle.loads",
			"marshal.loads",
		) or name.startswith("subprocess."):
			out.append(_finding("NH003", "High", path, node.lineno, f"dangerous call {name}()", snip(node)))
		if name == "yaml.load" and not any(
			kw.arg == "Loader" and "Safe" in ast.unparse(kw.value) for kw in node.keywords
		):
			out.append(
				_finding("NH003", "High", path, node.lineno, "yaml.load without SafeLoader", snip(node))
			)
		if (
			short == "set_user"
			and node.args
			and isinstance(node.args[0], ast.Constant)
			and node.args[0].value == "Administrator"
		):
			out.append(_finding("NH004", "High", path, node.lineno, "runs as Administrator", snip(node)))

	# Whitelisted function rules
	for fn in ast.walk(tree):
		if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
			continue
		wl = _whitelist_info(fn)
		if not wl:
			continue
		calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
		call_names = {_dotted(c.func).rsplit(".", 1)[-1] for c in calls}
		body_src = ast.unparse(fn)
		label = f"{fn.name}()"
		if wl["xss_safe"]:
			out.append(
				_finding(
					"NH010", "Medium", path, fn.lineno, f"{label} is whitelisted with xss_safe=True", snip(fn)
				)
			)
		if wl["guest"]:
			if not wl["methods"]:
				out.append(
					_finding(
						"NH007",
						"Low",
						path,
						fn.lineno,
						f"guest method {label} accepts any HTTP method; restrict with methods=[...]",
						snip(fn),
					)
				)
			writes = (call_names & WRITE_CALLS) or re.search(
				r"(?i)\b(insert|update|delete)\b\s",
				" ".join(
					ast.unparse(c.args[0]) for c in calls if _dotted(c.func).endswith("db.sql") and c.args
				),
			)
			if writes and not wl["rate_limited"]:
				out.append(
					_finding(
						"NH006",
						"Medium",
						path,
						fn.lineno,
						f"guest method {label} changes data or sends mail without @rate_limit",
						snip(fn),
					)
				)
		checked = bool(call_names & PERM_CALLS)
		if not checked and ("ignore_permissions=True" in body_src or "ignore_permissions = True" in body_src):
			out.append(
				_finding(
					"NH008",
					"Medium",
					path,
					fn.lineno,
					f"{label} bypasses permissions (ignore_permissions)",
					snip(fn),
				)
			)
		if not checked and any(_dotted(c.func).endswith("get_all") for c in calls):
			out.append(
				_finding(
					"NH009",
					"Medium",
					path,
					fn.lineno,
					f"{label} uses frappe.get_all, which ignores permissions; use get_list or check access",
					snip(fn),
				)
			)
		arg_names = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
		if (
			{"doctype", "dt", "doc_type"} & arg_names
			and (call_names & READ_DOC_CALLS)
			and not (call_names & PERM_CALLS)
		):
			uses_get_list_only = call_names & READ_DOC_CALLS == {"get_list"}
			# Document.save/insert/submit/cancel/delete check permissions themselves.
			checked_write = (
				bool(call_names & {"save", "insert", "submit", "cancel", "delete"})
				and "ignore_permissions" not in body_src
			)
			if not uses_get_list_only and not checked_write:
				out.append(
					_finding(
						"NH002",
						"High",
						path,
						fn.lineno,
						f"{label} takes a doctype from the caller and touches documents without a permission check",
						snip(fn),
					)
				)
	return _suppressed(out, lines)


def _suppressed(findings, lines):
	out = []
	for f in findings:
		ln = f.get("line") or 0
		text = lines[ln - 1] if 0 < ln <= len(lines) else ""
		m = IGNORE_RX.search(text)
		if m and f["rule"] in set(re.findall(r"NH\d{3}", m.group(1))):
			continue
		out.append(f)
	return out


def scan_text_for_secrets(text: str, path: str) -> list:
	out = []
	for i, line in enumerate(text.splitlines(), 1):
		if len(line) > 2000:
			continue
		for rx in SECRET_PATTERNS:
			m = rx.search(line)
			if m and not SECRET_ALLOW.search(m.group(0)):
				out.append(
					_finding(
						"NH005",
						"High",
						path,
						i,
						"possible hard-coded secret",
						re.sub(r"[A-Za-z0-9_\-/+=]{8,}", "****", line.strip()),
					)
				)
				break
	return out


def scan_path(root: str, app: str | None = None) -> list:
	"""Scan one app directory (the repo root or the inner package)."""
	findings = []
	root = os.path.abspath(root)
	for dirpath, dirnames, filenames in os.walk(root):
		dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
		for fn in filenames:
			path = os.path.join(dirpath, fn)
			rel = os.path.relpath(path, root)
			if fn.endswith((".min.js", ".map", ".bundle.js")) or "/dist/" in path:
				continue
			try:
				if os.path.getsize(path) > 2_000_000:
					continue
				if fn.endswith(".py"):
					with open(path, encoding="utf-8", errors="replace") as f:
						src = f.read()
					if fn.startswith("test_"):
						continue
					findings += scan_python(src, rel)
					findings += scan_text_for_secrets(src, rel)
				elif fn.endswith(
					(".js", ".json", ".ts", ".vue", ".html", ".env", ".cfg", ".ini", ".toml", ".yml", ".yaml")
				):
					with open(path, encoding="utf-8", errors="replace") as f:
						findings += scan_text_for_secrets(f.read(), rel)
			except OSError:
				continue
	for f in findings:
		f["app"] = app or os.path.basename(root)
	return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["file"], f["line"]))


def summarise(findings) -> dict:
	out = {"High": 0, "Medium": 0, "Low": 0}
	for f in findings:
		out[f["severity"]] = out.get(f["severity"], 0) + 1
	return out
