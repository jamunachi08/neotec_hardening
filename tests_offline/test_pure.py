"""Offline tests for neotec_hardening's pure logic. No Frappe install needed.

python3 -m pytest tests_offline -q      (or)      python3 tests_offline/test_pure.py
"""

import pathlib
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _stub_frappe():
	f = types.ModuleType("frappe")
	f.conf = {}
	f.local = types.SimpleNamespace(site="test.site")
	f._ = lambda s, *a: s
	f.whitelist = lambda *a, **k: lambda fn: fn
	f.logger = lambda *a, **k: types.SimpleNamespace(error=print, info=print, debug=print, warning=print)
	f.PermissionError = PermissionError
	f.ValidationError = ValueError
	rl = types.ModuleType("frappe.rate_limiter")
	rl.rate_limit = lambda *a, **k: lambda fn: fn
	import datetime as _dt

	utils = types.ModuleType("frappe.utils")
	utils.cint = lambda v: int(v or 0)
	utils.now_datetime = lambda: _dt.datetime(2026, 12, 6, 12, 0, 0)
	utils.add_days = lambda d, n: d
	utils.add_to_date = lambda d, **k: d - _dt.timedelta(hours=-k.get("hours", 0), days=-k.get("days", 0))
	utils.get_datetime = lambda v: v if isinstance(v, _dt.datetime) else _dt.datetime.fromisoformat(str(v))
	utils.today = lambda: "2026-12-06"
	f._dict = dict
	f.utils = utils
	sys.modules.update({"frappe": f, "frappe.rate_limiter": rl, "frappe.utils": utils})


_stub_frappe()

from neotec_hardening import (  # noqa: E402
	audit,
	codescan,
	fleet,
	geo,
	guard,
	login_guard,
	security,
	settings,
	ua,
)


def test_classify_path():
	assert guard.classify_path("/api/method/frappe.email.doctype.newsletter.newsletter.subscribe") == (
		"method",
		"frappe.email.doctype.newsletter.newsletter.subscribe",
	)
	assert guard.classify_path("/api/method/ping") == ("method", "ping")
	assert guard.classify_path("/api/v2/method/login/") == ("method", "login")
	assert guard.classify_path("/api/resource/Sales%20Invoice/SINV-1") == ("resource", "Sales Invoice")
	assert guard.classify_path("/api/v2/document/Customer") == ("resource", "Customer")
	assert guard.classify_path("/login") == (None, None)
	assert guard.classify_path("/api/method/x;<script>")[1] == "xscript"


def test_allowlist():
	assert guard.is_allowed("method", "login")
	assert guard.is_allowed("method", "frappe.www.login.send_login_link")
	assert not guard.is_allowed("method", "frappe.db.get_value")
	assert not guard.is_allowed("method", "frappe.client.get_list")
	assert guard.is_allowed("method", "alphax_calling.api.webhook", ["alphax_calling.api.webhook"])
	assert guard.is_allowed("method", "alphax_calling.api.x", ["alphax_calling.api.*"])
	assert not guard.is_allowed("resource", "Customer")
	assert guard.is_allowed("resource", "Item", ["resource:Item"])
	# prefix entries must not over-match a sibling module name
	assert not guard.matches("frappe.www.loginx.evil", ["frappe.www.login."])


def test_buckets():
	# password login is handled by Frappe before any hook; never throttled by the app
	assert guard.bucket_for("method", "login") == "general"
	assert "login" in guard.PRE_AUTH_METHODS
	assert guard.bucket_for("method", "frappe.www.login.send_login_link") == "auth"
	assert guard.bucket_for("method", "ping") == "general"


def test_sanitize_payload():
	body = {
		"exc": "Traceback ...",
		"exception": "frappe.exceptions.ValidationError: x",
		"exc_type": "ValidationError",
		"_server_messages": '["msg"]',
		"_exc_source": "frappe",
	}
	out = guard.sanitize_payload(body)
	assert "exc" not in out and "exception" not in out and "_exc_source" not in out
	assert out["exc_type"] == "ValidationError" and out["_server_messages"]


def test_email_shape():
	ok = security.check_email_shape
	assert ok(" user@example.com ") == "user@example.com"
	assert ok("a" * 64 + "@example.com")
	assert ok("a" * 65 + "@example.com") is None
	assert ok("a@" + "b" * 250 + ".com") is None
	assert ok("no-at-sign") is None
	assert ok("a@@b.com") is None
	assert ok("a@b") is None
	assert ok("a\r\nbcc:x@y.com@example.com") is None
	assert ok("a..b@example.com") is None
	assert ok(None) is None


def test_paths_and_csp():
	assert security.path_is_blocked("/_test", ["/_test"])
	assert security.path_is_blocked("/_test/safe_render_off", ["/_test/"])
	assert not security.path_is_blocked("/_testing", ["/_test"])
	assert security.is_desk_path("/desk/sales-invoice") and security.is_desk_path("/app")
	assert not security.is_desk_path("/apple")
	csp = security.build_csp("/desk", conf={})
	assert "'unsafe-eval'" in csp and "upgrade-insecure-requests" not in csp
	assert "upgrade-insecure-requests" in security.build_csp("/", conf={"neotec_csp_enforce": 1})
	assert "'unsafe-eval'" not in security.build_csp("/login", conf={})
	assert "https://cdn.x" in security.build_csp(
		"/", conf={"neotec_csp_extra": {"script-src": "https://cdn.x"}}
	)


def test_guest_method_scan():
	src = """
import frappe
@frappe.whitelist(allow_guest=True)
def open_one(): pass

@frappe.whitelist(allow_guest=True, methods=["POST"])
def open_post(): pass

@frappe.whitelist()
def closed(): pass

@whitelist(allow_guest=False)
def closed2(): pass
"""
	found = audit.scan_source_for_guest_methods(src, "app.mod")
	assert ("app.mod.open_one", "ANY") in found
	assert ("app.mod.open_post", "POST") in found
	assert len(found) == 2


def test_ua_parse():
	chrome_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	p = ua.parse(chrome_win)
	assert (p["browser"], p["browser_version"], p["os"], p["device_type"]) == (
		"Chrome",
		"141",
		"Windows",
		"Desktop",
	)
	edge = chrome_win + " Edg/141.0.1"
	assert ua.parse(edge)["browser"] == "Edge"
	iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
	p = ua.parse(iphone)
	assert (p["browser"], p["os"], p["os_version"], p["device_type"]) == ("Safari", "iOS", "18.1", "Mobile")
	ipad = "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
	assert ua.parse(ipad)["os"] == "iPadOS" and ua.parse(ipad)["device_type"] == "Tablet"
	android = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0 Mobile Safari/537.36"
	p = ua.parse(android)
	assert (p["browser"], p["os"], p["device_type"]) == ("Samsung Internet", "Android", "Mobile")
	assert ua.parse("curl/8.5.0")["device_type"] == "Bot"
	assert ua.parse("")["browser"] == "Unknown"
	assert ua.device_key(ua.parse(chrome_win)) == "Chrome|Windows|Desktop"


def test_pick_ip_and_networks():
	meta = {
		"x_forwarded_for": "203.0.113.77, 198.51.100.9",
		"x_real_ip": "198.51.100.9",
		"remote_addr": "10.0.0.5",
		"frappe_ip": "203.0.113.77",
	}
	assert geo.pick_ip(meta, "frappe") == "203.0.113.77"
	assert geo.pick_ip(meta, "xff_last") == "198.51.100.9"
	assert geo.pick_ip(meta, "x_real_ip") == "198.51.100.9"
	assert geo.pick_ip(meta, "remote_addr") == "10.0.0.5"
	assert geo.is_public("8.8.8.8") and not geo.is_public("10.1.2.3") and not geo.is_public("nonsense")
	assert geo.ip_in_any("203.0.113.5", ["203.0.113.0/28"]) and not geo.ip_in_any(
		"203.0.113.20", ["203.0.113.0/28"]
	)
	assert geo.ip_in_any("2001:db8::1", ["2001:db8::/32"])
	assert not geo.ip_in_any("1.2.3.4", ["bad-cidr"])
	assert 860 < geo.haversine_km(24.7136, 46.6753, 25.2048, 55.2708) < 880  # Riyadh -> Dubai ~ 870 km


def test_resolve_ip_fallback():
	meta = {
		"x_forwarded_for": "not-an-ip",
		"x_real_ip": "",
		"remote_addr": "127.0.0.1",
		"frappe_ip": "not-an-ip",
	}
	assert geo.resolve_ip(meta, "frappe") == ("127.0.0.1", True)
	meta = {
		"x_forwarded_for": "junk, 203.0.113.9",
		"x_real_ip": "",
		"remote_addr": "10.0.0.5",
		"frappe_ip": "junk",
	}
	assert geo.resolve_ip(meta, "frappe") == ("203.0.113.9", True)
	meta = {
		"x_forwarded_for": "198.51.100.7",
		"x_real_ip": "",
		"remote_addr": "10.0.0.5",
		"frappe_ip": "198.51.100.7",
	}
	assert geo.resolve_ip(meta, "frappe") == ("198.51.100.7", False)
	assert geo.resolve_ip({"x_forwarded_for": "x", "remote_addr": "y"}, "frappe") == ("", True)


def test_generic_failure_matches_frappe():
	assert login_guard.GENERIC_FAIL == "Invalid login credentials"


def test_permissions_policy_keeps_desk_features():
	for feature in ("camera", "geolocation", "microphone", "payment"):
		assert f"{feature}=()" not in security.DEFAULT_PERMISSIONS_POLICY


def test_geo_parsers():
	city = {
		"country": {"iso_code": "sa", "names": {"en": "Saudi Arabia"}},
		"subdivisions": [{"names": {"en": "Riyadh Region"}}],
		"city": {"names": {"en": "Riyadh"}},
		"location": {"latitude": 24.7, "longitude": 46.7},
	}
	out = geo.parse_mmdb(
		city, {"autonomous_system_number": 25019, "autonomous_system_organization": "Saudi Telecom"}
	)
	assert (
		out["country_code"] == "SA"
		and out["city"] == "Riyadh"
		and out["asn"] == "AS25019"
		and out["network_org"] == "Saudi Telecom"
	)
	out = geo.parse_ipinfo(
		{
			"country": "AE",
			"region": "Dubai",
			"city": "Dubai",
			"loc": "25.2,55.3",
			"org": "AS5384 Emirates Telecom",
		}
	)
	assert out["asn"] == "AS5384" and out["network_org"] == "Emirates Telecom" and out["latitude"] == 25.2


def test_country_rules():
	ev = login_guard.evaluate_country
	assert settings.country_list("sa, AE\nbh") == {"SA", "AE", "BH"}
	assert ev("SA", {"SA", "AE"}, set(), "Allow") is None
	assert "not in the allowed list" in ev("IN", {"SA"}, set(), "Allow")
	assert "blocked" in ev("KP", set(), {"KP"}, "Allow")
	assert ev("", {"SA"}, set(), "Block") == "unknown country"
	assert ev("", {"SA"}, set(), "Allow") is None
	assert ev("", set(), set(), "Block") is None  # no lists set: unknown never blocks


def test_travel_speed():
	import datetime as dt

	prev = {"latitude": 24.7136, "longitude": 46.6753, "event_time": dt.datetime(2026, 12, 6, 10, 0)}
	cur = {
		"latitude": 51.5072,
		"longitude": -0.1276,
		"event_time": dt.datetime(2026, 12, 6, 11, 0),
	}  # Riyadh -> London in 1h
	assert login_guard.travel_speed_kmh(prev, cur) > 4000
	cur_slow = dict(cur, event_time=dt.datetime(2026, 12, 7, 10, 0))
	assert login_guard.travel_speed_kmh(prev, cur_slow) < 900
	assert (
		login_guard.travel_speed_kmh(
			prev, {"latitude": None, "longitude": 1, "event_time": cur["event_time"]}
		)
		is None
	)


def test_login_method_and_risk():
	assert login_guard.login_method_label("login", {"otp": "123"}) == "Password + 2FA"
	assert (
		login_guard.login_method_label("frappe.integrations.oauth2_logins.login_via_google", {})
		== "OAuth: google"
	)
	assert login_guard.login_method_label("frappe.www.login.login_via_token", {}) == "Email link"
	assert login_guard.risk_score(["banned_ip", "impossible_travel"], ["x"]) == 100
	assert login_guard.risk_score(["new_device"], []) == 10


def test_fleet_signature():
	key, ts, nonce = "s3cret", "1765000000", "abc"
	sig = fleet.sign(key, ts, nonce)
	assert fleet.verify(key, ts, nonce, sig, now=1765000100)
	assert not fleet.verify(key, ts, nonce, sig, now=1765000400)  # stale
	assert not fleet.verify("other", ts, nonce, sig, now=1765000100)
	assert not fleet.verify(key, ts, nonce, sig[:-1] + "0", now=1765000100)
	assert not fleet.verify("", ts, nonce, sig, now=1765000100)


def test_codescan_rules():
	src = """
import frappe, os, subprocess, yaml
from frappe.rate_limiter import rate_limit

@frappe.whitelist(allow_guest=True)
def open_write(email):
	frappe.get_doc({"doctype": "Lead", "email_id": email}).insert(ignore_permissions=True)

@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=5, seconds=3600)
def limited(email):
	frappe.get_doc({"doctype": "Lead"}).insert()

@frappe.whitelist()
def by_doctype(doctype, name):
	return frappe.get_doc(doctype, name).as_dict()

@frappe.whitelist()
def by_doctype_checked(doctype, name):
	frappe.has_permission(doctype, "read", throw=True)
	return frappe.get_doc(doctype, name).as_dict()

@frappe.whitelist()
def leak():
	return frappe.get_all("Salary Slip", fields=["*"])

@frappe.whitelist(xss_safe=True)
def raw_html(): pass

def sqli(name):
	frappe.db.sql(f"select * from tabUser where name = '{name}'")
	frappe.db.sql("select * from tabUser where name = '%s'" % name)
	frappe.db.sql("select * from tabUser where name = %s", name)

def bad():
	eval("1+1"); os.system("ls"); subprocess.run(["ls"]); yaml.load("a: 1")
	yaml.load("a: 1", Loader=yaml.SafeLoader)
	frappe.set_user("Administrator")

API_KEY = "sk-live-abcdefghijklmnopqrstuvwx"
password = "changeme-placeholder-value"
"""
	found = codescan.scan_python(src, "x.py") + codescan.scan_text_for_secrets(src, "x.py")
	rules = [f["rule"] for f in found]
	assert rules.count("NH001") == 2, rules
	assert rules.count("NH003") == 4, rules
	assert "NH004" in rules
	assert sum(1 for f in found if f["rule"] == "NH002") == 1
	assert sum(1 for f in found if f["rule"] == "NH006") == 1
	assert sum(1 for f in found if f["rule"] == "NH007") == 1
	assert "NH008" in rules and "NH009" in rules and "NH010" in rules
	secrets_found = [f for f in found if f["rule"] == "NH005"]
	assert len(secrets_found) == 1 and "abcdefgh" not in secrets_found[0]["snippet"]


def test_codescan_suppression():
	src = (
		"import frappe\n@frappe.whitelist()\ndef a():  # neotec-ignore: NH009 reviewed\n\treturn frappe.get_all('X')\n"
		"@frappe.whitelist()\ndef b():  # neotec-ignore: NH008\n\treturn frappe.get_all('X')\n"
	)
	assert [(f["rule"], f["line"]) for f in codescan.scan_python(src, "t.py")] == [("NH009", 6)]


if __name__ == "__main__":
	fails = 0
	for name, fn in sorted(globals().items()):
		if name.startswith("test_") and callable(fn):
			try:
				fn()
				print(f"PASS  {name}")
			except AssertionError as e:
				fails += 1
				print(f"FAIL  {name}: {e!r}")
	sys.exit(1 if fails else 0)
