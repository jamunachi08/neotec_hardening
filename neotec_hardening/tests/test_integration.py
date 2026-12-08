"""Integration tests against a running Frappe site (v15 and v16).

    bench --site <test-site> set-config allow_tests 1
    bench --site <test-site> run-tests --app neotec_hardening

Each request goes through Frappe's real WSGI application in a separate thread,
exactly as a browser or integration would, so hook ordering is exercised for
real. Never run on production: tests change site config and settings.
"""

import json
import secrets
import uuid

import frappe
from frappe.installer import update_site_config
from frappe.tests.test_api import make_request
from frappe.utils import get_test_client, get_url

try:  # Frappe v16
	from frappe.tests import IntegrationTestCase as _Base
except ImportError:  # Frappe v15
	from frappe.tests.utils import FrappeTestCase as _Base

CONF_KEYS = (
	"neotec_guest_api_mode",
	"neotec_guest_rate_mode",
	"neotec_guest_rate_limit",
	"neotec_guest_stat_max_methods",
	"neotec_login_guard_mode",
	"neotec_baseline_enforce",
)


def _ip():
	"""A unique documentation-range IP per test so Frappe's own IP lockout never interferes."""
	return f"198.51.100.{secrets.randbelow(250) + 2}"


class NeotecIntegration(_Base):
	@classmethod
	def setUpClass(cls):
		super().setUpClass()
		cls.password = "Neo-" + secrets.token_hex(8) + "!aA1"
		cls.user = cls._make_user("neotec.test.user@example.com", ["System Manager"])
		frappe.db.commit()

	@classmethod
	def _make_user(cls, email, roles):
		if not frappe.db.exists("User", email):
			frappe.get_doc(
				{
					"doctype": "User",
					"email": email,
					"first_name": "Neotec",
					"send_welcome_email": 0,
					"enabled": 1,
				}
			).insert(ignore_permissions=True)
		user = frappe.get_doc("User", email)
		user.enabled = 1
		user.new_password = cls.password
		user.roles = []
		for r in roles:
			user.append("roles", {"role": r})
		user.save(ignore_permissions=True)
		return email

	def setUp(self):
		self._reset()

	def tearDown(self):
		self._reset()

	def _reset(self):
		for k in CONF_KEYS:
			update_site_config(k, "None")
			# update_site_config leaves the string "None" in this process's conf.
			frappe.local.conf.pop(k, None)
		frappe.db.delete("Neotec IP Ban")
		frappe.db.delete("Neotec Login Event")
		s = frappe.get_single("Neotec Security Settings")
		s.login_guard_mode = "Monitor"
		s.allowed_countries = ""
		s.denied_countries = ""
		s.trusted_networks = ""
		s.unknown_country_action = "Allow"
		s.spray_failures = 20
		s.spray_distinct_users = 5
		s.set("role_policies", [])
		s.save(ignore_permissions=True)
		frappe.db.commit()
		from neotec_hardening.login_guard import clear_ban_cache

		clear_ban_cache()

	def _settings(self, **kw):
		s = frappe.get_single("Neotec Security Settings")
		for k, v in kw.items():
			if k == "role_policies":
				s.set("role_policies", [])
				for row in v:
					s.append("role_policies", row)
			else:
				s.set(k, v)
		s.save(ignore_permissions=True)
		frappe.db.commit()

	def _req(self, method, path, client=None, headers=None, **kwargs):
		client = client or get_test_client()
		target = getattr(client, method)
		url = path if path.startswith("http") else get_url() + path
		return make_request(target=target, args=(url,), kwargs={"headers": headers or {}, **kwargs})

	def _login(self, user, pwd, ip, client=None):
		return self._req(
			"post",
			"/api/method/login",
			client=client,
			headers={"X-Forwarded-For": ip},
			json={"usr": user, "pwd": pwd},
		)

	def _api_key_header(self, user):
		from frappe.core.doctype.user.user import generate_keys

		keys = generate_keys(user)
		frappe.db.commit()
		secret = keys["api_secret"]
		key = frappe.db.get_value("User", user, "api_key")
		return {"Authorization": f"token {key}:{secret}"}

	def _ban(self, ip):
		frappe.get_doc({"doctype": "Neotec IP Ban", "ip_or_cidr": ip, "enabled": 1, "reason": "test"}).insert(
			ignore_permissions=True
		)
		frappe.db.commit()

	# ------------------------------------------------------------------ review item 1
	def test_api_key_caller_is_not_treated_as_guest(self):
		update_site_config("neotec_guest_api_mode", "enforce")
		update_site_config("neotec_guest_rate_limit", {"per_minute": 2, "auth_per_minute": 2})
		headers = {**self._api_key_header(self.user), "X-Forwarded-For": _ip()}
		for _ in range(4):
			r = self._req("get", "/api/method/frappe.auth.get_logged_user", headers=headers)
			self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])
			self.assertEqual(r.json["message"], self.user)

	def test_guest_unlisted_method_blocked_in_enforce(self):
		update_site_config("neotec_guest_api_mode", "enforce")
		r = self._req("get", "/api/method/frappe.client.get_time_zone", headers={"X-Forwarded-For": _ip()})
		self.assertEqual(r.status_code, 403)

	def test_guest_throttle_returns_429(self):
		update_site_config("neotec_guest_rate_limit", {"per_minute": 3, "auth_per_minute": 3})
		ip = _ip()
		codes = [
			self._req("get", "/api/method/ping", headers={"X-Forwarded-For": ip}).status_code
			for _ in range(5)
		]
		self.assertEqual(codes[:3], [200, 200, 200])
		self.assertEqual(codes[-1], 429)

	# ------------------------------------------------------------------ review item 2
	def test_throttle_never_breaks_a_password_login(self):
		update_site_config("neotec_guest_rate_limit", {"per_minute": 1, "auth_per_minute": 1})
		ip = _ip()
		for _ in range(3):
			r = self._login(self.user, self.password, ip)
			self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])

	# ------------------------------------------------------------------ review item 3
	def test_blocked_login_is_indistinguishable_from_wrong_password(self):
		self._settings(login_guard_mode="Enforce")
		ip = _ip()
		self._ban(ip)
		wrong = self._login(self.user, "definitely-wrong-" + uuid.uuid4().hex, _ip())
		blocked = self._login(self.user, self.password, ip)
		self.assertEqual(wrong.status_code, blocked.status_code)
		self.assertEqual(wrong.json.get("message"), blocked.json.get("message"))
		self.assertTrue(
			frappe.db.exists("Neotec Login Event", {"event": "Login Blocked", "ip": ip}),
			"blocked sign-in must be logged with its real reason",
		)

	# ------------------------------------------------------------------ review item 4
	def test_permissions_policy_allows_camera_and_geolocation(self):
		r = self._req("get", "/api/method/ping")
		self.assertIn("Permissions-Policy", r.headers)
		policy = r.headers.get("Permissions-Policy", "")
		for feature in ("camera=()", "geolocation=()", "microphone=()", "payment=()"):
			self.assertNotIn(feature, policy)

	# ------------------------------------------------------------------ high priority
	def test_junk_forwarded_for_does_not_bypass_a_ban(self):
		self._settings(login_guard_mode="Enforce")
		self._ban("127.0.0.1")
		# A real server always has a TCP peer; the WSGI test client does not set one.
		r = self._req(
			"post",
			"/api/method/login",
			headers={"X-Forwarded-For": "not-an-ip"},
			environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
			json={"usr": self.user, "pwd": self.password},
		)
		self.assertEqual(r.status_code, 401, "junk X-Forwarded-For must fall back to a real address")
		ev = frappe.get_all(
			"Neotec Login Event", filters={"event": "Login Blocked"}, fields=["ip", "risk_flags"]
		)
		self.assertTrue(ev and ev[0].ip == "127.0.0.1" and "ip_fallback" in ev[0].risk_flags, ev)

	def test_trusted_network_is_never_auto_banned(self):
		ip = _ip()
		self._settings(
			login_guard_mode="Enforce", spray_failures=3, spray_distinct_users=3, trusted_networks=ip
		)
		for i in range(4):
			self._login(f"nobody{i}@example.com", "x", ip)
		self.assertFalse(frappe.db.exists("Neotec IP Ban", {"ip_or_cidr": ip}))

	def test_spraying_auto_bans_untrusted_ip(self):
		ip = _ip()
		self._settings(login_guard_mode="Enforce", spray_failures=3, spray_distinct_users=3)
		for i in range(4):
			self._login(f"nobody{i}@example.com", "x", ip)
		self.assertTrue(frappe.db.exists("Neotec IP Ban", {"ip_or_cidr": ip, "source": "Auto"}))

	def test_guest_telemetry_is_capped(self):
		from neotec_hardening.guard import _key, redis_cmd

		update_site_config("neotec_guest_stat_max_methods", 5)
		redis_cmd("delete", _key("gmip", frappe.utils.today()), _key("gm", frappe.utils.today()))
		ip = _ip()
		for i in range(12):
			self._req(
				"get",
				f"/api/method/does.not.exist.m{i}_{uuid.uuid4().hex[:6]}",
				headers={"X-Forwarded-For": ip},
			)
		names = redis_cmd("hlen", _key("gmip", frappe.utils.today()))
		self.assertLessEqual(int(names), 6)

	def test_unknown_country_does_not_block_role_rule_by_default(self):
		self._settings(
			login_guard_mode="Enforce",
			unknown_country_action="Allow",
			role_policies=[{"role": "System Manager", "allowed_countries": "SA"}],
		)
		r = self._login(self.user, self.password, "10.1.2.3")  # private: country unknown
		self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])

	# ------------------------------------------------------------------ smaller items
	def test_logout_works_from_a_banned_ip(self):
		client = get_test_client()
		ip = _ip()
		self.assertEqual(self._login(self.user, self.password, ip, client=client).status_code, 200)
		self._settings(login_guard_mode="Enforce")
		self._ban(ip)
		r = self._req("post", "/api/method/logout", client=client, headers={"X-Forwarded-For": ip}, json={})
		self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])

	def test_success_event_has_metadata(self):
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
		r = self._req(
			"post",
			"/api/method/login",
			headers={"X-Forwarded-For": "8.8.8.8", "User-Agent": ua},
			json={"usr": self.user, "pwd": self.password},
		)
		self.assertEqual(r.status_code, 200)
		ev = frappe.get_all(
			"Neotec Login Event",
			filters={"user": self.user, "event": "Login Success"},
			fields=["ip", "browser", "os", "device_type", "login_method", "network_meta"],
			limit=1,
		)
		self.assertTrue(ev)
		self.assertEqual(
			(ev[0].ip, ev[0].browser, ev[0].os, ev[0].device_type),
			("8.8.8.8", "Chrome", "Windows", "Desktop"),
		)
		self.assertIn("8.8.8.8", json.loads(ev[0].network_meta)["x_forwarded_for"])

	def test_newsletter_posture_matches_this_frappe_version(self):
		from neotec_hardening.api import collect_posture

		try:
			import frappe.email.doctype.newsletter.newsletter  # noqa: F401

			expected = "PASS"
		except ImportError:
			expected = "INFO"
		rows = {r["finding"]: r["status"] for r in collect_posture()}
		self.assertEqual(rows["MUF-WA-005"], expected)
		self.assertEqual(rows["MUF-WA-007"], expected)

	def test_migrate_does_not_reforce_operator_choices(self):
		from neotec_hardening.install import after_migrate

		frappe.db.set_single_value("System Settings", "allow_guests_to_upload_files", 1)
		frappe.db.commit()
		after_migrate()
		self.assertEqual(frappe.db.get_single_value("System Settings", "allow_guests_to_upload_files"), 1)
		frappe.db.set_single_value("System Settings", "allow_guests_to_upload_files", 0)
		frappe.db.commit()

	def test_fleet_report_requires_signature(self):
		update_site_config("neotec_fleet_key", "None")
		self.assertEqual(self._req("get", "/api/method/neotec_hardening.fleet.report").status_code, 404)
		update_site_config("neotec_fleet_key", "k" * 40)
		try:
			self.assertEqual(self._req("get", "/api/method/neotec_hardening.fleet.report").status_code, 404)
			import time

			from neotec_hardening.fleet import sign

			ts, nonce = str(int(time.time())), uuid.uuid4().hex
			h = {
				"X-Neotec-Fleet-Ts": ts,
				"X-Neotec-Fleet-Nonce": nonce,
				"X-Neotec-Fleet-Sig": sign("k" * 40, ts, nonce),
			}
			ok = self._req("get", "/api/method/neotec_hardening.fleet.report", headers=h)
			self.assertEqual(ok.status_code, 200, ok.get_data(as_text=True)[:300])
			self.assertIn("posture_counts", ok.json["message"])
			self.assertEqual(
				self._req("get", "/api/method/neotec_hardening.fleet.report", headers=h).status_code, 404
			)
		finally:
			update_site_config("neotec_fleet_key", "None")
