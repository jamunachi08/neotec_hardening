app_name = "neotec_hardening"
app_title = "Neotec Hardening"
app_publisher = "Neotec Integrated Solutions"
app_description = (
	"Production security hardening baseline for Frappe/ERPNext tenants on Frappe Cloud (KSA/GCC)"
)
app_email = "support@neotec.sa"
app_license = "MIT"

required_apps = ["frappe"]

# ---------------------------------------------------------------------------
# Request lifecycle
# ---------------------------------------------------------------------------
# Order of a Frappe request (verified in v15 and v16 frappe/app.py):
#   init_request() -> HTTPRequest()      cookie session resolved; PASSWORD SIGN-IN
#                                         happens here (on_login / before_login)
#                  -> before_request hooks
#   validate_auth()                       API key / OAuth token checked, then auth_hooks
#   handler                               the method or page runs
#   after_request hooks
#
# before_request: only routes that need no user context.
#   security.before_request -> 404 for /_test and *.map reaching Python (MUF-WA-002, 011)
before_request = ["neotec_hardening.security.before_request"]

# auth_hooks run inside validate_auth(), AFTER token authentication, so API-key
# and OAuth integrations are seen as their user, never as guests.
#   login_guard.after_auth -> 403 for banned IPs (guests; signed-in users if configured)
#   guard.after_auth       -> guest per-IP throttle + guest API allowlist (MUF-WA-004/005/009)
auth_hooks = [
	"neotec_hardening.login_guard.after_auth",
	"neotec_hardening.guard.after_auth",
]

# after_request runs before frappe.app.process_response(), so headers that the
# framework or the Frappe Cloud proxy add later cannot be removed here.
# Adds CSP + security headers, strips app fingerprint headers, removes
# traceback keys from guest JSON errors (MUF-WA-001, 003, 008).
# login_guard.after_request logs failed sign-ins and detects password spraying.
after_request = [
	"neotec_hardening.security.after_request",
	"neotec_hardening.login_guard.after_request",
]

# ---------------------------------------------------------------------------
# Sign-in lifecycle (LoginManager.run_trigger)
# ---------------------------------------------------------------------------
# Password sign-in happens while Frappe builds the request (HTTPRequest), before
# any before_request hook, so location rules must run here.
#   before_login         Frappe v16 only: before the password is checked
#   on_login             after password + 2FA, before the session exists
#   on_session_creation  success -> Neotec Login Event
before_login = ["neotec_hardening.login_guard.before_login"]
on_login = ["neotec_hardening.login_guard.on_login"]
on_session_creation = ["neotec_hardening.login_guard.on_session_creation"]
on_logout = ["neotec_hardening.login_guard.on_logout"]

doc_events = {
	"User": {"on_update": "neotec_hardening.alerts.on_user_update"},
	"System Settings": {"on_update": "neotec_hardening.alerts.on_system_settings_update"},
}

# ---------------------------------------------------------------------------
# Whitelisted method overrides (MUF-WA-005 / 007)
# ---------------------------------------------------------------------------
override_whitelisted_methods = {
	"frappe.email.doctype.newsletter.newsletter.subscribe": "neotec_hardening.security.subscribe",
}

# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------
scheduler_events = {
	"hourly": [
		"neotec_hardening.tasks.flush_guest_stats",
		"neotec_hardening.alerts.hourly_checks",
		"neotec_hardening.fleet.pull_all",
	],
	"daily": ["neotec_hardening.alerts.daily_maintenance"],
	"weekly": [
		"neotec_hardening.tasks.purge_old_stats",
		"neotec_hardening.geo.ensure_db",
	],
	"monthly": ["neotec_hardening.evidence.monthly"],
}

# ---------------------------------------------------------------------------
# Install / migrate seeders (code-driven, idempotent, never block a deploy)
# ---------------------------------------------------------------------------
after_install = "neotec_hardening.install.after_install"
after_migrate = "neotec_hardening.install.after_migrate"
