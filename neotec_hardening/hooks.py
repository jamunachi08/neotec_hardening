app_name = "neotec_hardening"
app_title = "Neotec Hardening"
app_publisher = "Neotec Integrated Solutions"
app_description = "Production security hardening baseline for Frappe/ERPNext tenants (KSA/GCC)"
app_email = "support@neotec.sa"
app_license = "MIT"

required_apps = ["frappe"]

# ---------------------------------------------------------------------------
# Request lifecycle
# ---------------------------------------------------------------------------
# before_request runs inside frappe.app.init_request(), which sits inside the
# try/except HTTPException block of application(). Raising NotFound there
# produces a clean 404 with no framework body. Closes MUF-WA-002.
before_request = ["neotec_hardening.security.before_request"]

# after_request runs via frappe.app.run_after_request_hooks(request, response).
# NOTE: it fires BEFORE frappe.app.process_response(), so headers injected
# there (X-Frappe-Request-Id, CORS, rate-limiter) cannot be stripped here.
# Disable `monitor` in site_config to suppress X-Frappe-Request-Id.
# Closes MUF-WA-003, partially MUF-WA-008.
after_request = ["neotec_hardening.security.after_request"]

# ---------------------------------------------------------------------------
# Whitelisted method overrides
# ---------------------------------------------------------------------------
# frappe.handler.execute_cmd() calls frappe.override_whitelisted_method(cmd)
# BEFORE is_whitelisted(method), so the replacement's own decorator governs
# guest access and rate limiting. Closes MUF-WA-005 / MUF-WA-007.
override_whitelisted_methods = {
	"frappe.email.doctype.newsletter.newsletter.subscribe": "neotec_hardening.security.subscribe",
}

# ---------------------------------------------------------------------------
# Install / migrate seeders (code-driven, idempotent -- no fixture JSON)
# ---------------------------------------------------------------------------
after_install = "neotec_hardening.install.after_install"
after_migrate = "neotec_hardening.install.after_migrate"
