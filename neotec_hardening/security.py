"""Response headers, blocked development paths and the hardened newsletter wrapper.

Every control is driven off site_config so a tenant can be tuned or switched off
from the Frappe Cloud dashboard (Site > Config) without a deploy. Defaults are
the safe option.

site_config keys consumed (all optional):

    neotec_hardening_disabled        1 -> bypass every request-layer control (instant rollback)
    neotec_blocked_paths             list[str] of path prefixes to 404 (default ["/_test"])
    neotec_block_source_maps         0 -> stop 404-ing *.map that reach Python (default 1)
    neotec_csp_disabled              1 -> emit no CSP header at all
    neotec_csp_enforce               1 -> Content-Security-Policy
                                     0 -> Content-Security-Policy-Report-Only (default)
    neotec_csp_report_uri            str, adds report-uri
    neotec_csp_extra                 dict[directive] = "extra sources"
    neotec_strip_headers             list[str] of response headers to remove
    neotec_coop                      1 -> add Cross-Origin-Opener-Policy: same-origin (default off)
    neotec_permissions_policy        str, Permissions-Policy value ("" = no header)
    neotec_disable_guest_newsletter  1 -> guest subscribe returns 403
    neotec_newsletter_rate_limit     int, subscribes per IP per hour (default 3)

Changes from 0.1.0
    * download_multi_pdf is no longer blocked by default. Blocking it broke bulk
      printing for signed-in users and is not linked to any reported finding.
    * Desk detection covers /desk (Frappe v16) as well as /app (v15).
    * Cross-Origin-Opener-Policy is opt-in: same-origin can break OAuth and
      integration pop-ups that rely on window.opener.
"""

import re

import frappe
from frappe import _
from frappe.rate_limiter import rate_limit
from werkzeug.exceptions import NotFound

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEFAULT_BLOCKED_PATHS = ("/_test",)

DEFAULT_STRIP_HEADERS = (
	"X-Page-Name",
	"X-From-Cache",
	"X-Powered-By",
	"X-AspNet-Version",
)

DESK_PREFIXES = ("/app", "/desk")

WEBSITE_CSP = {
	"default-src": "'self'",
	"base-uri": "'self'",
	"object-src": "'none'",
	"frame-ancestors": "'self'",
	"form-action": "'self'",
	"script-src": "'self' 'unsafe-inline'",
	"style-src": "'self' 'unsafe-inline'",
	"img-src": "'self' data: blob: https:",
	"font-src": "'self' data:",
	"connect-src": "'self' wss:",
	"media-src": "'self'",
	"worker-src": "'self' blob:",
	"frame-src": "'self'",
}

# Desk evaluates client scripts and form scripts at runtime, so 'unsafe-eval'
# cannot be removed there. base-uri, object-src, form-action and
# frame-ancestors still apply and carry most of the value.
DESK_CSP = dict(
	WEBSITE_CSP,
	**{
		"script-src": "'self' 'unsafe-inline' 'unsafe-eval' blob:",
		"connect-src": "'self' ws: wss:",
	},
)

STATIC_HEADERS = {
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "SAMEORIGIN",
	"Referrer-Policy": "strict-origin-when-cross-origin",
}

# Desk needs camera (Attach > Camera, barcode scanner), geolocation (Geolocation
# fields, HR check-in) and possibly payment (gateways), so those are NOT denied.
# Only hardware APIs that ERPNext does not use are switched off. Override with
# site_config "neotec_permissions_policy" (an empty string sends no header).
DEFAULT_PERMISSIONS_POLICY = "usb=(), serial=(), hid=(), midi=()"

_MAP_SUFFIX = re.compile(r"\.map$", re.IGNORECASE)


def _disabled() -> bool:
	return bool(frappe.conf.get("neotec_hardening_disabled"))


def _as_list(value, fallback):
	if value is None:
		return list(fallback)
	if isinstance(value, str):
		return [value]
	return list(value)


def is_desk_path(path: str) -> bool:
	path = path or "/"
	return any(path == p or path.startswith(p + "/") for p in DESK_PREFIXES)


# ---------------------------------------------------------------------------
# before_request -- MUF-WA-002, MUF-WA-011 (only the part that reaches Python)
# ---------------------------------------------------------------------------


def path_is_blocked(path: str, blocked) -> bool:
	path = path or "/"
	for prefix in blocked:
		prefix = (prefix or "").rstrip("/")
		if not prefix:
			continue
		if path == prefix or path.startswith(prefix + "/"):
			return True
	return False


def before_request():
	"""404 framework development routes before any renderer sees them."""
	if _disabled():
		return

	request = getattr(frappe.local, "request", None)
	if request is None:
		return

	path = request.path or "/"

	if path_is_blocked(path, _as_list(frappe.conf.get("neotec_blocked_paths"), DEFAULT_BLOCKED_PATHS)):
		raise NotFound

	# /assets/**.map is served by nginx and never reaches this hook. Only maps
	# that are routed through Python are caught here. The rest is an edge item.
	if frappe.conf.get("neotec_block_source_maps", 1) and _MAP_SUFFIX.search(path):
		raise NotFound


# ---------------------------------------------------------------------------
# after_request -- MUF-WA-003, MUF-WA-008 (application headers only)
# ---------------------------------------------------------------------------


def build_csp(path: str, conf=None) -> str:
	conf = conf if conf is not None else frappe.conf
	policy = dict(DESK_CSP if is_desk_path(path) else WEBSITE_CSP)

	extra = conf.get("neotec_csp_extra") or {}
	if isinstance(extra, dict):
		for directive, sources in extra.items():
			if sources:
				policy[directive] = f"{policy.get(directive, '')} {sources}".strip()

	parts = [f"{directive} {sources}" for directive, sources in policy.items() if sources]
	if conf.get("neotec_csp_enforce"):
		# upgrade-insecure-requests is ignored in report-only mode and only
		# produces console noise there, so add it when enforcing.
		parts.append("upgrade-insecure-requests")

	if report_uri := conf.get("neotec_csp_report_uri"):
		parts.append(f"report-uri {report_uri}")

	return "; ".join(parts)


def after_request(response=None, request=None):
	"""Attach security headers, strip fingerprinting headers, sanitise guest errors."""
	if _disabled() or response is None:
		return

	try:
		for header in _as_list(frappe.conf.get("neotec_strip_headers"), DEFAULT_STRIP_HEADERS):
			response.headers.pop(header, None)

		for header, value in STATIC_HEADERS.items():
			response.headers.setdefault(header, value)

		policy = frappe.conf.get("neotec_permissions_policy", DEFAULT_PERMISSIONS_POLICY)
		if policy:
			response.headers.setdefault("Permissions-Policy", policy)

		if frappe.conf.get("neotec_coop"):
			response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")

		if not frappe.conf.get("neotec_csp_disabled"):
			path = (request.path if request is not None else "/") or "/"
			key = (
				"Content-Security-Policy"
				if frappe.conf.get("neotec_csp_enforce")
				else "Content-Security-Policy-Report-Only"
			)
			response.headers[key] = build_csp(path)
	except Exception:
		# A header hook must never take down a response.
		frappe.logger("neotec_hardening").error("after_request header hook failed", exc_info=True)

	try:
		from neotec_hardening.guard import sanitize_guest_error

		sanitize_guest_error(response, request)
	except Exception:
		frappe.logger("neotec_hardening").error("guest error sanitiser failed", exc_info=True)


# ---------------------------------------------------------------------------
# Whitelisted method override -- MUF-WA-005, MUF-WA-007
# ---------------------------------------------------------------------------


def _newsletter_limit() -> int:
	try:
		return int(frappe.conf.get("neotec_newsletter_rate_limit") or 3)
	except (TypeError, ValueError):
		return 3


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=_newsletter_limit, seconds=60 * 60, methods=["POST"])
def subscribe(email=None, email_group=None):
	"""Hardened replacement for frappe.email.doctype.newsletter.newsletter.subscribe.

	Validates the address before the core method sends its confirmation email,
	tightens the per-IP budget and can be switched off for guests entirely.
	"""
	if frappe.conf.get("neotec_disable_guest_newsletter"):
		raise frappe.PermissionError(_("Newsletter subscription is not available."))

	email = validate_subscriber_email(email)

	try:
		from frappe.email.doctype.newsletter.newsletter import subscribe as core_subscribe
	except ImportError:
		# Newsletter is not part of this Frappe build; nothing to forward to.
		raise frappe.PermissionError(_("Newsletter subscription is not available.")) from None

	return core_subscribe(email=email, email_group=email_group)


EMAIL_SHAPE = re.compile(
	r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def check_email_shape(email) -> str | None:
	"""Pure check used by validate_subscriber_email and the tests.

	Returns the cleaned address, or None if it must be rejected. RFC 5321
	limits: local part <= 64 octets, whole address <= 254.
	"""
	if not email or not isinstance(email, str):
		return None
	email = email.strip()
	if len(email) > 254 or any(c in email for c in "\r\n\t\0 "):
		return None
	local_part, sep, domain = email.rpartition("@")
	if not sep or not local_part or not domain or len(local_part) > 64 or len(domain) > 253:
		return None
	if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
		return None
	if not EMAIL_SHAPE.match(email):
		return None
	return email


def validate_subscriber_email(email):
	"""RFC 5321 bounds + syntax. Rejects rather than truncates."""
	from frappe.utils import validate_email_address

	cleaned = check_email_shape(email)
	if not cleaned:
		frappe.throw(_("Invalid email address."), frappe.ValidationError)

	validate_email_address(cleaned, throw=True)
	return cleaned
