"""Request-layer hardening controls.

Every control here is driven off site_config keys so a tenant can be tuned
without a code deploy. Defaults are the safe/strict option.

site_config keys consumed (all optional):

    neotec_hardening_disabled        1 -> bypass every control in this module
    neotec_blocked_paths             list[str] of path prefixes to 404
    neotec_block_source_maps         0 -> stop 404-ing *.map (default 1)
    neotec_csp_disabled              1 -> emit no CSP header at all
    neotec_csp_enforce               1 -> Content-Security-Policy
                                     0 -> Content-Security-Policy-Report-Only (default)
    neotec_csp_report_uri            str, adds report-uri / report-to
    neotec_csp_extra                 dict[directive] = "extra sources"
    neotec_strip_headers             list[str] of response headers to remove
    neotec_disable_guest_newsletter  1 -> guest subscribe returns 403
    neotec_newsletter_rate_limit     int, subscribes per IP per hour (default 3)
"""

import re

import frappe
from frappe import _
from frappe.rate_limiter import rate_limit
from werkzeug.exceptions import NotFound

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEFAULT_BLOCKED_PATHS = (
	"/_test",
	"/api/method/frappe.utils.print_format.download_multi_pdf",
)

DEFAULT_STRIP_HEADERS = (
	"X-Page-Name",
	"X-From-Cache",
	"X-Powered-By",
	"X-AspNet-Version",
)

# Base policy applied to public website / portal routes.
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
	"connect-src": "'self'",
	"media-src": "'self'",
	"worker-src": "'self' blob:",
	"frame-src": "'self'",
}

# Desk (/app) bundles inline handlers and evaluates client scripts, so
# 'unsafe-eval' is unavoidable there. The structural directives -- base-uri,
# object-src, form-action, frame-ancestors -- still apply and still bite.
DESK_CSP = dict(
	WEBSITE_CSP,
	**{
		"script-src": "'self' 'unsafe-inline' 'unsafe-eval' blob:",
		"connect-src": "'self' ws: wss:",
		"img-src": "'self' data: blob: https:",
	},
)

STATIC_HEADERS = {
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "SAMEORIGIN",
	"Referrer-Policy": "strict-origin-when-cross-origin",
	"Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
	"Cross-Origin-Opener-Policy": "same-origin",
}

_MAP_SUFFIX = re.compile(r"\.map$", re.IGNORECASE)


def _disabled() -> bool:
	return bool(frappe.conf.get("neotec_hardening_disabled"))


def _as_list(value, fallback):
	if value is None:
		return list(fallback)
	if isinstance(value, str):
		return [value]
	return list(value)


# ---------------------------------------------------------------------------
# before_request -- MUF-WA-002, MUF-WA-011 (partial)
# ---------------------------------------------------------------------------


def before_request():
	"""404 framework development routes before any renderer sees them."""
	if _disabled():
		return

	request = getattr(frappe.local, "request", None)
	if request is None:
		return

	path = request.path or "/"

	for prefix in _as_list(frappe.conf.get("neotec_blocked_paths"), DEFAULT_BLOCKED_PATHS):
		if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
			raise NotFound

	# Source maps served THROUGH python. Note: /assets/**.map is served by
	# nginx directly and never reaches this hook -- that half of MUF-WA-011
	# must be handled at the edge (Cloudflare / Frappe Cloud support).
	if frappe.conf.get("neotec_block_source_maps", 1) and _MAP_SUFFIX.search(path):
		raise NotFound


# ---------------------------------------------------------------------------
# after_request -- MUF-WA-003, MUF-WA-008
# ---------------------------------------------------------------------------


def build_csp(path: str) -> str:
	policy = dict(DESK_CSP if path.startswith("/app") else WEBSITE_CSP)

	extra = frappe.conf.get("neotec_csp_extra") or {}
	if isinstance(extra, dict):
		for directive, sources in extra.items():
			if not sources:
				continue
			policy[directive] = f"{policy.get(directive, '')} {sources}".strip()

	parts = [f"{directive} {sources}" for directive, sources in policy.items() if sources]
	parts.append("upgrade-insecure-requests")

	if report_uri := frappe.conf.get("neotec_csp_report_uri"):
		parts.append(f"report-uri {report_uri}")

	return "; ".join(parts)


def after_request(response=None, request=None):
	"""Attach security headers and strip fingerprinting headers."""
	if _disabled() or response is None:
		return

	try:
		for header in _as_list(frappe.conf.get("neotec_strip_headers"), DEFAULT_STRIP_HEADERS):
			response.headers.pop(header, None)

		for header, value in STATIC_HEADERS.items():
			response.headers.setdefault(header, value)

		if frappe.conf.get("neotec_csp_disabled"):
			return

		path = (request.path if request is not None else "/") or "/"
		key = (
			"Content-Security-Policy"
			if frappe.conf.get("neotec_csp_enforce")
			else "Content-Security-Policy-Report-Only"
		)
		response.headers[key] = build_csp(path)
	except Exception:
		# A header hook must never take down a response.
		frappe.logger("neotec_hardening").error("after_request hook failed", exc_info=True)


# ---------------------------------------------------------------------------
# Whitelisted method override -- MUF-WA-005, MUF-WA-007
# ---------------------------------------------------------------------------


def _newsletter_limit() -> int:
	try:
		return int(frappe.conf.get("neotec_newsletter_rate_limit") or 3)
	except (TypeError, ValueError):
		return 3


@frappe.whitelist(allow_guest=True)
@rate_limit(limit=_newsletter_limit, seconds=60 * 60, methods=["POST"])
def subscribe(email=None, email_group=None):
	"""Hardened replacement for frappe.email.doctype.newsletter.newsletter.subscribe.

	Core v15 already applies double opt-in and a 10/hour IP limit, but performs
	no syntactic validation on `email` before handing it to frappe.sendmail().
	This wrapper validates first and tightens the budget.
	"""
	if frappe.conf.get("neotec_disable_guest_newsletter"):
		raise frappe.PermissionError(_("Newsletter subscription is not available."))

	validate_subscriber_email(email)

	from frappe.email.doctype.newsletter.newsletter import subscribe as core_subscribe

	return core_subscribe(email=email, email_group=email_group)


def validate_subscriber_email(email):
	"""RFC 5321 bounds + syntactic validation. Rejects rather than truncates."""
	from frappe.utils import validate_email_address

	if not email or not isinstance(email, str):
		frappe.throw(_("A valid email address is required."), frappe.ValidationError)

	email = email.strip()

	if len(email) > 254 or "\n" in email or "\r" in email or "\t" in email:
		frappe.throw(_("Invalid email address."), frappe.ValidationError)

	local_part, _sep, domain = email.rpartition("@")
	if not local_part or not domain or len(local_part) > 64 or len(domain) > 253:
		frappe.throw(_("Invalid email address."), frappe.ValidationError)

	validate_email_address(email, throw=True)
	return email
