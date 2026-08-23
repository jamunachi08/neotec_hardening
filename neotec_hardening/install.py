"""Idempotent, code-driven security baseline.

Deliberately NOT implemented as fixture JSON: fixtures overwrite on every
migrate and would silently revert an operator's deliberate tightening. Each
rule below states its own comparison policy, so re-running is safe and a
stricter value set by hand is never downgraded.

Override any target from site_config:

    "neotec_baseline": {"allow_consecutive_login_attempts": 3}

Skip the seeder entirely with:

    "neotec_skip_baseline": 1
"""

import frappe

# fieldname -> (target value, policy)
#   "force"   always set to target
#   "at_most" keep current if it is already lower and non-zero
#   "at_least" keep current if it is already higher
SYSTEM_SETTINGS_BASELINE = {
	# MUF-WA-001: this is the actual root cause of the verbose API tracebacks.
	# frappe.utils.response.is_traceback_allowed() reads this field.
	# Frappe ships it defaulting to 1.
	"allow_error_traceback": (0, "force"),
	# MUF-WA-004 (credential stuffing half): Frappe's LoginAttemptTracker is
	# already wired to these two fields, it is simply loose by default (10/60).
	"allow_consecutive_login_attempts": (5, "at_most"),
	"allow_login_after_fail": (300, "at_least"),
	# General hardening: guests must not reach the upload handler.
	"allow_guests_to_upload_files": (0, "force"),
	# NCA ECC password posture.
	"enable_password_policy": (1, "force"),
	"minimum_password_score": ("3", "force"),
	"password_reset_limit": (3, "at_most"),
	"logout_on_password_reset": (1, "force"),
	"strip_exif_metadata_from_uploaded_images": (1, "force"),
}


def after_install():
	apply_baseline()


def after_migrate():
	apply_baseline()


def _resolve(current, target, policy):
	if policy == "force":
		return target
	try:
		current_num = int(current or 0)
		target_num = int(target)
	except (TypeError, ValueError):
		return target

	if policy == "at_most":
		# 0 means "disabled" for login attempt tracking, so treat it as weakest.
		if current_num == 0:
			return target_num
		return min(current_num, target_num)

	if policy == "at_least":
		return max(current_num, target_num)

	return target


def apply_baseline(force=False):
	"""Apply the System Settings baseline. Safe to run repeatedly."""
	if frappe.conf.get("neotec_skip_baseline") and not force:
		frappe.logger("neotec_hardening").info("baseline skipped via site_config")
		return {}

	overrides = frappe.conf.get("neotec_baseline") or {}
	settings = frappe.get_single("System Settings")
	meta = frappe.get_meta("System Settings")

	changed = {}
	for fieldname, (target, policy) in SYSTEM_SETTINGS_BASELINE.items():
		if not meta.has_field(fieldname):
			# Field moved doctype in a newer Frappe major; skip rather than crash.
			continue

		if fieldname in overrides:
			target, policy = overrides[fieldname], "force"

		current = settings.get(fieldname)
		desired = _resolve(current, target, policy)

		if str(current or "") != str(desired):
			settings.set(fieldname, desired)
			changed[fieldname] = {"from": current, "to": desired}

	if changed:
		settings.flags.ignore_permissions = True
		settings.flags.ignore_mandatory = True
		settings.save()
		frappe.db.commit()

	frappe.logger("neotec_hardening").info(f"baseline applied: {changed or 'no change'}")
	return changed
