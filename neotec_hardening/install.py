"""Idempotent, code-driven security baseline for System Settings.

Not fixture JSON: fixtures overwrite on every migrate and would silently revert
an operator's deliberate tightening. Each rule states its comparison policy, so
re-running is safe and a stricter value set by hand is never loosened.

Changes from 0.1.0
    * The seeder can no longer fail a Frappe Cloud migrate. Any error is logged
      to the Error Log and the deploy continues.
    * minimum_password_score is "at_least" instead of "force".
    * Every change is written to Neotec Hardening Log, so it can be reviewed
      and reverted.

When it runs (0.3.1)
    after_install                always.
    after_migrate                only when BASELINE_VERSION is newer than the one
                                 last applied on this site, so a deliberate change
                                 (e.g. re-enabling guest uploads for a web form) is
                                 not reverted on every deploy. Weakening a setting
                                 still raises a "Security setting weakened" alert,
                                 and the posture check shows it.

site_config:
    "neotec_baseline": {"allow_consecutive_login_attempts": 3}   override a target
    "neotec_skip_baseline": 1                                      skip entirely
    "neotec_baseline_enforce": 1                                   re-apply on every migrate
"""

import json

import frappe
from frappe.utils import cint

# Bump when SYSTEM_SETTINGS_BASELINE changes so existing sites pick it up once.
BASELINE_VERSION = 2
_VERSION_KEY = "neotec_hardening_baseline_version"

# fieldname -> (target value, policy)
#   "force"    always set to target
#   "at_most"  keep current if it is already lower and non-zero
#   "at_least" keep current if it is already higher
SYSTEM_SETTINGS_BASELINE = {
	# MUF-WA-001: frappe.utils.response reads this to decide whether a
	# traceback goes back to the client.
	"allow_error_traceback": (0, "force"),
	# MUF-WA-004 (credential stuffing): Frappe's login attempt tracker reads
	# these two fields.
	"allow_consecutive_login_attempts": (5, "at_most"),
	"allow_login_after_fail": (300, "at_least"),
	# Guests must not reach the upload handler. NOTE: turn this back on if a
	# public Web Form needs guest attachments.
	"allow_guests_to_upload_files": (0, "force"),
	# Password posture (NCA ECC 2-2).
	"enable_password_policy": (1, "force"),
	"minimum_password_score": ("3", "at_least"),
	"password_reset_limit": (3, "at_most"),
	"logout_on_password_reset": (1, "force"),
	"strip_exif_metadata_from_uploaded_images": (1, "force"),
}


def after_install():
	_safe_apply("after_install", always=True)


def after_migrate():
	_safe_apply("after_migrate", always=bool(frappe.conf.get("neotec_baseline_enforce")))


def _safe_apply(trigger, always=False):
	try:
		applied = cint(frappe.db.get_default(_VERSION_KEY) or 0)
		if always or applied < BASELINE_VERSION:
			apply_baseline(trigger=trigger)
			frappe.db.set_default(_VERSION_KEY, str(BASELINE_VERSION))
			frappe.db.commit()
	except Exception:
		# A hardening seeder must never block a deploy.
		frappe.db.rollback()
		frappe.log_error(title="neotec_hardening: baseline not applied", reference_doctype="System Settings")
	try:
		# Fetch / refresh the shared geolocation database in the background.
		frappe.enqueue(
			"neotec_hardening.geo.ensure_db", queue="long", timeout=1800, enqueue_after_commit=True
		)
	except Exception:
		pass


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
		best = max(current_num, target_num)
		return str(best) if isinstance(target, str) else best

	return target


def apply_baseline(force=False, trigger="manual"):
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
			# Field renamed or moved in another Frappe major; skip, never crash.
			continue

		if fieldname in overrides:
			target, policy = overrides[fieldname], "force"

		current = settings.get(fieldname)
		desired = _resolve(current, target, policy)

		if str(current if current is not None else "") != str(desired):
			settings.set(fieldname, desired)
			changed[fieldname] = {"from": current, "to": desired}

	if changed:
		settings.flags.ignore_permissions = True
		settings.flags.ignore_mandatory = True
		settings.save()
		write_log("System Settings baseline", trigger, changed)
		frappe.db.commit()

	frappe.logger("neotec_hardening").info(f"baseline applied: {changed or 'no change'}")
	return changed


def write_log(action, reference, payload):
	"""Append to Neotec Hardening Log. Silent if the DocType is not synced yet."""
	try:
		if not frappe.db.table_exists("Neotec Hardening Log"):
			return None
		doc = frappe.get_doc(
			{
				"doctype": "Neotec Hardening Log",
				"action": action,
				"reference": str(reference or "")[:140],
				"payload": json.dumps(payload, indent=1, default=str),
			}
		)
		doc.insert(ignore_permissions=True)
		return doc.name
	except Exception:
		frappe.logger("neotec_hardening").warning("could not write hardening log", exc_info=True)
		return None
