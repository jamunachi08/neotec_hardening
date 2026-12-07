# Copyright (c) 2026, Neotec Integrated Solutions
# License: MIT

import frappe
from frappe.model.document import Document


class NeotecSecuritySettings(Document):
	def validate(self):
		from neotec_hardening.settings import country_list

		for field in ("allowed_countries", "denied_countries"):
			codes = country_list(self.get(field))
			bad = [c for c in codes if len(c) != 2 or not c.isalpha()]
			if bad:
				frappe.throw(f"{self.meta.get_label(field)}: not ISO two-letter codes: {', '.join(bad)}")
			self.set(field, ", ".join(sorted(codes)))
		for row in self.role_policies or []:
			row.allowed_countries = ", ".join(sorted(country_list(row.allowed_countries)))
		if self.login_guard_mode == "Enforce" and (
			self.allowed_countries
			or any(r.allowed_countries or r.allowed_cidrs for r in self.role_policies or [])
		):
			frappe.msgprint(
				"Enforce mode with location rules is on. If an administrator is locked out, set "
				'"neotec_login_guard_mode": "monitor" in Frappe Cloud Site Config.',
				alert=True,
			)

	def on_update(self):
		from neotec_hardening.install import write_log

		write_log("Security settings changed", frappe.session.user, {"mode": self.login_guard_mode})
