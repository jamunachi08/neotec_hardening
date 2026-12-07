# Copyright (c) 2026, Neotec Integrated Solutions
# License: MIT

import frappe
from frappe.model.document import Document


class NeotecIPBan(Document):
	def validate(self):
		import ipaddress

		try:
			net = ipaddress.ip_network(self.ip_or_cidr.strip(), strict=False)
		except ValueError:
			frappe.throw(f"Not an IP address or CIDR range: {self.ip_or_cidr}")
		if net.prefixlen < (16 if net.version == 4 else 32):
			frappe.throw("Range too wide; ban at most a /16 (IPv4) or /32 (IPv6) at once.")
		self.ip_or_cidr = str(net) if net.num_addresses > 1 else str(net.network_address)

	def on_update(self):
		from neotec_hardening.login_guard import clear_ban_cache

		clear_ban_cache()

	def on_trash(self):
		from neotec_hardening.login_guard import clear_ban_cache

		clear_ban_cache()
