// Neotec Security - Desk page for neotec_hardening (System Manager only).
// Works on Frappe Cloud shared benches, where bench execute is not available.

frappe.pages["neotec-security"].on_page_load = function (wrapper) {
	const page = frappe.ui.make_app_page({
		parent: wrapper,
		title: __("Neotec Security"),
		single_column: true,
	});
	new NeotecSecurity(page);
};

const esc = (v) => frappe.utils.escape_html(v === null || v === undefined ? "" : String(v));
const STATUS_COLOR = { PASS: "green", FAIL: "red", WARN: "orange", EDGE: "blue", INFO: "gray" };

class NeotecSecurity {
	constructor(page) {
		this.page = page;
		this.$body = $(`<div class="neotec-security" style="padding: 8px 0 40px"></div>`).appendTo(page.body);
		this.sections = {};
		["posture", "login", "alerts", "bans", "csrf", "guest", "audit", "files", "codescan", "evidence", "fleet"].forEach((k) => {
			this.sections[k] = $(`<div class="frappe-card" style="padding:16px;margin-bottom:16px"></div>`).appendTo(this.$body);
		});
		page.set_primary_action(__("Refresh posture"), () => this.load_posture());
		page.add_inner_button(__("Run exposure audit"), () => this.start_audit());
		page.add_inner_button(__("CSRF self-test"), () => this.csrf_test());
		page.add_inner_button(__("Guest API activity"), () => this.load_guest());
		page.add_inner_button(__("Run code scan"), () => this.start_codescan(), __("More"));
		page.add_inner_button(__("Generate evidence pack"), () => this.make_evidence(), __("More"));
		page.add_inner_button(__("Pull fleet now"), () => this.pull_fleet(), __("More"));
		page.add_inner_button(__("Test my IP / geo"), () => this.geo_test(), __("More"));
		page.add_inner_button(__("Update geo database"), () => frappe.call({ method: "neotec_hardening.api.geo_update_now", type: "POST" }).then(() => frappe.show_alert(__("Geo database update queued"))), __("More"));
		page.add_inner_button(__("Security settings"), () => frappe.set_route("Form", "Neotec Security Settings"), __("More"));
		this.load_posture();
		this.load_login();
		this.load_alerts();
		this.load_bans();
		this.load_codescan();
		this.load_evidence();
		this.load_fleet();
		this.load_guest();
		this.load_audit(false);
		this.render_csrf_intro();
	}

	table(cols, rows) {
		const head = cols.map((c) => `<th>${esc(c[1])}</th>`).join("");
		const body = rows
			.map((r) => `<tr>${cols.map((c) => `<td>${c[2] ? c[2](r[c[0]], r) : esc(r[c[0]])}</td>`).join("")}</tr>`)
			.join("");
		return `<div class="table-responsive"><table class="table table-bordered table-sm" style="font-size:12px">
			<thead><tr>${head}</tr></thead><tbody>${body || `<tr><td colspan="${cols.length}">${__("Nothing found")}</td></tr>`}</tbody></table></div>`;
	}

	pill(status) {
		return `<span class="indicator-pill ${STATUS_COLOR[status] || "gray"}">${esc(status)}</span>`;
	}

	// ---------------------------------------------------------------- posture
	load_posture() {
		const $s = this.sections.posture.html(`<h5>${__("Posture by WAPT finding")}</h5><p class="text-muted">${__("Loading...")}</p>`);
		frappe.call("neotec_hardening.api.posture").then((r) => {
			const rows = r.message || [];
			$s.html(
				`<h5>${__("Posture by WAPT finding")}</h5>` +
					this.table(
						[
							["finding", __("Finding")],
							["title", __("Control")],
							["status", __("Status"), (v) => this.pill(v)],
							["owner", __("Owner")],
							["detail", __("Detail")],
						],
						rows
					)
			);
		});
	}

	// ---------------------------------------------------------------- CSRF
	render_csrf_intro() {
		this.sections.csrf.html(
			`<h5>${__("CSRF self-test (MUF-WA-006)")}</h5>
			<p class="text-muted">${__(
				"Sends three POSTs from this signed-in session to a method that changes nothing: forged token, no token, valid token. Expected: the first two are rejected, the third succeeds."
			)}</p><div class="csrf-out"></div>`
		);
	}

	async csrf_test() {
		this.render_csrf_intro();
		const url = "/api/method/neotec_hardening.api.csrf_probe";
		const call = async (label, token) => {
			const headers = { Accept: "application/json", "Content-Type": "application/json" };
			if (token !== null) headers["X-Frappe-CSRF-Token"] = token;
			try {
				const res = await fetch(url, { method: "POST", credentials: "same-origin", headers, body: "{}" });
				let body = {};
				try { body = await res.json(); } catch (e) { /* ignore */ }
				return { label, status: res.status, exc_type: body.exc_type || "" };
			} catch (e) {
				return { label, status: "network error", exc_type: String(e) };
			}
		};
		const forged = await call(__("Forged token"), "forged-" + Date.now());
		const none = await call(__("No token"), null);
		const valid = await call(__("Valid token"), frappe.csrf_token);
		const rejected = (x) => typeof x.status === "number" && x.status >= 400;
		const pass = rejected(forged) && rejected(none) && valid.status === 200;
		[forged, none].forEach((x) => (x.expected = __("rejected")));
		valid.expected = "200";
		frappe.call({ method: "neotec_hardening.api.log_csrf_result", type: "POST", args: { result: JSON.stringify({ pass, forged, none, valid }) } });
		this.sections.csrf.find(".csrf-out").html(
			this.table(
				[
					["label", __("Request")],
					["status", __("HTTP status")],
					["exc_type", __("Exception")],
					["expected", __("Expected")],
				],
				[forged, none, valid]
			) + `<p>${this.pill(pass ? "PASS" : "FAIL")} ${esc(new Date().toISOString())} &middot; ${esc(frappe.session.user)}</p>`
		);
	}

	// ---------------------------------------------------------------- guest
	load_guest() {
		const $s = this.sections.guest.html(`<h5>${__("Guest API activity, last 14 days")}</h5><p class="text-muted">${__("Loading...")}</p>`);
		frappe.call("neotec_hardening.api.guest_activity", { days: 14 }).then((r) => {
			const m = r.message || { rows: [], unlisted: [] };
			const suggestion = JSON.stringify(m.unlisted, null, 1);
			$s.html(
				`<h5>${__("Guest API activity, last 14 days")}</h5>
				<p class="text-muted">${__(
					"Unlisted = guest calls to methods outside the allowlist. Before setting neotec_guest_api_mode to enforce, add the legitimate ones to neotec_guest_api_allow in Site Config."
				)}</p>` +
					this.table(
						[
							["method", __("Method / path")],
							["allowed_hits", __("Allowed")],
							["unlisted_hits", __("Unlisted")],
							["blocked", __("Blocked")],
							["throttled", __("Throttled")],
							["allowed_now", __("On allowlist"), (v) => (v === null ? "-" : v ? __("Yes") : `<b>${__("No")}</b>`)],
							["sample_ip", __("Sample IP")],
							["last_day", __("Last seen")],
						],
						m.rows
					) +
					`<p><b>${__("Unlisted methods (review before allowing)")}</b></p><pre style="max-height:200px;overflow:auto">${esc(suggestion)}</pre>`
			);
		});
	}

	// ---------------------------------------------------------------- audit
	start_audit() {
		frappe.call({ method: "neotec_hardening.api.start_audit", type: "POST" }).then(() => {
			frappe.show_alert({ message: __("Audit queued. Results appear here when the background job finishes."), indicator: "blue" });
			let tries = 0;
			const started = Date.now();
			const poll = () => {
				frappe.call("neotec_hardening.api.get_audit").then((r) => {
					const res = r.message;
					if (res && new Date(res.generated.replace(" ", "T")).getTime() >= started - 120000) {
						this.render_audit(res);
					} else if (tries++ < 60) {
						setTimeout(poll, 5000);
					}
				});
			};
			setTimeout(poll, 4000);
		});
	}

	load_audit() {
		frappe.call("neotec_hardening.api.get_audit").then((r) => {
			if (r.message) this.render_audit(r.message);
			else this.sections.audit.html(`<h5>${__("Exposure audit")}</h5><p class="text-muted">${__("No audit yet. Use Run exposure audit.")}</p>`);
		});
	}

	render_audit(a) {
		const t = (title, cols, rows) => `<h6 style="margin-top:16px">${esc(title)}</h6>` + this.table(cols, rows || []);
		const errors = Object.entries(a.errors || {}).map(([k, v]) => ({ section: k, error: v }));
		const admins = (a.admins && a.admins.users) || [];
		const files = (a.public_files && a.public_files.by_doctype) || [];
		let html = `<h5>${__("Exposure audit")} <small class="text-muted">${esc(a.generated)}</small></h5>`;
		if (errors.length) html += t(__("Sections that failed"), [["section", "Section"], ["error", "Error"]], errors);
		html += t(__("Risky site config"), [["key", "Key"], ["value", "Value"], ["why", "Why"]], a.site_config);
		html += `<p>${__("System Settings 2FA")}: <b>${esc(a.admins && a.admins.two_factor_enabled)}</b> &middot; ${__("System Manager role requires 2FA")}: <b>${esc(a.admins && a.admins.system_manager_2fa)}</b></p>`;
		html += t(__("System Managers"), [["name", "User"], ["enabled", "Enabled"], ["last_login", "Last login"], ["last_ip", "Last IP"]], admins);
		html += t(__("API key holders"), [["name", "User"], ["enabled", "Enabled"], ["system_manager", "System Manager"], ["last_active", "Last active"]], a.api_keys);
		html += t(__("Read access for Guest / All / portal roles"), [["doctype", "DocType"], ["role", "Role"], ["severity", "Severity"], ["write", "Write"], ["export", "Export"], ["source", "Source"]], a.role_read);
		html += t(__("Export rights by role"), [["role", "Role"], ["doctypes", "DocTypes"], ["sample", "Sample", (v) => esc((v || []).join(", "))]], a.export_rights);
		html += t(__("Reports to review"), [["name", "Report"], ["report_type", "Type"], ["ref_doctype", "DocType"], ["roles", "Roles"], ["flags", "Flags"]], a.reports);
		const ci = a.company_isolation || {};
		if ((ci.companies || 0) > 1) {
			html += `<h6 style="margin-top:16px">${__("Company isolation")} (${esc(ci.companies)} ${__("companies")})</h6><p class="text-muted small">${esc(ci.note || "")}</p>`;
			html += t(__("Users with no Company restriction"), [["user", "User"], ["system_manager", "System Manager"], ["last_login", "Last login"]], ci.users_without_restriction);
			html += t(__("Users allowed several companies"), [["user", "User"], ["companies", "Companies"]], ci.multi_company_users);
		}
		html += t(__("Guest-callable methods in installed apps"), [["method", "Method"], ["app", "App"], ["http_methods", "HTTP"], ["overridden_by", "Overridden by"]], a.guest_methods);
		html += t(__("Guest API Server Scripts"), [["name", "Script"], ["api_method", "Method"]], a.guest_server_api);
		html += t(__("Published Web Forms without login"), [["name", "Web Form"], ["doc_type", "DocType"], ["route", "Route"], ["allow_edit", "Edit"]], a.anonymous_webforms);
		this.sections.audit.html(html);
		this.render_files(files, a.public_files && a.public_files.unattached_public);
	}

	// ---------------------------------------------------------------- files
	render_files(rows, unattached) {
		const $s = this.sections.files;
		$s.html(
			`<h5>${__("Public files attached to business records")}</h5>
			<p class="text-muted">${__(
				"Anyone who knows or guesses a /files/ URL can download these without signing in. Making them private moves them to /private/files/, where Frappe checks permission on every download. Images are skipped unless you include them, because rich-text fields may embed their old URL. Every batch is logged and can be reverted."
			)}</p><p>${__("Unattached public files")}: <b>${esc(unattached)}</b></p>` +
				this.table(
					[
						["doctype", __("DocType")],
						["files", __("Public files")],
						["non_image", __("Non-image (sampled)")],
						["doctype", __("Action"), (v) => `<button class="btn btn-xs btn-default nh-dry" data-dt="${esc(v)}">${__("Preview")}</button> <button class="btn btn-xs btn-danger nh-apply" data-dt="${esc(v)}">${__("Make private")}</button>`],
					],
					rows
				) +
				`<p><button class="btn btn-xs btn-default nh-revert">${__("Revert a batch...")}</button></p><div class="nh-files-out"></div>`
		);
		const out = $s.find(".nh-files-out");
		$s.find(".nh-dry").on("click", (e) => {
			const dt = $(e.currentTarget).data("dt");
			frappe.call({ method: "neotec_hardening.api.files_make_private", type: "POST", args: { doctypes: JSON.stringify([dt]), dry_run: 1 } }).then((r) => {
				const m = r.message;
				out.html(`<p>${__("Preview for")} <b>${esc(dt)}</b>: ${esc(m.count)} ${__("files would change")}</p>` +
					this.table([["name", "File"], ["file_url", "URL"], ["attached_to_name", "Record"]], m.files));
			});
		});
		$s.find(".nh-apply").on("click", (e) => {
			const dt = $(e.currentTarget).data("dt");
			frappe.confirm(__("Make public non-image files on {0} private? This moves files on disk. You can revert the batch from its log.", [dt]), () => {
				frappe.call({ method: "neotec_hardening.api.files_make_private", type: "POST", args: { doctypes: JSON.stringify([dt]), dry_run: 0 }, freeze: true }).then((r) => {
					const m = r.message;
					out.html(`<p>${esc(m.count)} ${__("files made private")}. ${__("Log")}: <a href="/app/neotec-hardening-log/${esc(m.log)}">${esc(m.log)}</a>. ${__("Failed")}: ${esc((m.failed || []).length)}</p>`);
				});
			});
		});
		$s.find(".nh-revert").on("click", () => {
			frappe.prompt({ fieldname: "log", fieldtype: "Link", options: "Neotec Hardening Log", label: __("Log entry"), reqd: 1 }, (v) => {
				frappe.call({ method: "neotec_hardening.api.files_revert", type: "POST", args: { log_name: v.log }, freeze: true }).then((r) => {
					out.html(`<p>${esc(r.message.reverted)} ${__("files reverted to public")}. ${__("Failed")}: ${esc((r.message.failed || []).length)}</p>`);
				});
			}, __("Revert files batch"));
		});
	}

	// ---------------------------------------------------------------- sign-in activity
	load_login() {
		const $s = this.sections.login.html(`<h5>${__("Sign-in activity, last 24 hours")}</h5><p class="text-muted">${__("Loading...")}</p>`);
		frappe.call("neotec_hardening.api.login_summary", { hours: 24 }).then((r) => {
			const m = r.message || {};
			const ev = (m.by_event || []).map((e) => `${esc(e.event)}: <b>${esc(e.n)}</b>`).join(" &middot; ") || __("No events yet");
			const flag = (v) => (v ? `<span class="indicator-pill orange">${esc(v)}</span>` : "");
			$s.html(
				`<h5>${__("Sign-in activity, last 24 hours")}</h5>
				<p>${__("Guard mode")}: ${this.pill(m.mode === "Enforce" ? "PASS" : m.mode === "Monitor" ? "WARN" : "FAIL")} <b>${esc(m.mode)}</b>
				&middot; ${__("Geo")}: ${esc(m.geo_provider)} <span class="text-muted">${esc(m.geo_status || "")}</span></p>
				<p>${ev} &middot; <a href="/app/neotec-login-event">${__("All events")}</a></p>` +
					this.table(
						[["country", __("Country")], ["cc", __("Code")], ["ok", __("Success")], ["failed", __("Failed")], ["blocked", __("Blocked")]],
						m.by_country || []
					) +
					`<h6 style="margin-top:12px">${__("Latest 100 events")}</h6>` +
					this.table(
						[
							["event_time", __("Time")],
							["event", __("Event"), (v, row) => `<a href="/app/neotec-login-event/${esc(row.name)}">${esc(v)}</a>`],
							["user", __("User")],
							["ip", __("IP")],
							["country_code", __("Country")],
							["city", __("City")],
							["network_org", __("Network")],
							["browser", __("Browser"), (v, row) => `${esc(v)} / ${esc(row.os)} / ${esc(row.device_type)}`],
							["login_method", __("Method")],
							["two_factor", "2FA", (v) => (v ? "✓" : "")],
							["risk_flags", __("Flags"), flag],
							["reason", __("Reason")],
						],
						m.recent || []
					) +
					(m.geo_provider === "DB-IP Lite" ? `<p class="text-muted small">IP geolocation by <a href="https://db-ip.com" target="_blank">DB-IP</a> (CC BY 4.0)</p>` : "")
			);
		});
	}

	geo_test() {
		frappe.call("neotec_hardening.api.geo_test").then((r) => {
			const m = r.message || {};
			frappe.msgprint({
				title: __("Your IP as this site sees it"),
				message: `<p>${__("Chosen IP")}: <b>${esc(m.ip)}</b></p><pre>${esc(JSON.stringify(m.network_meta, null, 1))}</pre><pre>${esc(JSON.stringify(m.geo, null, 1))}</pre>
				<p class="text-muted">${__("If X-Forwarded-For shows a value you did not send first and your real IP last, the proxy appends: set Client IP Source to xff_last.")}</p>`,
				wide: true,
			});
		});
	}

	// ---------------------------------------------------------------- alerts
	load_alerts() {
		const $s = this.sections.alerts;
		frappe.call("neotec_hardening.api.alerts_list", { status: "Open" }).then((r) => {
			const sevColor = { Critical: "red", High: "red", Medium: "orange", Low: "gray" };
			$s.html(
				`<h5>${__("Open security alerts")} <a class="small" href="/app/neotec-security-alert">${__("all")}</a></h5>` +
					this.table(
						[
							["last_seen", __("Last seen")],
							["severity", __("Severity"), (v) => `<span class="indicator-pill ${sevColor[v] || "gray"}">${esc(v)}</span>`],
							["alert_type", __("Type")],
							["subject", __("Subject"), (v, row) => `<a href="/app/neotec-security-alert/${esc(row.name)}">${esc(v)}</a>`],
							["occurrences", "#"],
							["name", __("Action"), (v) => `<button class="btn btn-xs btn-default nh-ack" data-n="${esc(v)}">${__("Acknowledge")}</button> <button class="btn btn-xs btn-default nh-close" data-n="${esc(v)}">${__("Close")}</button>`],
						],
						r.message || []
					)
			);
			const set = (n, st) => frappe.call({ method: "neotec_hardening.api.alert_set_status", type: "POST", args: { name: n, status: st } }).then(() => this.load_alerts());
			$s.find(".nh-ack").on("click", (e) => set($(e.currentTarget).data("n"), "Acknowledged"));
			$s.find(".nh-close").on("click", (e) => set($(e.currentTarget).data("n"), "Closed"));
		});
	}

	// ---------------------------------------------------------------- bans
	load_bans() {
		const $s = this.sections.bans;
		frappe.call("neotec_hardening.api.bans_list").then((r) => {
			$s.html(
				`<h5>${__("IP bans")} <button class="btn btn-xs btn-default nh-ban-add" style="margin-left:8px">${__("Ban an IP / range")}</button></h5>
				<p class="text-muted small">${__("Bans apply only in Enforce mode. They stop sign-in and guest requests; signed-in sessions are untouched unless Settings say otherwise.")}</p>` +
					this.table(
						[
							["ip_or_cidr", __("IP / range")],
							["source", __("Source")],
							["reason", __("Reason")],
							["expires_on", __("Expires")],
							["hits", __("Hits")],
							["name", __("Action"), (v) => `<button class="btn btn-xs btn-default nh-lift" data-n="${esc(v)}">${__("Lift")}</button>`],
						],
						r.message || []
					)
			);
			$s.find(".nh-lift").on("click", (e) =>
				frappe.call({ method: "neotec_hardening.api.ban_lift", type: "POST", args: { name: $(e.currentTarget).data("n") } }).then(() => this.load_bans())
			);
			$s.find(".nh-ban-add").on("click", () =>
				frappe.prompt(
					[
						{ fieldname: "ip_or_cidr", fieldtype: "Data", label: __("IP or CIDR"), reqd: 1 },
						{ fieldname: "hours", fieldtype: "Int", label: __("Hours (0 = permanent)"), default: 24 },
						{ fieldname: "reason", fieldtype: "Small Text", label: __("Reason") },
					],
					(v) => frappe.call({ method: "neotec_hardening.api.ban_add", type: "POST", args: v }).then(() => this.load_bans()),
					__("Ban IP")
				)
			);
		});
	}

	// ---------------------------------------------------------------- code scan
	start_codescan() {
		frappe.call({ method: "neotec_hardening.api.start_codescan", type: "POST" }).then(() => {
			frappe.show_alert({ message: __("Code scan queued"), indicator: "blue" });
			setTimeout(() => this.load_codescan(), 15000);
		});
	}

	load_codescan() {
		frappe.call("neotec_hardening.api.get_codescan").then((r) => {
			const m = r.message;
			if (!m) {
				this.sections.codescan.html(`<h5>${__("Custom app code scan")}</h5><p class="text-muted">${__("No scan yet. More > Run code scan.")}</p>`);
				return;
			}
			const sum = Object.entries(m.summary || {}).map(([k, v]) => `${esc(k)}: <b>${esc(v)}</b>`).join(" &middot; ");
			this.sections.codescan.html(
				`<h5>${__("Custom app code scan")} <small class="text-muted">${esc(m.generated)}</small></h5>
				<p>${__("Apps")}: ${esc((m.apps || []).join(", "))} &middot; ${sum}</p>
				<p class="text-muted small">${__("Each hit is a prompt for review, not a confirmed vulnerability.")}</p>` +
					this.table(
						[["severity", __("Severity")], ["rule", __("Rule")], ["app", __("App")], ["file", __("File"), (v, row) => `${esc(v)}:${esc(row.line)}`], ["message", __("Message")], ["snippet", __("Code")]],
						(m.findings || []).slice(0, 300)
					)
			);
		});
	}

	// ---------------------------------------------------------------- evidence
	make_evidence() {
		frappe.prompt({ fieldname: "period", fieldtype: "Data", label: __("Period (YYYY-MM)"), default: frappe.datetime.add_months(frappe.datetime.get_today(), -1).slice(0, 7), reqd: 1 }, (v) =>
			frappe.call({ method: "neotec_hardening.api.evidence_generate", type: "POST", args: v, freeze: true, freeze_message: __("Building PDF...") }).then((r) => {
				frappe.show_alert({ message: __("Evidence pack ready"), indicator: "green" });
				this.load_evidence();
				if (r.message && r.message.file_url) window.open(r.message.file_url);
			}),
			__("Evidence pack")
		);
	}

	load_evidence() {
		frappe.call("neotec_hardening.api.evidence_list").then((r) => {
			this.sections.evidence.html(
				`<h5>${__("Evidence packs")}</h5>` +
					this.table([["period", __("Period")], ["generated_on", __("Generated")], ["file", __("PDF"), (v) => (v ? `<a href="${esc(v)}" target="_blank">${__("Download")}</a>` : "")]], r.message || [])
			);
		});
	}

	// ---------------------------------------------------------------- fleet
	load_fleet() {
		frappe.call("neotec_hardening.api.fleet_list").then((r) => {
			const rows = r.message || [];
			if (!rows.length) {
				this.sections.fleet.html(`<h5>${__("Fleet")}</h5><p class="text-muted">${__("Not a controller, or no tenants yet. Set Fleet Role = Controller and add Neotec Fleet Tenant records.")}</p>`);
				return;
			}
			this.sections.fleet.html(
				`<h5>${__("Fleet")} <a class="small" href="/app/neotec-fleet-tenant">${__("manage tenants")}</a></h5>` +
					this.table(
						[
							["tenant_name", __("Tenant"), (v, row) => `<a href="/app/neotec-fleet-tenant/${encodeURIComponent(row.name)}">${esc(v)}</a>`],
							["pull_status", __("Pull"), (v) => this.pill(v === "OK" ? "PASS" : v ? "FAIL" : "INFO")],
							["fail_count", "FAIL"],
							["warn_count", "WARN"],
							["pass_count", "PASS"],
							["logins_24h", __("Sign-ins 24h")],
							["failed_logins_24h", __("Failed 24h")],
							["blocked_24h", __("Blocked 24h")],
							["high_alerts", __("High alerts")],
							["active_bans", __("Bans")],
							["app_version", __("App")],
							["frappe_version", "Frappe"],
							["last_pull", __("Last pull")],
							["last_error", __("Error")],
						],
						rows
					)
			);
		});
	}

	pull_fleet() {
		frappe.call({ method: "neotec_hardening.api.fleet_pull_now", type: "POST", freeze: true }).then(() => this.load_fleet());
	}
}
