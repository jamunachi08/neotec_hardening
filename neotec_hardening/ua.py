"""Small, dependency-free User-Agent parser for login metadata.

Good enough to tell browser family/version, OS family/version and device type
for security logging and "new device" detection. Not a full UA database.
"""

import re

_BOTS = re.compile(
	r"bot|crawl|spider|slurp|curl|wget|python-requests|httpx|aiohttp|okhttp|go-http|java/|libwww|postman|insomnia|scrapy|headless",
	re.I,
)

_BROWSERS = (
	("Edge", re.compile(r"Edg(?:e|A|iOS)?/([\d.]+)")),
	("Opera", re.compile(r"(?:OPR|Opera)/([\d.]+)")),
	("Samsung Internet", re.compile(r"SamsungBrowser/([\d.]+)")),
	("Firefox", re.compile(r"(?:Firefox|FxiOS)/([\d.]+)")),
	("Chrome", re.compile(r"(?:Chrome|CriOS)/([\d.]+)")),
	("Safari", re.compile(r"Version/([\d.]+).*Safari/")),
	("Internet Explorer", re.compile(r"(?:MSIE |Trident/.*rv:)([\d.]+)")),
)

_WINDOWS = {"10.0": "10/11", "6.3": "8.1", "6.2": "8", "6.1": "7"}


def _os(ua: str):
	if m := re.search(r"Windows NT ([\d.]+)", ua):
		return "Windows", _WINDOWS.get(m.group(1), m.group(1))
	if m := re.search(r"iPad.*? OS ([\d_]+)", ua):
		return "iPadOS", m.group(1).replace("_", ".")
	if m := re.search(r"(?:iPhone|CPU) OS ([\d_]+)", ua):
		return "iOS", m.group(1).replace("_", ".")
	if m := re.search(r"Android ([\d.]+)", ua):
		return "Android", m.group(1)
	if m := re.search(r"Mac OS X ([\d_.]+)", ua):
		return "macOS", m.group(1).replace("_", ".")
	if "CrOS" in ua:
		return "ChromeOS", ""
	if "Linux" in ua:
		return "Linux", ""
	return "Other", ""


def parse(ua: str | None) -> dict:
	ua = (ua or "").strip()
	out = {
		"browser": "Unknown",
		"browser_version": "",
		"os": "Unknown",
		"os_version": "",
		"device_type": "Unknown",
	}
	if not ua:
		return out
	if _BOTS.search(ua):
		out.update(browser="Script/Bot", device_type="Bot")
		name = ua.split("/")[0].split(" ")[0][:40]
		out["browser_version"] = name
		out["os"], out["os_version"] = _os(ua)
		return out
	for name, rx in _BROWSERS:
		if m := rx.search(ua):
			out["browser"], out["browser_version"] = name, m.group(1).split(".")[0]
			break
	out["os"], out["os_version"] = _os(ua)
	if "iPad" in ua or ("Android" in ua and "Mobile" not in ua) or "Tablet" in ua:
		out["device_type"] = "Tablet"
	elif "Mobi" in ua or "iPhone" in ua:
		out["device_type"] = "Mobile"
	else:
		out["device_type"] = "Desktop"
	return out


def device_key(parsed: dict) -> str:
	"""Coarse fingerprint used for "new device" detection (no versions)."""
	return f"{parsed.get('browser')}|{parsed.get('os')}|{parsed.get('device_type')}"
