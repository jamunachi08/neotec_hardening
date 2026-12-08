"""Client IP resolution and IP geolocation for login logging and location rules.

Providers (Neotec Security Settings > Geo provider)
    DB-IP Lite      free City + ASN databases, downloaded monthly, no key.
                    Licence CC BY 4.0: show "IP geolocation by DB-IP" (the Desk
                    page and evidence pack do).
    MaxMind GeoLite2  needs a free MaxMind licence key.
    MMDB File       any GeoIP2-format .mmdb you upload (City / ASN paths).
    ipinfo          ipinfo.io API with a token; results cached 7 days per IP.
    None            no lookup; IP and network metadata are still logged.

Databases are stored once per bench (sites/neotec_geo) so every tenant on the
bench shares them; the first tenant to need an update downloads it.

Which client IP to trust (Settings > Client IP source)
    frappe      Frappe's own value: first X-Forwarded-For entry (default)
    xff_last    last X-Forwarded-For entry (use if the proxy APPENDS)
    x_real_ip   X-Real-IP header
    remote_addr TCP peer (the proxy itself on Frappe Cloud; diagnostics only)
Every login event stores the raw chain so you can see which is right.
"""

import gzip
import ipaddress
import json
import math
import os
import shutil
import tarfile
import tempfile
import time

import frappe
from frappe.utils import cint, now_datetime

GEO_CACHE_TTL = 7 * 86400
_READERS = {}

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
MAXMIND_URL = (
	"https://download.maxmind.com/app/geoip_download?edition_id={edition}&license_key={key}&suffix=tar.gz"
)

# ---------------------------------------------------------------------------
# Client IP
# ---------------------------------------------------------------------------


def _header(name):
	try:
		return frappe.get_request_header(name) or ""
	except Exception:
		return ""


def network_meta() -> dict:
	req = getattr(frappe.local, "request", None)
	return {
		"x_forwarded_for": _header("X-Forwarded-For")[:300],
		"x_real_ip": _header("X-Real-IP")[:64],
		"remote_addr": (getattr(req, "remote_addr", "") or "")[:64],
		"frappe_ip": (getattr(frappe.local, "request_ip", "") or "")[:64],
	}


def pick_ip(meta: dict, source: str) -> str:
	"""Pure: choose the client IP from network metadata."""
	chain = [p.strip() for p in (meta.get("x_forwarded_for") or "").split(",") if p.strip()]
	if source == "xff_last" and chain:
		return chain[-1]
	if source == "xff_first" and chain:
		return chain[0]
	if source == "x_real_ip" and meta.get("x_real_ip"):
		return meta["x_real_ip"]
	if source == "remote_addr" and meta.get("remote_addr"):
		return meta["remote_addr"]
	return meta.get("frappe_ip") or (chain[0] if chain else "") or meta.get("remote_addr") or ""


def resolve_ip(meta: dict, source: str):
	"""Pure: (ip, fallback_used). Never returns junk.

	If the configured source holds something that is not an IP address (for
	example a forged X-Forwarded-For value), fall back to X-Real-IP, then the
	forwarded chain from the proxy side (right to left), then the TCP peer.
	A junk header therefore cannot produce an empty IP that skips bans.
	"""
	first = pick_ip(meta, source)
	if is_valid_ip(first):
		return first, False
	chain = [p.strip() for p in (meta.get("x_forwarded_for") or "").split(",") if p.strip()]
	for candidate in [meta.get("x_real_ip"), *reversed(chain), meta.get("remote_addr")]:
		if candidate and is_valid_ip(candidate):
			return candidate, True
	return "", True


def client_ip(source: str | None = None) -> str:
	if source is None:
		from neotec_hardening.settings import get_settings

		source = get_settings().client_ip_source or "frappe"
	return resolve_ip(network_meta(), source)[0]


def is_valid_ip(ip) -> bool:
	try:
		ipaddress.ip_address(ip)
		return True
	except (ValueError, TypeError):
		return False


def is_public(ip) -> bool:
	try:
		a = ipaddress.ip_address(ip)
	except (ValueError, TypeError):
		return False
	return not (
		a.is_private
		or a.is_loopback
		or a.is_link_local
		or a.is_reserved
		or a.is_multicast
		or a.is_unspecified
	)


def ip_in_any(ip, networks) -> bool:
	try:
		a = ipaddress.ip_address(ip)
	except (ValueError, TypeError):
		return False
	for n in networks or ():
		try:
			if a in ipaddress.ip_network(str(n).strip(), strict=False):
				return True
		except ValueError:
			continue
	return False


def haversine_km(lat1, lon1, lat2, lon2) -> float:
	r = 6371.0
	p1, p2 = math.radians(lat1), math.radians(lat2)
	dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
	a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
	return 2 * r * math.asin(math.sqrt(a))


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------

EMPTY = {
	"country_code": "",
	"country": "",
	"region": "",
	"city": "",
	"latitude": None,
	"longitude": None,
	"asn": "",
	"network_org": "",
	"geo_provider": "",
}


def geo_dir() -> str:
	configured = frappe.conf.get("neotec_geo_dir")
	candidates = [configured] if configured else []
	try:
		candidates.append(os.path.join(frappe.utils.get_bench_path(), "sites", "neotec_geo"))
	except Exception:
		pass
	candidates.append(frappe.get_site_path("private", "neotec_geo"))
	for path in candidates:
		try:
			os.makedirs(path, exist_ok=True)
			if os.access(path, os.W_OK):
				return path
		except OSError:
			continue
	return candidates[-1]


def _paths(settings):
	provider = settings.geo_provider or "DB-IP Lite"
	d = geo_dir()
	if provider == "DB-IP Lite":
		return os.path.join(d, "dbip-city-lite.mmdb"), os.path.join(d, "dbip-asn-lite.mmdb")
	if provider == "MaxMind GeoLite2":
		return os.path.join(d, "GeoLite2-City.mmdb"), os.path.join(d, "GeoLite2-ASN.mmdb")
	if provider == "MMDB File":
		return settings.mmdb_city_path or "", settings.mmdb_asn_path or ""
	return "", ""


def _reader(path):
	if not path or not os.path.exists(path):
		return None
	mtime = os.path.getmtime(path)
	cached = _READERS.get(path)
	if cached and cached[0] == mtime:
		return cached[1]
	import maxminddb

	reader = maxminddb.open_database(path)
	_READERS[path] = (mtime, reader)
	return reader


def _name(node):
	if not node:
		return ""
	names = node.get("names") or {}
	return names.get("en") or next(iter(names.values()), "")


def parse_mmdb(city_rec, asn_rec) -> dict:
	"""Pure: GeoIP2-format records -> flat dict."""
	out = dict(EMPTY)
	if city_rec:
		country = city_rec.get("country") or city_rec.get("registered_country") or {}
		out["country_code"] = (country.get("iso_code") or "").upper()
		out["country"] = _name(country)
		subs = city_rec.get("subdivisions") or []
		out["region"] = _name(subs[0]) if subs else ""
		out["city"] = _name(city_rec.get("city"))
		loc = city_rec.get("location") or {}
		out["latitude"], out["longitude"] = loc.get("latitude"), loc.get("longitude")
	if asn_rec:
		num = asn_rec.get("autonomous_system_number")
		out["asn"] = f"AS{num}" if num else ""
		out["network_org"] = asn_rec.get("autonomous_system_organization") or ""
	return out


def parse_ipinfo(data: dict) -> dict:
	out = dict(EMPTY)
	out["country_code"] = (data.get("country") or "").upper()
	out["country"] = out["country_code"]
	out["region"] = data.get("region") or ""
	out["city"] = data.get("city") or ""
	if loc := data.get("loc"):
		try:
			lat, lon = loc.split(",")
			out["latitude"], out["longitude"] = float(lat), float(lon)
		except ValueError:
			pass
	org = data.get("org") or ""
	if org.startswith("AS"):
		out["asn"], _sp, out["network_org"] = org.partition(" ")
	else:
		out["network_org"] = org
	return out


def lookup(ip: str) -> dict:
	from neotec_hardening.guard import _cache
	from neotec_hardening.settings import get_settings

	if not is_valid_ip(ip):
		return dict(EMPTY)
	if not is_public(ip):
		return dict(EMPTY, country="Private network", geo_provider="private")

	settings = get_settings()
	provider = settings.geo_provider or "DB-IP Lite"
	if provider == "None":
		return dict(EMPTY, geo_provider="none")

	key = f"neotec_geo|{provider}|{ip}"
	cache = _cache()
	try:
		hit = cache.get_value(key)
		if hit:
			return hit
	except Exception:
		pass

	result = dict(EMPTY, geo_provider=provider)
	found = False
	try:
		if provider == "ipinfo":
			token = settings.get_password("ipinfo_token", raise_exception=False)
			if token:
				import requests

				r = requests.get(f"https://ipinfo.io/{ip}/json", params={"token": token}, timeout=2)
				if r.ok:
					result = dict(parse_ipinfo(r.json()), geo_provider=provider)
					found = True
		else:
			city_path, asn_path = _paths(settings)
			city, asn = _reader(city_path), _reader(asn_path)
			if city or asn:
				result = dict(
					parse_mmdb(city.get(ip) if city else None, asn.get(ip) if asn else None),
					geo_provider=provider,
				)
				found = True
	except Exception:
		frappe.logger("neotec_hardening").warning("geo lookup failed", exc_info=True)

	try:
		# A miss caused by a missing database or a failed API call is cached for
		# 10 minutes only, so the first download fixes lookups promptly.
		cache.set_value(key, result, expires_in_sec=GEO_CACHE_TTL if found else 600)
	except Exception:
		pass
	return result


# ---------------------------------------------------------------------------
# Database download / refresh (weekly job; downloads only when stale)
# ---------------------------------------------------------------------------


def _months_back(n=2):
	now = now_datetime()
	y, m = now.year, now.month
	out = []
	for _ in range(n):
		out.append(f"{y:04d}-{m:02d}")
		m -= 1
		if m == 0:
			y, m = y - 1, 12
	return out


def _fresh(path, days=25) -> bool:
	return os.path.exists(path) and (time.time() - os.path.getmtime(path)) < days * 86400


def _download(url, dest_tmp):
	import requests

	with requests.get(url, stream=True, timeout=120) as r:
		if r.status_code != 200:
			return False
		with open(dest_tmp, "wb") as f:
			for chunk in r.iter_content(1 << 20):
				f.write(chunk)
	return True


def _install_gz(url, target) -> bool:
	d = os.path.dirname(target)
	with tempfile.TemporaryDirectory(dir=d) as tmp:
		gz = os.path.join(tmp, "db.gz")
		if not _download(url, gz):
			return False
		raw = os.path.join(tmp, "db.mmdb")
		with gzip.open(gz, "rb") as src, open(raw, "wb") as dst:
			shutil.copyfileobj(src, dst)
		_validate_mmdb(raw)
		os.replace(raw, target)
	return True


def _install_maxmind(edition, key, target) -> bool:
	d = os.path.dirname(target)
	with tempfile.TemporaryDirectory(dir=d) as tmp:
		tgz = os.path.join(tmp, "db.tar.gz")
		if not _download(MAXMIND_URL.format(edition=edition, key=key), tgz):
			return False
		raw = os.path.join(tmp, "db.mmdb")
		with tarfile.open(tgz, "r:gz") as tar:
			member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith(".mmdb")), None)
			if not member:
				return False
			# Read the member's bytes only; never extract paths from the archive.
			with tar.extractfile(member) as src, open(raw, "wb") as dst:
				shutil.copyfileobj(src, dst)
		_validate_mmdb(raw)
		os.replace(raw, target)
	return True


def _validate_mmdb(path):
	import maxminddb

	with maxminddb.open_database(path) as r:
		r.get("8.8.8.8")


def ensure_db(force=False):
	"""Weekly job: refresh the shared database if older than 25 days."""
	from neotec_hardening.settings import get_settings

	settings = get_settings()
	provider = settings.geo_provider or "DB-IP Lite"
	if provider not in ("DB-IP Lite", "MaxMind GeoLite2"):
		return _status(f"{provider}: nothing to download")
	city_path, asn_path = _paths(settings)
	lock = os.path.join(os.path.dirname(city_path), ".download.lock")
	if not cint(force) and _fresh(city_path) and _fresh(asn_path):
		return _status(f"{provider}: up to date")
	if os.path.exists(lock) and time.time() - os.path.getmtime(lock) < 3600:
		return _status(f"{provider}: another site on this bench is downloading")
	try:
		with open(lock, "w") as f:
			f.write(frappe.local.site or "")
		done = []
		if provider == "DB-IP Lite":
			for kind, target in (("city", city_path), ("asn", asn_path)):
				for ym in _months_back():
					if _install_gz(DBIP_URL.format(kind=kind, ym=ym), target):
						done.append(f"{kind} {ym}")
						break
		else:
			key = settings.get_password("maxmind_license_key", raise_exception=False)
			if not key:
				return _status("MaxMind: licence key missing")
			for edition, target in (("GeoLite2-City", city_path), ("GeoLite2-ASN", asn_path)):
				if _install_maxmind(edition, key, target):
					done.append(edition)
		_READERS.clear()
		return _status(f"{provider}: updated {', '.join(done) or 'nothing (download failed)'}")
	except Exception as e:
		frappe.log_error(title="neotec_hardening: geo database update failed")
		return _status(f"{provider}: update failed ({type(e).__name__})")
	finally:
		try:
			os.remove(lock)
		except OSError:
			pass


def _status(text):
	stamp = f"{now_datetime():%Y-%m-%d %H:%M} {text} [{geo_dir()}]"
	try:
		frappe.db.set_single_value("Neotec Security Settings", "geo_db_status", stamp)
		frappe.db.commit()
	except Exception:
		pass
	return stamp


def describe(ip: str) -> str:
	g = lookup(ip)
	return json.dumps(g, default=str)
