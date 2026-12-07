#!/usr/bin/env python3
"""Pre-release security scan for a Frappe app. No Frappe needed.

python3 scan_app.py ../apps/alphax_pos_suite                 # report
python3 scan_app.py ../apps/alphax_pos_suite --fail-on High  # CI gate (exit 1)
python3 scan_app.py ../apps/x --json > scan.json
"""

import argparse
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("codescan", HERE / "neotec_hardening" / "codescan.py")
codescan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(codescan)


def main():
	ap = argparse.ArgumentParser()
	ap.add_argument("paths", nargs="+")
	ap.add_argument("--fail-on", choices=["Low", "Medium", "High"], default=None)
	ap.add_argument("--json", action="store_true")
	args = ap.parse_args()
	findings = []
	for p in args.paths:
		findings += codescan.scan_path(p)
	if args.json:
		print(json.dumps({"summary": codescan.summarise(findings), "findings": findings}, indent=1))
	else:
		for f in findings:
			print(f"{f['severity']:<6} {f['rule']}  {f['app']}/{f['file']}:{f['line']}  {f['message']}")
			if f["snippet"]:
				print(f"        {f['snippet']}")
		print(f"\n{codescan.summarise(findings)}")
	if args.fail_on:
		rank = codescan.SEVERITY_RANK[args.fail_on]
		if any(codescan.SEVERITY_RANK.get(f["severity"], 0) >= rank for f in findings):
			sys.exit(1)


if __name__ == "__main__":
	main()
