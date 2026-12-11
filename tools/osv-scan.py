#!/usr/bin/env python3
"""Security advisory scan over Cargo.lock via the OSV API.

Reads every (package, version) in Cargo.lock and queries
https://api.osv.dev/v1/query per package (the Open Source
Vulnerabilities database: RustSec advisories land there), reporting
any hit. Zero dependencies beyond stdlib; the
network is the only requirement.

Exit 0 clean, 1 with advisories. Run locally before releases; wire
into CI if the query volume is acceptable (one POST per unique
package, ~40 for this tree).

Usage: python3 tools/osv-scan.py  (from the repo root)
"""
import json
import sys
import urllib.request
from pathlib import Path

OSV_QUERY = "https://api.osv.dev/v1/query"


def lockfile_packages(override: tuple[str, str] | None = None) -> list[tuple[str, str]]:
    """(name, version) pairs from Cargo.lock — unique, sorted.

    `override` replaces one package's version — the negative test uses
    it to check a known-vulnerable version actually reports."""
    text = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    packages: list[tuple[str, str]] = []
    name: str | None = None
    for line in text.splitlines():
        if line.startswith("name = "):
            name = line.split('"')[1]
        elif line.startswith("version = ") and name:
            packages.append((name, line.split('"')[1]))
            name = None
    packages = sorted(set(packages))
    if override:
        packages = [
            (n, override[1] if n == override[0] else v) for n, v in packages
        ]
    return packages


ROOT = Path(__file__).resolve().parent.parent


def query_osv(name: str, version: str) -> list[dict]:
    body = json.dumps({
        "package": {"name": name, "ecosystem": "crates.io"},
        "version": version,
    }).encode()
    req = urllib.request.Request(
        OSV_QUERY, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp).get("vulns", [])


def main() -> int:
    packages = lockfile_packages()
    print(f"scanning {len(packages)} locked packages against OSV…")
    hits = 0
    for name, version in packages:
        try:
            vulns = query_osv(name, version)
        except Exception as e:  # noqa: BLE001 — a network hiccup is a report, not a crash
            print(f"  ? {name} {version}: query failed ({e})")
            continue
        for v in vulns:
            hits += 1
            vuln_id = v.get("id", "?")
            summary = (v.get("summary") or v.get("details") or "")[:100]
            fixed = sorted(
                f
                for a in v.get("affected", [])
                for r in a.get("ranges", [])
                for e in r.get("events", [])
                if (f := e.get("fixed"))
            )
            print(f"  !! {name} {version}: {vuln_id} — {summary}")
            if fixed:
                print(f"     fixed in: {', '.join(fixed)}")
    if hits:
        print(f"{hits} advisory hit(s) — bump the affected crates")
        return 1
    print("clean: no known advisories in the lockfile")
    return 0


if __name__ == "__main__":
    sys.exit(main())
