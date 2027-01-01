#!/usr/bin/env python3
"""Release verification — the runbook's "trust the artifacts, not the runs"
section as a tool.

For a released tag this checks, from the public artifacts alone:
  1. six assets exist (sha256sums.txt, two darwin tarballs, two musl
     tarballs, the msvc zip)
  2. every asset's sha256 matches sha256sums.txt
  3. the linux-musl binary runs and prints the tag's version (--version)
     — the re-tag-trap lesson: a release can carry six green assets and
     still be the wrong build

Usage: python3 tools/release_check.py v1.3.78   (tag with the leading v)
Exit 0 verified, 1 with findings. Needs: curl, tar, sha256sum; runs the
linux binary, so skip check 3 elsewhere (pass --no-run).
"""
import argparse
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED = [
    "witr-rs-aarch64-apple-darwin.tar.gz",
    "witr-rs-aarch64-unknown-linux-musl.tar.gz",
    "witr-rs-x86_64-apple-darwin.tar.gz",
    "witr-rs-x86_64-pc-windows-msvc.zip",
    "witr-rs-x86_64-unknown-linux-musl.tar.gz",
]


def sh(cmd: list[str], cwd=None) -> str:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"FAILED: {' '.join(cmd)}\n{r.stderr.strip()}")
    return r.stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tag", help="the release tag, leading v included")
    ap.add_argument("--no-run", action="store_true",
                    help="skip running the linux binary (non-linux host)")
    args = ap.parse_args()
    tag = args.tag if args.tag.startswith("v") else f"v{args.tag}"
    want_version = tag.lstrip("v")

    base = f"https://github.com/yaowenqiang/witr-rs/releases/download/{tag}"
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        # 1) the six assets, by name
        sums = sh(["curl", "-sSL", f"{base}/sha256sums.txt"]).splitlines()
        listed = [line.split()[1] for line in sums if line.strip()]
        missing = [n for n in EXPECTED if n not in listed]
        extra = [n for n in listed if n not in EXPECTED]
        if missing:
            sys.exit(f"FAILED: sha256sums.txt is missing {missing}")
        if extra:
            sys.exit(f"FAILED: sha256sums.txt lists unexpected {extra}")
        print(f"ok  {tag}: five payloads + sums listed")

        # 2) every asset's sha256 agrees with the sums file
        expect = {line.split()[1]: line.split()[0] for line in sums if line.strip()}
        for name in listed:
            if name == "sha256sums.txt":
                continue
            sh(["curl", "-sSL", "-o", str(d / name), f"{base}/{name}"])
            got = hashlib.sha256((d / name).read_bytes()).hexdigest()
            if got != expect[name]:
                sys.exit(f"FAILED: {name} sha256 {got} != {expect[name]}")
            print(f"ok  {name}: sha256 verified")

        # 3) the linux binary runs and says the tag's version — the
        # wrong-build class the re-tag trap produced
        if args.no_run:
            print("skip  --version check (--no-run)")
            return
        tar = d / "witr-rs-x86_64-unknown-linux-musl.tar.gz"
        sh(["tar", "xzf", str(tar)], cwd=td)
        binpath = d / "witr-rs-x86_64-unknown-linux-musl" / "witr-rs"
        got = sh([str(binpath), "--version"])
        if got != f"witr-rs {want_version}":
            sys.exit(f"FAILED: --version says {got!r}, tag wants {want_version!r}")
        print(f"ok  --version: {got}")

    print(f"VERIFIED {tag}")


if __name__ == "__main__":
    main()
