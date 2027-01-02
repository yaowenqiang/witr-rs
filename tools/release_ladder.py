#!/usr/bin/env python3
"""The release ladder — the retry procedure as a tool.

The re-tag trap (see docs/OPERATIONS.md) happened because the manual
procedure recreated tags at HEAD. This script derives each version's
correct commit from the git history itself: the newest commit whose
Cargo.toml declares that version. Then, for the first unreleased tag in
the ladder (fewer than six assets), it re-pushes the corrected tag to
retrigger the release workflow.

Usage: python3 tools/release_ladder.py v1.4.3 v1.3.60 v1.3.59 ...
       (the ladder, newest first; --json for machine output)
Exit 0 = nothing to do or a re-push was issued; 1 = the ladder is done
(all six assets) — the caller verifies with tools/release_check.py.
"""
import argparse
import json
import subprocess
import sys
import urllib.request

API = "https://api.github.com/repos/yaowenqiang/witr-rs"


def sh(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"FAILED: {' '.join(cmd)}\n{r.stderr.strip()}")
    return r.stdout.strip()


def commit_for_version(version: str) -> str | None:
    """The newest commit whose Cargo.toml declares this version — derived,
    never hand-mapped."""
    out = sh(["git", "log", "--format=%H", "-S", f'version = "{version}"', "--", "Cargo.toml"])
    commits = out.splitlines()
    for c in commits:
        body = sh(["git", "show", f"{c}:Cargo.toml"])
        for line in body.splitlines():
            if line.strip().startswith(f'version = "{version}"'):
                return c
    return None


def assets_for(tag: str) -> int | None:
    try:
        raw = urllib.request.urlopen(f"{API}/releases/tags/{tag}", timeout=30).read()
        doc = json.loads(raw)
        return len(doc.get("assets", []))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def latest_run_for(tag: str) -> tuple[str, str]:
    raw = urllib.request.urlopen(f"{API}/actions/runs?per_page=10", timeout=30).read()
    for r in json.loads(raw)["workflow_runs"]:
        if r["head_branch"] == tag:
            return r["status"], r["conclusion"] or ""
    return "none", ""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tags", nargs="+", help="the ladder, newest first")
    ap.add_argument("--json", action="store_true", help="machine output")
    args = ap.parse_args()

    for tag in args.tags:
        n = assets_for(tag)
        if n is None or n < 6:
            status, conclusion = latest_run_for(tag)
            if status in ("in_progress", "queued"):
                print(f"wait  {tag}: workflow {status}")
                sys.exit(0)
            if conclusion == "success" and n is not None and n >= 6:
                continue
            sha = commit_for_version(tag.lstrip("v"))
            if sha is None:
                sys.exit(f"FAILED: no commit declares version {tag.lstrip('v')}")
            local = sh(["git", "rev-parse", f"{tag}^{{commit}}"]) if tag in sh(
                ["git", "tag", "--list"]
            ) else ""
            if local == sha:
                # the local tag is already right — a plain re-push
                sh(["git", "push", "origin", f":refs/tags/{tag}"])
                sh(["git", "push", "origin", tag])
            else:
                sh(["git", "tag", "-f", tag, sha])
                sh(["git", "push", "origin", f":refs/tags/{tag}"])
                sh(["git", "push", "-f", "origin", tag])
            print(f"repush  {tag} at {sha[:8]} (had {local[:8] or 'no local tag'}; assets={n})")
            sys.exit(0)
        if args.json:
            print(json.dumps({"tag": tag, "assets": n}))
        print(f"done   {tag}: {n} assets")
    print("LADDER COMPLETE")
    sys.exit(1)


if __name__ == "__main__":
    main()
