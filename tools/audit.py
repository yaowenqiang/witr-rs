#!/usr/bin/env python3
"""Vocabulary and documentation drift audit.

Four checks that grep can express better than a human can remember:
  1. dead flags — every Cli field must be used outside cli.rs
  2. config vocabulary four ways — Config fields, set_alert arms,
     apply_config folds and the --config-template menu must agree
  3. sentinel reach — every --alert-* flag must appear in both the TUI
     and the headless watch paths
  4. template keys parse — the starter menu's keys must all exist in
     the Config struct

Exit 0 clean, 1 with findings; CI runs this after clippy so the
vocabulary cannot drift between a new sentinel and its paperwork.

Usage: python3 tools/audit.py  (from the repo root)
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = (ROOT / "src" / "cli.rs").read_text(encoding="utf-8")
BODY = "".join(
    (ROOT / "src" / name).read_text(encoding="utf-8")
    for name in [
        "main.rs",
        "tui.rs",
        "history.rs",
        "serve.rs",
        "render.rs",
        "platform/mod.rs",
        "doctor.rs",
    ]
)
CONFIG = (ROOT / "src" / "config.rs").read_text(encoding="utf-8")

findings = []

FIELD_RE = re.compile(r"\n    pub ([a-z_0-9]+):")
ALERT_FIELD_RE = re.compile(r"\n    pub (alert_[a-z_0-9]+):")
ARM_RE = re.compile(r'"(alert_[a-z_0-9]+)" =>')
FOLD_RE = re.compile(r"cfg\.(alert_[a-z_0-9]+)")
TMPL_KEY_RE = re.compile(r'key\(&mut out, "(alert_[a-z_0-9]+)"')
FLAG_RE = re.compile(r'long = "(alert-[a-z-]+)"')


def audit_dead_flags():
    fields = sorted(set(FIELD_RE.findall(CLI)))
    for f in fields:
        uses = len(re.findall(rf"\b{f}\b", BODY))
        cli_uses = len(re.findall(rf"\b{f}\b", CLI))
        if uses == 0 and cli_uses <= 2:
            findings.append(f"dead flag: cli.{f} is never used outside cli.rs")


def audit_config_vocabulary():
    fields = set(ALERT_FIELD_RE.findall(CONFIG))
    arms = set(ARM_RE.findall(CONFIG))
    folds = set(FOLD_RE.findall(CLI))
    tmpl_src = re.search(
        r"pub fn template\(\) -> String \{(.*?)\n\}", CONFIG, re.S
    ).group(1)
    tmpl = set(TMPL_KEY_RE.findall(tmpl_src))
    for label, missing in [
        ("Config fields with no set_alert arm", fields - arms),
        ("set_alert arms with no Config field", arms - fields),
        ("parsed keys never folded in apply_config", arms - folds),
        ("folded keys that parse nowhere", folds - arms),
        ("Config fields missing from the template", fields - tmpl),
        ("template keys that parse nowhere", tmpl - arms),
    ]:
        for k in sorted(missing):
            findings.append(f"config vocabulary: {k} — {label}")


def audit_sentinel_reach():
    flags = sorted(set(FLAG_RE.findall(CLI)))
    tui = (ROOT / "src" / "tui.rs").read_text(encoding="utf-8")
    mainrs = (ROOT / "src" / "main.rs").read_text(encoding="utf-8")
    for f in flags:
        field = f.replace("-", "_")
        for where, text in [("tui.rs", tui), ("main.rs", mainrs)]:
            if field not in text:
                findings.append(
                    f"sentinel reach: --{f} ({field}) never appears in {where} — "
                    "the help's TUI/--watch promise may be unbacked"
                )


def main():
    audit_dead_flags()
    audit_config_vocabulary()
    audit_sentinel_reach()
    if findings:
        print(f"{len(findings)} drift finding(s):")
        for f in findings:
            print(f"  - {f}")
        return 1
    print("audit clean: flags, config vocabulary and sentinel reach all in step")
    return 0


if __name__ == "__main__":
    sys.exit(main())
