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
FLAG_RE = re.compile(r'long = "([a-z][a-z-]+)"')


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
    # scoped to the sentinel family — their help promises "TUI 和
    # --watch", and the promise is the check. Standalone modes
    # (--install-service, --completions, …) legitimately never touch the
    # TUI.
    flags = sorted(f for f in set(FLAG_RE.findall(CLI)) if f.startswith("alert-"))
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


BUILTIN_FLAGS = {"help", "version"}
QUOTE_MARKS = ("'", '"')


def bare_long_fields() -> set[str]:
    """Fields declared with the bare `#[arg(long, ...)]` derive their
    long name from the field's kebab-case. The attribute spans help
    strings full of brackets, so find the attribute START and take the
    next `pub <field>:` after it (clap derive puts the field directly
    beneath its attribute)."""
    out = set()
    # two declaration shapes carry the bare `long`: first in the attr
    # (`#[arg(long, ...]`) and after a short (`#[arg(short = 'j', long,
    # ...]`)
    for m in re.finditer(r"#\[arg\((?:\s*long,|[^)]*?\blong\b[^)]*?),", CLI):
        f = re.search(r"pub ([a-z_0-9]+):", CLI[m.end(): m.end() + 3000])
        if f:
            out.add(f.group(1).replace("_", "-"))
    return out


def audit_readme_examples():
    """Every --flag in the READMEs' example boards must exist."""
    known = set(FLAG_RE.findall(CLI))
    known |= bare_long_fields()
    known |= BUILTIN_FLAGS
    for name in ["README.md", "README.en.md"]:
        text = (ROOT / name).read_text(encoding="utf-8")
        examples = re.findall(r"^witr-rs ([^\n#]*)#", text, re.M)
        unknown = set()
        for ex in examples:
            for q in QUOTE_MARKS:  # quoted commands carry foreign flags
                ex = re.sub(re.escape(q) + "[^" + re.escape(q) + "]*" + re.escape(q), "''", ex)
            for tok in re.findall(r"--([a-z][a-z-]+)", ex):
                if tok not in known:
                    unknown.add(tok)
        for tok in sorted(unknown):
            findings.append(f"readme examples: {name} uses --{tok}, which doesn't exist")


PROSE_PLACEHOLDERS = {
    "flag",  # generic placeholder in the doctor's silent-flag column docs
    "alert-",  # "--alert-*" wildcard family references
}


def audit_readme_prose_refs():
    """Every backticked --flag mentioned anywhere in the READMEs must
    exist — prose references rot silently when a flag is renamed."""
    known = set(FLAG_RE.findall(CLI))
    known |= bare_long_fields()
    known |= BUILTIN_FLAGS
    for name in ["README.md", "README.en.md"]:
        text = (ROOT / name).read_text(encoding="utf-8")
        refs = set(re.findall(r"`(--[a-z][a-z-]+)", text))
        unknown = sorted(
            r for r in refs if r[2:] not in known and r[2:] not in PROSE_PLACEHOLDERS
        )
        for tok in unknown:
            findings.append(f"readme prose: {name} references --{tok}, which doesn't exist")


def audit_version_not_released():
    """The Cargo.toml version must not collide with an existing v-tag —
    a collision means released numbers are being reused (the drift that
    muddled the 1.3.x sequence). Uses ls-remote so it works on a fresh
    CI checkout with no local tags."""
    import subprocess
    ver_m = re.search(r'^version = "([\d.]+)"', (ROOT / "Cargo.toml").read_text(), re.M)
    if not ver_m:
        findings.append("version: Cargo.toml has no parsable version line")
        return
    ver = ver_m.group(1)
    r = subprocess.run(
        ["git", "ls-remote", "--tags", "origin", f"refs/tags/v{ver}"],
        capture_output=True, text=True,
    )
    if r.stdout.strip():
        findings.append(f"version: v{ver} is already tagged upstream — bump before release")


def main():
    audit_dead_flags()
    audit_config_vocabulary()
    audit_sentinel_reach()
    audit_readme_examples()
    audit_readme_prose_refs()
    audit_version_not_released()
    if findings:
        print(f"{len(findings)} drift finding(s):")
        for f in findings:
            print(f"  - {f}")
        return 1
    print("audit clean: flags, config vocabulary and sentinel reach all in step")
    return 0


if __name__ == "__main__":
    sys.exit(main())
