# Maintainer operations runbook

Lessons from developing and releasing on a memory-capped (1GB RAM,
2-core, perpetually ~full disk) box with no repo-admin GitHub access.
Everything here has been needed at least once.

## Local verification discipline

Before every push, in this order:

```bash
cargo test                                    # debug only — see below
cargo clippy --all-targets -- -D warnings     # the CI gate, locally first
cargo check --target x86_64-pc-windows-msvc   # platform modules type-check
cargo check --target x86_64-unknown-linux-musl
python3 tools/audit.py                        # vocabulary lockstep gate
```

- `profile.release` carries fat LTO — a release-mode `cargo test` link
  OOM-kills rustc on a 1GB box. Debug assertions are identical; the
  release workflow builds the real fat-LTO artifacts on tags.
- The two cross-target `cargo check`s keep all three platform modules
  type-validating from one host (the reason they carry explicit
  non-native stubs).
- **Refresh the local stable toolchain before declaring "passes
  locally"**: CI's `dtolnay/rust-toolchain@stable` resolves to the
  latest stable each run, and clippy grows lints between releases —
  code that passes a stale local stable can fail CI's newer one
  (single-element for-loops, new borrow lints). `rustup toolchain
  install stable --profile minimal && rustup run stable cargo clippy
  --all-targets -- -D warnings` reproduces the CI gate exactly.

## Disk-full recovery (in this order)

The failure mode is total: at 0 bytes free, even the dev tooling's
temp files fail to open, so shells wedge too. Recover before it gets
there (`df -h /` after every build-heavy round):

```bash
rm -rf target/debug/incremental              # the biggest consumer, GBs
rm -f target/debug/deps/witr_rs-*            # stale build artifacts
journalctl --vacuum-size=100M                # system journal trim
```

## CI failure diagnosis without repo-admin access

- `gh` is not installed here; job logs, artifacts and run-rerun all
  need admin (403).
- **Check-run annotations are anonymously readable**:
  `GET /repos/{owner}/{repo}/check-runs/{id}/annotations`. The ci.yml
  "Failure diagnostics" step exists precisely for this — a failing
  test's name lands there as an annotation. The test log itself is
  uploaded as an artifact, but downloading needs the same admin rights.

## Release workflow failure modes

`release.yml` triggers on `v*` tags: six target builds, then a publish
job. Two failure shapes have occurred:

1. **Publish-step failure** (softprops/action-gh-release, transient):
   all six builds green, no partial release created. Re-run isn't
   available without admin — delete and re-push the tag to rerun the
   whole workflow:
   ```bash
   git push origin :refs/tags/v1.1.1 && git push origin v1.1.1
   ```
   Safe when the tag is unchanged and no release references it. A plain
   tag-push transient failure ("failed to push some refs") just retries.
2. **macOS runner cancellations** (x86_64/aarch64-apple-darwin builds
   cancelled mid-run): publish is skipped, release fails. Same
   delete-and-re-push recovery — but during capacity-saturation windows
   (evenings US time) the Apple runners cancel **consecutively**: three
   immediate retries in a row all failed the same way before one
   succeeded. Wait at least ten minutes before retrying, and expect to
   repeat the delete/re-push cycle a few times. The other four builds
   always succeed, so the tag content itself is never in question.

   **Sustained saturation** (observed Dec 2025, three days): consecutive
   retries failed for hours — always exactly one darwin job cancelled,
   sometimes the other succeeding, the next cycle reversed. What worked:
   an hourly delete/re-push of the *oldest unfinished tag only* (one
   release in flight at a time — two tags racing split the same runner
   budget), ~10-20 minute waits between attempts, and accepting that a
   backlog drains one release per hour at best. Each failed cycle's
   diagnosis is the same: jobs endpoint, look for `cancelled` darwin +
   `skipped` publish. If a cycle shows a *failed* step instead of
   `cancelled`, it's a different bug — read before re-pushing.
3. **Toolchain creep** (CI clippy fails, local passes): CI's
   `dtolnay/rust-toolchain@stable` moves ahead of a stale local
   toolchain, so new lints fire remotely that never ran locally. The
   failure names the lint (`unnecessary_lazy_evaluations` arrived in
   clippy 1.101). Fix: `rustup update stable`, re-run local clippy,
   fix what the new lint flags. Never "fix blind" by pattern-matching
   the lint name alone — reproduce locally first. The mirror trap:
   adding tests *after* the last clippy pass — `cargo test` compiles
   the test targets but never lints them; re-run
   `cargo clippy --all-targets` whenever a round adds test code (CI
   caught `unnecessary_map_or` in a thin_series test this way).
4. **Stuck-then-cancelled CI runs**: a `test` job can sit
   `in_progress` for hours and then surface as `cancelled` — GitHub's
   runner never actually executed it (capacity again, ubuntu flavor).
   There is no rerun without admin; retrigger by pushing an empty
   commit (`git commit --allow-empty -m "chore: retrigger CI"`) — the
   retry usually completes in minutes. Check `updated_at` vs
   `created_at` on the run to see whether it ever made progress.

**The re-tag trap** (bit hard in Dec 2025): a delete/re-push that
recreates the tag with bare `git tag vX.Y.Z` stamps **the current
HEAD**, not the version's commit — once the ladder re-tags older
versions, HEAD has moved on and the tag silently points at the newest
commit. A release then ships the wrong build under the old version
number (three releases were built from the v1.3.67 tree this way). The
rule: recreate tags with an explicit sha, never at HEAD —
`tools/release_ladder.py` encodes the whole procedure (it derives each
version's commit from the git history, so no hand-mapped sha list can
drift):
```bash
python3 tools/release_ladder.py v1.4.3 v1.3.60 v1.3.59   # newest first
git tag -f vX.Y.Z <commit-sha> && git push -f origin vX.Y.Z   # the manual form
```
— and after any re-tag, verify `git ls-remote --tags origin vX.Y.Z`
matches the expected sha *before* trusting the build. Healing releases
that shipped wrong builds: push the corrected tag and let
action-gh-release overwrite the same-named assets on the existing
release, then confirm the assets' `updated_at` moved.

After any rerun, verify from the releases API (not the runs list) —
or with the verification tool, which downloads the assets, checks every
sha256 against `sha256sums.txt`, runs the linux binary and confirms its
`--version` matches the tag (the re-tag trap's wrong-build class is
invisible to an asset-count check):

```bash
curl -s https://api.github.com/repos/{owner}/{repo}/releases/tags/vX.Y.Z \
  | python3 -c "import json,sys; r=json.load(sys.stdin); print(len(r['assets']))"
python3 tools/release_check.py vX.Y.Z          # full artifact verification
```

Six assets: two darwin tarballs, two musl tarballs, the msvc zip, and
`sha256sums.txt`. The `releases?per_page=1` list can lag or misorder —
query the tag directly.

## The vocabulary audit gate

`tools/audit.py` runs in CI after clippy and fails the build when a
sentinel's flag, config key, template line and TUI/watch reach drift
apart. It caught its first drift (a config key missing from the
starter template) the day after it was written. Run it locally before
every push; when it fails, the finding names the exact missing piece.

## Never --amend a pushed commit

`git commit --amend` after the commit is pushed (and especially after
it's tagged) rewrites public history and swallows whatever is in the
working tree into the old commit's message. It happened once: the
amend folded a new feature + version bump into an already-released
v1.3.15 commit, requiring a reset --soft recovery and leaving a
mislabeled commit message on main (content was intact — verified by
comparing tree hashes before adopting the remote). Rule: new commit,
always; `git reset --soft <last-pushed>` to reorganize when needed,
and compare `git cat-file -p <sha>` tree hashes to confirm content
parity before adopting either side.

## Version discipline

Bump `Cargo.toml` **in the feature commit** (three releases once shipped
with the commit message ahead of the version, needing carry commits).
Precedence now: CI green on main → tag → release. Semver since 1.0:
new capability bumps minor, fixes bump patch; `schema_version`
envelopes and `witr_*` metric names are backward-compatible; table
output only appends columns at the tail.
