//! `--doctor`: the environment self-check. Every optional capability the
//! tool can use — probed live, reported with the reason it's missing and
//! the flags that go silent without it. The "honest absence" philosophy
//! made visible: absence is fine, but it should be findable in one
//! command instead of documented-and-guessed.

use serde::Serialize;

/// One capability's verdict.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    /// Short capability name ("systemd", "nvidia-smi", "containers"...).
    pub name: String,
    pub ok: bool,
    /// The human reason — what was probed and what answered (or didn't).
    pub detail: String,
    /// The flags/surfaces that go quiet without this capability.
    pub silent: String,
}

fn check(name: &str, ok: bool, detail: String, silent: &str) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        ok,
        detail,
        silent: silent.to_string(),
    }
}

/// Probe one external command: ok when it runs and exits successfully.
#[cfg(any(unix, windows, test))]
fn probe_cmd(cmd: &str, args: &[&str]) -> (bool, String) {
    match crate::util::run_ok(cmd, args, std::time::Duration::from_secs(8)) {
        Some(_) => (true, format!("{cmd} answered")),
        None => (false, format!("{cmd} not found or failed")),
    }
}

/// The whole check list for this platform. Every entry is best-effort —
/// a probe failure IS the report, never an error.
/// The `--config` profile check, pure over (path, file text) — the
/// run_checks entry reads the file and calls this.
fn user_config_check(path: &str, text: Option<&str>) -> DoctorCheck {
    match text {
        Some(text) => {
            let (cfg, warnings) = crate::config::Config::parse(text);
            let armed = cfg.armed_sentinel_count();
            let names = cfg.armed_sentinel_names().join(", ");
            let detail = if warnings.is_empty() {
                format!(
                    "{path}: {armed} sentinel(s) armed from the user-global config{}",
                    if names.is_empty() { String::new() } else { format!(" ({names})") }
                )
            } else {
                format!(
                    "{path}: {armed} armed, {} unknown/skipped line(s) (warn-only here; a --config profile exits on them)",
                    warnings.len()
                )
            };
            check("user config", true, detail, "every --alert-* flag folds over these values")
        }
        None => check(
            "user config",
            true,
            format!("{path}: no file — defaults only"),
            "informational: --alert-* thresholds come from flags/--config alone",
        ),
    }
}

fn config_profile_check_pair(path: &str, text: Option<&str>) -> DoctorCheck {
    match text {
        Some(text) => {
            let (profile, warnings) = crate::config::Config::parse(text);
            let armed = crate::config::Config::armed_sentinel_count(&profile);
            let names = profile.armed_sentinel_names().join(", ");
            let detail = if warnings.is_empty() {
                format!(
                    "{path}: folds clean, {armed} sentinel(s) armed{}",
                    if names.is_empty() { String::new() } else { format!(" ({names})") }
                )
            } else {
                format!(
                    "{path}: folds with {} skipped line(s) — global-config rules (unknown keys warn, they don't exit)",
                    warnings.len()
                )
            };
            check(
                "config profile",
                true,
                detail,
                "SIGHUP re-folds it; --install-service bakes the path into the unit",
            )
        }
        None => check(
            "config profile",
            false,
            format!("{path}: unreadable"),
            "the --config file is unreadable — thresholds fall back to the user-global config",
        ),
    }
}

pub fn run_checks(cli: Option<&crate::cli::Cli>) -> Vec<DoctorCheck> {
    let mut out = Vec::new();

    // the config profile check (any platform): when --config armed one,
    // report how many keys folded and which sentinels the profile arms —
    // "did my profile actually do anything" answered at deploy time.
    // cli.form carries both --config FILE and --config=FILE shapes (the
    // env::args scan missed the equals form)
    // the user-global config, always — "is my global config doing
    // anything" is answered even without --config
    if let Some(global_path) = crate::config::Config::path() {
        let text = std::fs::read_to_string(&global_path).ok();
        out.push(user_config_check(&global_path.display().to_string(), text.as_deref()));
    }
    if let Some(path) = cli.and_then(|c| c.config.as_deref()) {
        let text = std::fs::read_to_string(path).ok();
        out.push(config_profile_check_pair(path, text.as_deref()));
    }

    // privileges first: they color everything else
    #[cfg(unix)]
    {
        let root = crate::util::run_ok("id", &["-u"], std::time::Duration::from_secs(3))
            .map(|o| o.trim() == "0")
            .unwrap_or(false);
        out.push(if root {
            check("root", true, "running as root — every /proc field visible".into(),
                "not root hides other users' fds/envs (affects --env, fd counts)")
        } else {
            check("root", false, "not running as root — some processes hide".into(),
                "other users' fds/envs stay hidden (affects --env, fd counts)")
        });
    }

    #[cfg(target_os = "linux")]
    {
        // systemd: presence and state are two separate questions —
        // is-system-running exits nonzero on a degraded boot (this very
        // box!), which once read as "systemctl not found"
        let (ok, detail) = match crate::util::run_ok(
            "systemctl",
            &["--version"],
            std::time::Duration::from_secs(5),
        ) {
            None => (false, "systemctl not found".into()),
            Some(version) => {
                let v = version.lines().next().unwrap_or("systemd").trim().to_string();
                // show -p exits 0 even on a degraded boot (unlike
                // is-system-running, which fails exactly when the news
                // is bad)
                let state = crate::util::run_ok(
                    "systemctl",
                    &["show", "-p", "SystemState", "--value", "--no-pager"],
                    std::time::Duration::from_secs(5),
                );
                let state = state.as_deref().map(str::trim).unwrap_or_default();
                let detail = match state {
                    "running" => format!("{v} — running"),
                    "degraded" => format!("{v} — running (degraded: some units failed)"),
                    other if !other.is_empty() => format!("{v} — {other}"),
                    _ => format!("{v} — state unreadable (booting or offline)"),
                };
                (true, detail)
            }
        };
        out.push(check(
            "systemd",
            ok,
            detail,
            "--services, --alert-failed-units, -u reports, failed-units gauge & fleet list",
        ));

        // journalctl readability: permissions decide, not presence
        let (ok, detail) = match crate::util::run_ok(
            "journalctl",
            &["-n", "1", "--no-pager"],
            std::time::Duration::from_secs(5),
        ) {
            Some(_) => (true, "journal readable".into()),
            None => (
                false,
                "journal not readable (permissions — try the systemd-journal group or root)".into(),
            ),
        };
        out.push(check(
            "journalctl",
            ok,
            detail,
            "--logs (journald), --alert-oom victim naming, -u journal tails, follow",
        ));

        // ss: per-pid network rates
        let (ok, detail) = probe_cmd("ss", &["-V"]);
        out.push(check("ss", ok, detail, "--top net, --alert-net-per-proc, per-pid net rates"));

        // cgroup v2: container pressure reads
        let cgv2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        out.push(check(
            "cgroup v2",
            cgv2,
            if cgv2 {
                "unified hierarchy mounted".into()
            } else {
                "no unified hierarchy (cgroup v1 or none) — container pressure unreadable".into()
            },
            "container THR%/OOM/io attribution, witr_container_* pressure series",
        ));

        // service sentinels: three cgroup reads per unit decide whether
        // the --alert-service-* trio and the Services tab's rate columns
        // work
        let slice = std::path::Path::new("/sys/fs/cgroup/system.slice");
        let units = std::fs::read_dir(slice)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".service"))
                    .count()
            })
            .unwrap_or(0);
        let counter_ok = |file: &str| {
            std::fs::read_dir(slice)
                .map(|mut rd| rd.any(|e| e.as_ref().map(|d| d.path().join(file).exists()).unwrap_or(false)))
                .unwrap_or(false)
        };
        let cpu_ok = counter_ok("cpu.stat");
        let io_ok = counter_ok("io.stat");
        let mem_ok = counter_ok("memory.current");
        let readable = [mem_ok, cpu_ok, io_ok].iter().filter(|x| **x).count();
        out.push(check(
            "service cgroups",
            units > 0 && readable > 0,
            if units == 0 {
                "no systemd unit slices under system.slice — the service sentinels have nothing to watch".into()
            } else if readable == 3 {
                format!("{units} units · memory/cpu/io all readable — the full service sentinel trio arms")
            } else {
                format!(
                    "{units} units · {readable}/3 counters readable (memory={mem_ok} cpu={cpu_ok} io={io_ok}) — armed sentinels whose counter is missing stay silent"
                )
            },
            "--alert-service-mem/-cpu/-io, Services tab MEM/CPU-time/IO/Conns, /metrics service series",
        ));

        // socket attribution: the connection sentinel, the matrix and
        // the CONNS columns all ride the pid→unit map + the socket sweep
        let socks = crate::platform::get().list_all_sockets().unwrap_or_default();
        let non_listen = socks.iter().filter(|s| s.state != "LISTEN").count();
        let units = crate::platform::pid_service_map();
        let attributed = socks
            .iter()
            .filter(|s| s.state != "LISTEN")
            .filter(|s| s.pid.map(|p| units.contains_key(&p)).unwrap_or(false))
            .count();
        out.push(check(
            "socket attribution",
            non_listen > 0 && attributed > 0,
            if non_listen == 0 {
                "no connections outside LISTEN right now — attribution untestable this moment (try again with traffic)".into()
            } else if attributed > 0 {
                format!(
                    "{non_listen} connections · {attributed} attributed to units via cgroup paths — the connection vocabulary arms"
                )
            } else {
                "connections exist but none attributed (cgroup paths unreadable?) — the conns sentinels would see only the unclaimed row".into()
            },
            "--alert-service-conns, --services --conns-by-unit, Services tab CONNS, --sys services line, fleet act VII (the serve side)",
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let (ok, detail) = probe_cmd("launchctl", &["list"]);
        out.push(check(
            "launchctl",
            ok,
            detail,
            "Services tab, --services, -u reports, --alert-failed-units, --services --failed",
        ));
        let (ok, detail) = probe_cmd("log", &["show", "--last", "1m"]);
        out.push(check(
            "unified log",
            ok,
            detail,
            "--logs (unified log view + follow)",
        ));
    }

    #[cfg(windows)]
    {
        let (ok, detail) = probe_cmd(
            "powershell",
            &["-NoProfile", "-Command", "Get-CimInstance Win32_Service | Select-Object -First 1 Name"],
        );
        out.push(check(
            "SCM (services)",
            ok,
            detail,
            "Services tab, --services, -u reports, --alert-failed-units",
        ));
    }

    // cross-platform optional machinery
    let (ok, detail) = probe_cmd("nvidia-smi", &["-L"]);
    out.push(check(
        "nvidia-smi",
        ok,
        detail,
        "GPU columns, --top gpu/gpu-mem, --alert-gpu-mem-pct, GPU metrics & panel",
    ));

    let mut runtime_found = None;
    for rt in ["docker", "podman", "nerdctl"] {
        let (ok, _) = probe_cmd(rt, &["ps"]);
        if ok {
            runtime_found = Some(rt);
            break;
        }
    }
    out.push(match runtime_found {
        Some(rt) => check("containers", true, format!("{rt} answered"), ""),
        None => check(
            "containers",
            false,
            "no runtime answering on PATH (tried docker / podman / nerdctl)".into(),
            "Containers tab, -c targets, --alert-container family, per-device container IO",
        ),
    });

    let (ok, detail) = probe_cmd("kubectl", &["version", "--client"]);
    out.push(check(
        "kubectl",
        ok,
        detail,
        "k8s pod attribution on container rows (namespace/name, crash-loop reasons)",
    ));

    let (ok, detail) = probe_cmd("git", &["--version"]);
    out.push(check(
        "git",
        ok,
        detail,
        "git repo/branch attribution in the process table",
    ));

    out
}

/// The `--doctor` text report: one line per check, ✔/✗-marked, with the
/// silent-flags column rendered dim.
pub fn render_checks(checks: &[DoctorCheck], p: &crate::render::Painter) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let name_w = checks
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 24);
    let ok_n = checks.iter().filter(|c| c.ok).count();
    let _ = writeln!(
        out,
        "{} capability check · {} available · {} silent",
        p.bold("witr-rs doctor"),
        ok_n,
        checks.len() - ok_n
    );
    for c in checks {
        let mark = if c.ok { p.green("✔") } else { p.red("✗") };
        let _ = writeln!(
            out,
            "{} {:<name_w$}  {}",
            mark,
            p.bold(&c.name),
            c.detail
        );
        if !c.ok && !c.silent.is_empty() {
            let _ = writeln!(out, "      {} {}", p.yellow("silent:"), c.silent);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

        #[test]
    fn user_config_check_reports_armed_count_and_missing_file() {
        let armed = user_config_check(
            "/home/u/.config/witr-rs/config.toml",
            Some("alert_load = 8\nalert_service_cpu = 75\n"),
        );
        assert!(armed.ok);
        assert!(armed.detail.contains("2 sentinel(s) armed"), "{}", armed.detail);

        // a typo'd line warns (global rules) but the armed count stands
        let warned = user_config_check("/x.toml", Some("alert_load = 8\nalert_lod = 1\n"));
        assert!(warned.detail.contains("1 unknown/skipped line(s)"), "{}", warned.detail);
        assert!(warned.detail.contains("1 armed"), "{}", warned.detail);

        // no file → informational, not a failure
        let none = user_config_check("/none.toml", None);
        assert!(none.ok);
        assert!(none.detail.contains("no file — defaults only"), "{}", none.detail);
    }

    #[test]
    fn config_profile_check_reports_fold_armed_and_unreadable() {
        // clean fold: the armed count is the headline
        let ok = config_profile_check_pair(
            "/tmp/wd-doc.toml",
            Some("alert_load = 4\nalert_service_cpu = 80\nalert_listen_change = true\n"),
        );
        assert!(ok.ok);
        assert!(ok.detail.contains("folds clean"), "{}", ok.detail);
        assert!(ok.detail.contains("3 sentinel(s) armed"), "{}", ok.detail);
        assert!(
            ok.detail.contains("(alert-load, alert-service-cpu, alert-listen-change)"),
            "{}", ok.detail
        );

        // a typo'd key warns under global rules but still folds — the
        // skipped-line count renders
        let skipped = config_profile_check_pair("/tmp/x.toml", Some("alert_lod = 4\n"));
        assert!(skipped.ok);
        assert!(skipped.detail.contains("1 skipped line(s)"), "{}", skipped.detail);

        // unreadable → the honest not-ok row
        let unreadable = config_profile_check_pair("/tmp/none.toml", None);
        assert!(!unreadable.ok);
        assert!(unreadable.detail.contains("unreadable"), "{}", unreadable.detail);
    }

#[test]
    fn render_marks_missing_and_names_the_silent_flags() {
        let checks = vec![
            check("systemd", true, "systemd running".into(),
                "--services, --alert-failed-units, -u reports"),
            check("nvidia-smi", false, "nvidia-smi not found or failed".into(),
                "GPU columns, --top gpu/gpu-mem, --alert-gpu-mem-pct"),
        ];
        let p = crate::render::Painter::new(false);
        let text = render_checks(&checks, &p);
        // available: ticked, no silent note
        assert!(text.contains("✔ systemd"), "{text}");
        assert!(text.contains("systemd running"), "{text}");
        // missing: crossed, the reason, and what goes quiet
        assert!(text.contains("✗ nvidia-smi"), "{text}");
        assert!(text.contains("silent:"), "{text}");
        assert!(text.contains("--alert-gpu-mem-pct"), "{text}");
        // the summary counts
        assert!(text.contains("1 available · 1 silent"), "{text}");
        // json shape: serializes with the four keys
        let json = serde_json::to_string(&checks).unwrap();
        assert!(json.contains("\"ok\":false") && json.contains("\"silent\""), "{json}");
    }
}
