//! Optional user config: a flat `key = value` toml subset read once at
//! startup. Everything is a default — CLI flags win over the file, the
//! file wins over built-in defaults. Invalid lines are skipped (collected
//! as warnings), a missing file means all defaults.
//!
//! Location: `~/.config/witr-rs/config.toml` (Linux, XDG),
//! `~/Library/Application Support/witr-rs/config.toml` (macOS),
//! `%APPDATA%\witr-rs\config.toml` (Windows).
//!
//! ```toml
//! refresh_secs = 3        # TUI sampling interval (min 1)
//! sort = "cpu"            # default Processes-tab sort: pid/name/user/cpu/mem/started
//! notify = false          # desktop notifications on restarts (as --notify)
//! paused = false          # start with sampling frozen (as 'P')
//! watch = ["nginx|nginx|www"]  # TUI watchlist ('w'), one "name|exe|user" per entry
//! notes = ["nginx|nginx|www|reverse proxy for the lab"]  # 'N' annotations
//! alert_cpu = 80          # persistent defaults for the --alert-* flags
//! alert_webhook = "http://127.0.0.1:9000/hook"
//! ```

use crate::cli::t;
use std::fmt::Write as _;

use std::path::PathBuf;

/// Known keys with their parsed values; unknown/invalid lines are
/// reported, never fatal.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Config {
    pub refresh_secs: Option<u64>,
    pub sort: Option<String>,
    pub notify: Option<bool>,
    pub paused: Option<bool>,
    /// TUI watchlist entries, each "name|exe_basename|user" (util's
    /// process-identity triple) — matches across restarts because the pid
    /// is not part of the key. Written back by `save_watch` when 'w' is
    /// pressed in the TUI.
    pub watch: Vec<String>,
    /// Process annotations, each "name|exe_basename|user|note text" — the
    /// identity triple extended with the note as a 4th field (splitn(4),
    /// so note text may itself contain `|`). Written back by `save_notes`
    /// when 'N' commits in the TUI.
    pub notes: Vec<String>,
    /// Persistent defaults for the `--alert-*` flags (thresholds in the
    /// same units the flags take). [`crate::cli::Cli::apply_config`] folds
    /// these under the CLI flags once at startup, so every consumer —
    /// watch loop, TUI seeds, webhook — sees the resolved value.
    pub alert_cpu: Option<f64>,
    pub alert_mem: Option<u64>,
    pub alert_fd: Option<u64>,
    pub alert_io: Option<f64>,
    pub alert_conn: Option<u64>,
    pub alert_threads: Option<u64>,
    pub alert_container: Option<bool>,
    pub alert_container_cpu: Option<f64>,
    pub alert_container_mem_pct: Option<u64>,
    pub alert_load: Option<f64>,
    pub alert_mem_pct: Option<u64>,
    pub alert_count: Option<u32>,
    pub alert_disk: Option<u64>,
    pub alert_disk_eta: Option<f64>,
    pub alert_inodes: Option<u64>,
    pub alert_gpu_mem_pct: Option<u64>,
    /// --alert-service-mem / -cpu / -io and --alert-listen-change: the
    /// service trio's thresholds and the listening-change edge, all
    /// configurable like the rest of the sentinel vocabulary.
    pub alert_service_mem: Option<u64>,
    pub alert_service_cpu: Option<f64>,
    pub alert_service_io: Option<f64>,
    pub alert_listen_change: Option<bool>,
    pub alert_service_conns: Option<u64>,
    pub alert_deleted_gb: Option<f64>,
    pub alert_exe_changed: Option<bool>,
    pub alert_new_remote: Option<bool>,
    pub alert_timers_stale: Option<f64>,
    pub alert_leak: Option<f64>,
    pub alert_fd_leak: Option<f64>,
    pub alert_thr_leak: Option<f64>,
    pub alert_mem_eta: Option<f64>,
    pub alert_disk_busy: Option<f64>,
    pub alert_temp: Option<f64>,
    pub alert_zombies: Option<u64>,
    pub alert_dstate: Option<u64>,
    pub alert_failed_units: Option<u64>,
    pub alert_net: Option<u64>,
    pub alert_psi: Option<f64>,
    pub alert_mem_avail_mb: Option<u64>,
    pub alert_swap_pct: Option<u64>,
    pub alert_retrans: Option<u64>,
    pub alert_nic_drop: Option<u64>,
    pub alert_oom: Option<u64>,
    pub alert_net_per_proc: Option<u64>,
    pub alert_deviation: Option<f64>,
    /// --record-max-mb: rotate --record / --events-log files past this size
    pub record_max_mb: Option<u64>,
    pub alert_user_procs: Vec<String>,
    pub alert_user_cpu: Vec<String>,
    pub alert_user_mem: Vec<String>,
    pub record_fds: Option<bool>,
    pub record_conns: Option<bool>,
    pub record_net: Option<bool>,
    pub alert_repeat: Option<u64>,
    pub alert_exec: Option<String>,
    pub alert_webhook: Option<String>,
    /// Persistent `--alert-silence` specs ("name=30m", "!name") — same
    /// string array shape as `watch`/`notes`.
    pub alert_silence: Vec<String>,
    /// Persistent `--alert-new-proc` specs ("xmrig", "!cron").
    pub alert_new_proc: Vec<String>,
    /// Bearer token for `--serve` (`serve_token = "..."`) — same value the
    /// `--serve-token` flag takes.
    pub serve_token: Option<String>,
}

impl Config {
    /// How many sentinel thresholds this config arms — the --doctor
    /// profile check's headline number.
    pub fn armed_sentinel_count(&self) -> usize {
        let fields: Vec<Option<f64>> = vec![
            self.alert_cpu,
            self.alert_io,
            self.alert_load,
            self.alert_psi,
            self.alert_disk_eta,
            self.alert_deleted_gb,
            self.alert_timers_stale,
            self.alert_leak,
            self.alert_fd_leak,
            self.alert_thr_leak,
            self.alert_service_cpu,
            self.alert_service_io,
            self.alert_mem_eta,
            self.alert_disk_busy,
            self.alert_temp,
            self.alert_deviation,
            self.alert_container_cpu,
        ];
        let mut armed = fields.iter().filter(|v| v.is_some()).count();
        // u64/u32 thresholds — a uniform Option<u64> view via map
        let u64s: Vec<Option<u64>> = vec![
            self.alert_inodes,
            self.alert_gpu_mem_pct,
            self.alert_service_mem,
            self.alert_service_conns,
            self.alert_mem_avail_mb,
            self.alert_swap_pct,
            self.alert_retrans,
            self.alert_nic_drop,
            self.alert_oom,
            self.alert_disk,
            self.alert_mem,
            self.alert_fd,
            self.alert_mem_pct,
            self.alert_net,
            self.alert_conn,
            self.alert_threads,
            self.alert_count.map(|v| v as u64),
            self.alert_net_per_proc,
            self.alert_zombies,
            self.alert_dstate,
            self.alert_failed_units,
            self.alert_container_mem_pct,
        ];
        armed += u64s.iter().filter(|v| v.is_some()).count();
        armed += self.alert_container.unwrap_or(false) as usize;
        armed += self.alert_exe_changed.unwrap_or(false) as usize;
        armed += self.alert_new_remote.unwrap_or(false) as usize;
        armed += self.alert_listen_change.unwrap_or(false) as usize;
        armed
    }
    /// The armed sentinel threshold names (kebab flag names) — the
    /// --doctor config check names them, not just counts.
    pub fn armed_sentinel_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let f = |name: &'static str, v: Option<f64>, out: &mut Vec<&'static str>| {
            if v.is_some() {
                out.push(name);
            }
        };
        let b = |name: &'static str, v: Option<bool>, out: &mut Vec<&'static str>| {
            if v.unwrap_or(false) {
                out.push(name);
            }
        };
        let u = |name: &'static str, v: Option<u64>, out: &mut Vec<&'static str>| {
            if v.is_some() {
                out.push(name);
            }
        };
        f("alert-cpu", self.alert_cpu, &mut out);
        u("alert-mem", self.alert_mem, &mut out);
        u("alert-fd", self.alert_fd, &mut out);
        f("alert-io", self.alert_io, &mut out);
        u("alert-conn", self.alert_conn, &mut out);
        u("alert-threads", self.alert_threads, &mut out);
        u("alert-net-per-proc", self.alert_net_per_proc, &mut out);
        f("alert-deviation", self.alert_deviation, &mut out);
        f("alert-load", self.alert_load, &mut out);
        u("alert-mem-pct", self.alert_mem_pct, &mut out);
        u("alert-mem-avail-mb", self.alert_mem_avail_mb, &mut out);
        u("alert-swap-pct", self.alert_swap_pct, &mut out);
        u("alert-count", self.alert_count.map(|v| v as u64), &mut out);
        u("alert-disk", self.alert_disk, &mut out);
        f("alert-disk-eta", self.alert_disk_eta, &mut out);
        u("alert-inodes", self.alert_inodes, &mut out);
        u("alert-gpu-mem-pct", self.alert_gpu_mem_pct, &mut out);
        f("alert-deleted-gb", self.alert_deleted_gb, &mut out);
        f("alert-mem-eta", self.alert_mem_eta, &mut out);
        f("alert-disk-busy", self.alert_disk_busy, &mut out);
        f("alert-temp", self.alert_temp, &mut out);
        u("alert-zombies", self.alert_zombies, &mut out);
        u("alert-dstate", self.alert_dstate, &mut out);
        u("alert-failed-units", self.alert_failed_units, &mut out);
        u("alert-net", self.alert_net, &mut out);
        f("alert-psi", self.alert_psi, &mut out);
        u("alert-retrans", self.alert_retrans, &mut out);
        u("alert-nic-drop", self.alert_nic_drop, &mut out);
        u("alert-oom", self.alert_oom, &mut out);
        u("alert-service-mem", self.alert_service_mem, &mut out);
        f("alert-service-cpu", self.alert_service_cpu, &mut out);
        f("alert-service-io", self.alert_service_io, &mut out);
        u("alert-service-conns", self.alert_service_conns, &mut out);
        f("alert-container-cpu", self.alert_container_cpu, &mut out);
        u("alert-container-mem-pct", self.alert_container_mem_pct, &mut out);
        b("alert-container", self.alert_container, &mut out);
        b("alert-exe-changed", self.alert_exe_changed, &mut out);
        b("alert-new-remote", self.alert_new_remote, &mut out);
        b("alert-listen-change", self.alert_listen_change, &mut out);
        f("alert-timers-stale", self.alert_timers_stale, &mut out);
        f("alert-leak", self.alert_leak, &mut out);
        f("alert-fd-leak", self.alert_fd_leak, &mut out);
        f("alert-thr-leak", self.alert_thr_leak, &mut out);
        out
    }


    /// User-level config path for the current platform (XDG respected on
    /// Linux). None when no base dir is resolvable.
    pub fn path() -> Option<PathBuf> {
        Some(Self::base_dir()?.join("witr-rs").join("config.toml"))
    }

    /// Config base dir for the current user — `$XDG_CONFIG_HOME` on Linux
    /// and `$APPDATA` on Windows when set, else the per-home location.
    /// Every config-adjacent path (config file, snapshot dir) resolves
    /// through this one fn so production and the pure per-home twins in
    /// [`Self::path_under`] can't drift.
    pub fn base_dir() -> Option<std::path::PathBuf> {
        #[cfg(target_os = "macos")]
        return std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join("Library/Application Support"));
        #[cfg(target_os = "linux")]
        return std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            });
        #[cfg(windows)]
        return std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|h| PathBuf::from(h).join("AppData/Roaming"))
            });
    }

    /// Platform config path under an explicit home dir (split out for
    /// tests — and pure: env overrides live in [`Self::base_dir`], so a
    /// test passing a temp home can never be hijacked by an
    /// `XDG_CONFIG_HOME`/`APPDATA` the host happens to have set).
    #[cfg(test)]
    pub fn path_under(home: &std::path::Path) -> PathBuf {
        #[cfg(target_os = "macos")]
        let base = home.join("Library/Application Support");
        #[cfg(target_os = "linux")]
        let base = home.join(".config");
        #[cfg(windows)]
        let base = home.join("AppData/Roaming");
        base.join("witr-rs").join("config.toml")
    }

    /// Read + parse the user config; every problem is a default.
    /// The starter profile: every configurable key, commented out — a menu,
/// not an active config (uncomment a line to arm that sentinel). The
/// lockstep test feeds this through [`Config::parse`] expecting zero
/// warnings, so a key added to the parser without the template (or with
/// a type-invalid example) fails the build.
pub fn template() -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# witr-rs watchdog profile — {}",
        t("取消注释即武装；键名下划线，# 注释。", "uncomment to arm; underscore keys, # comments.")
    );
    let _ = writeln!(
        out,
        "# {}",
        t("优先级:命令行旗标 > --config 文件 > 用户全局配置。", "precedence: CLI flags > --config file > the user-global config.")
    );
    let _ = writeln!(out);
    let sec = |out: &mut String, zh: &str, en: &str| {
        let _ = writeln!(out, "\n# ── {zh} / {en} ──");
    };
    let key = |out: &mut String, name: &str, zh: &str, en: &str| {
        let _ = writeln!(out, "# {} = …  # {}", name, t(zh, en));
    };
    sec(
        &mut out,
        "进程阈值哨兵",
        "per-process thresholds",
    );
    key(&mut out, "alert_cpu", "进程 CPU% 阈值", "per-process CPU percent");
    key(&mut out, "alert_mem", "进程 RSS MB 阈值", "per-process RSS MB");
    key(&mut out, "alert_fd", "进程打开 fd 数阈值", "per-process fd count");
    key(&mut out, "alert_io", "进程磁盘速率 MB/s", "per-process disk MB/s");
    key(&mut out, "alert_conn", "进程连接数阈值", "per-process connections");
    key(&mut out, "alert_threads", "进程线程数阈值", "per-process threads");
    key(&mut out, "alert_net_per_proc", "进程 TCP 吞吐 MB/s", "per-process TCP MB/s");
    key(&mut out, "alert_deviation", "自基线偏离倍数", "self-baseline deviation multiple");
    sec(&mut out, "机器哨兵", "machine sentinels");
    key(&mut out, "alert_load", "1 分钟 load", "1-minute load average");
    key(&mut out, "alert_mem_pct", "已用内存百分比", "used-memory percent");
    key(&mut out, "alert_mem_avail_mb", "可回收内存下限 MB", "MemAvailable floor MB");
    key(&mut out, "alert_swap_pct", "swap 已用百分比", "swap used percent");
    key(&mut out, "alert_count", "可见进程数", "visible process count");
    key(&mut out, "alert_disk", "磁盘已用百分比", "disk used percent");
    key(&mut out, "alert_disk_eta", "磁盘填满倒计时小时", "disk time-to-full hours");
    key(&mut out, "alert_inodes", "inode 使用百分比", "inode used percent");
    key(&mut out, "alert_net", "整机网卡 MB/s", "machine NIC MB/s");
    key(&mut out, "alert_psi", "PSI full 停顿百分比", "PSI full stall percent");
    key(&mut out, "alert_retrans", "TCP 重传段/秒", "TCP retransmits/s");
    key(&mut out, "alert_nic_drop", "网卡丢包/秒", "NIC drops/s");
    key(&mut out, "alert_oom", "OOM 击杀窗口计数", "OOM kills in window");
    key(&mut out, "alert_zombies", "僵尸进程数", "defunct count");
    key(&mut out, "alert_dstate", "不可中断等待数", "uninterruptible count");
    key(&mut out, "alert_failed_units", "失败单元数", "failed unit count");
    key(&mut out, "alert_disk_busy", "磁盘 busy 百分比", "disk busy percent");
    key(&mut out, "alert_temp", "最热传感器摄氏度", "hottest sensor celsius");
    key(&mut out, "alert_gpu_mem_pct", "GPU 显存百分比", "GPU memory percent");
    key(&mut out, "alert_mem_eta", "内存耗尽倒计时小时", "memory time-to-empty hours");
    key(&mut out, "alert_deleted_gb", "已删除占用 GB", "held-deleted GB");
    sec(&mut out, "服务哨兵", "service sentinels");
    key(&mut out, "alert_service_mem", "服务 cgroup 内存 MB", "service cgroup memory MB");
    key(&mut out, "alert_service_cpu", "服务 cgroup CPU%（100% = 一核）", "service cgroup CPU% (100% = one core)");
    key(&mut out, "alert_service_io", "服务 cgroup 磁盘 MB/s", "service cgroup disk MB/s");
    key(&mut out, "alert_service_conns", "服务连接数水位", "service connection waterline");
    sec(&mut out, "容器与安全哨兵", "container and security sentinels");
    key(&mut out, "alert_container", "容器边缘告警开关", "container edge alerts");
    key(&mut out, "alert_container_cpu", "容器 CPU% 阈值", "container CPU percent");
    key(&mut out, "alert_container_mem_pct", "容器限额占比百分比", "container limit percent");
    key(&mut out, "alert_exe_changed", "二进制替换哨兵开关", "binary-swap sentinel");
    key(&mut out, "alert_new_remote", "新外联哨兵开关", "new-remote-peer sentinel");
    key(&mut out, "alert_listen_change", "新监听哨兵开关", "listening-change sentinel");
    key(&mut out, "alert_timers_stale", "systemd timer 超期分钟", "systemd timer overdue minutes");
    sec(&mut out, "泄漏三兄弟", "the leak trio");
    key(&mut out, "alert_leak", "内存增长 MB/10min", "memory growth MB/10min");
    key(&mut out, "alert_fd_leak", "fd 增长数", "fd growth");
    key(&mut out, "alert_thr_leak", "线程增长数", "thread growth");
    sec(&mut out, "副作用与运行参数", "side effects and run knobs");
    key(&mut out, "alert_repeat", "告警重复间隔秒", "alert repeat interval seconds");
    key(&mut out, "alert_silence", "维护窗口数组", "maintenance windows array");
    key(&mut out, "alert_user_procs", "每用户进程数阈值数组（\"USER=N\"）", "per-user process-count thresholds array (\"USER=N\")");
    key(&mut out, "alert_user_cpu", "每用户 CPU% 阈值数组（\"USER=N\"）", "per-user CPU% thresholds array (\"USER=N\")");
    key(&mut out, "alert_user_mem", "每用户驻留内存阈值数组 MB（\"USER=N\"）", "per-user resident-memory thresholds array MB (\"USER=N\")");
    key(&mut out, "alert_new_proc", "基线外进程名单", "baseline process allowlist");
    key(&mut out, "alert_exec", "触发时执行的命令", "command run on fire");
    key(&mut out, "alert_webhook", "触发时 POST 的 URL", "URL POSTed on fire");
    key(&mut out, "record_max_mb", "录制文件轮转上限 MB", "record rotation cap MB");
    key(&mut out, "record_fds", "录制逐进程 fd 计数（回放判 --alert-fd）", "record per-process fd counts (replay judges --alert-fd)");
    key(&mut out, "record_conns", "录制逐进程连接数（回放判 --alert-conn）", "record per-process connection counts (replay judges --alert-conn)");
    key(&mut out, "record_net", "录制逐进程 TCP 速率（回放判 --alert-net-per-proc）", "record per-process TCP rates (replay judges --alert-net-per-proc)");
    out
}

pub fn load() -> Config {
        let Some(path) = Self::path() else {
            return Config::default();
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Config::parse(&text).0,
            Err(_) => Config::default(),
        }
    }

    /// Persist the watchlist: reads the existing file (when present) and
    /// rewrites only the `watch = [...]` line, appending it when missing —
    /// comments, unknown keys and ordering elsewhere survive. Entries are
    /// quoted and TOML-escaped. Never creates the file just to record an
    /// empty list.
    pub fn save_watch(entries: &[String]) -> std::io::Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };
        Self::save_watch_at(&path, entries)
    }

    /// save_watch under an explicit home dir (split out for tests; pure —
    /// see [`Self::path_under`]).
    #[cfg(test)]
    pub fn save_watch_under(home: &std::path::Path, entries: &[String]) -> std::io::Result<()> {
        Self::save_watch_at(&Self::path_under(home), entries)
    }

    fn save_watch_at(path: &std::path::Path, entries: &[String]) -> std::io::Result<()> {
        if entries.is_empty() && !path.exists() {
            return Ok(());
        }
        let old = std::fs::read_to_string(path).unwrap_or_default();
        let items: Vec<String> = entries
            .iter()
            .map(|e| format!("\"{}\"", e.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect();
        let line = format!("watch = [{}]", items.join(", "));
        let mut out = String::with_capacity(old.len() + line.len() + 2);
        let mut replaced = false;
        for raw in old.lines() {
            let is_watch_line = raw
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == "watch");
            if is_watch_line {
                if !replaced {
                    out.push_str(&line);
                    out.push('\n');
                    replaced = true;
                }
            } else {
                out.push_str(raw);
                out.push('\n');
            }
        }
        if !replaced {
            if !old.is_empty() && !old.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&line);
            out.push('\n');
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, out)
    }

    /// Persist the notes list — same surgical line rewrite as
    /// [`Config::save_watch`], for the `notes = [...]` key.
    pub fn save_notes(entries: &[String]) -> std::io::Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };
        Self::save_notes_at(&path, entries)
    }

    /// save_notes under an explicit home dir (split out for tests; pure).
    #[cfg(test)]
    pub fn save_notes_under(home: &std::path::Path, entries: &[String]) -> std::io::Result<()> {
        Self::save_notes_at(&Self::path_under(home), entries)
    }

    fn save_notes_at(path: &std::path::Path, entries: &[String]) -> std::io::Result<()> {
        if entries.is_empty() && !path.exists() {
            return Ok(());
        }
        let old = std::fs::read_to_string(path).unwrap_or_default();
        let items: Vec<String> = entries
            .iter()
            .map(|e| format!("\"{}\"", e.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect();
        let line = format!("notes = [{}]", items.join(", "));
        let mut out = String::with_capacity(old.len() + line.len() + 2);
        let mut replaced = false;
        for raw in old.lines() {
            let is_notes_line = raw
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == "notes");
            if is_notes_line {
                if !replaced {
                    out.push_str(&line);
                    out.push('\n');
                    replaced = true;
                }
            } else {
                out.push_str(raw);
                out.push('\n');
            }
        }
        if !replaced {
            if !old.is_empty() && !old.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&line);
            out.push('\n');
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, out)
    }

    /// Parse the flat subset: `key = value` lines, `#` comments, `[section]`
    /// headers tolerated and ignored. Returns the config plus one warning
    /// string per skipped line (unknown key, bad value, no `=`).
    pub fn parse(text: &str) -> (Config, Vec<String>) {
        let mut cfg = Config::default();
        let mut warnings = Vec::new();
        // an editor's BOM prefix would otherwise turn the first key into
        // "unknown key" — the config's first line silently dropped
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (n, raw) in text.lines().enumerate() {
            let n = n + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("line {n}: not key = value, skipped"));
                continue;
            };
            let key = key.trim();
            // trailing comment first, then trim, then unquote
            let value = strip_comment(value).trim();
            let quoted = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            match key {
                "refresh_secs" => match quoted.parse::<u64>() {
                    Ok(v) => cfg.refresh_secs = Some(v),
                    Err(_) => warnings.push(format!("line {n}: refresh_secs {quoted:?} is not a number, skipped")),
                },
                "sort" => cfg.sort = Some(quoted.to_string()),
                "serve_token" => cfg.serve_token = Some(quoted.to_string()),
                "record_max_mb" => match quoted.parse::<u64>() {
                    Ok(v) => cfg.record_max_mb = Some(v),
                    Err(_) => warnings.push(format!(
                        "line {n}: record_max_mb {quoted:?} is not a number, skipped"
                    )),
                },
                "alert_silence" => match parse_string_array(value) {
                    Some(list) => cfg.alert_silence = list,
                    None => warnings.push(format!(
                        "line {n}: alert_silence is not a string array, skipped"
                    )),
                },
                "alert_new_proc" => match parse_string_array(value) {
                    Some(list) => cfg.alert_new_proc = list,
                    None => warnings.push(format!(
                        "line {n}: alert_new_proc is not a string array, skipped"
                    )),
                },
                "alert_user_procs" => match parse_string_array(value) {
                    Some(list) => cfg.alert_user_procs = list,
                    None => warnings.push(format!(
                        "line {n}: alert_user_procs is not a string array, skipped"
                    )),
                },
                "alert_user_cpu" => match parse_string_array(value) {
                    Some(list) => cfg.alert_user_cpu = list,
                    None => warnings.push(format!(
                        "line {n}: alert_user_cpu is not a string array, skipped"
                    )),
                },
                "alert_user_mem" => match parse_string_array(value) {
                    Some(list) => cfg.alert_user_mem = list,
                    None => warnings.push(format!(
                        "line {n}: alert_user_mem is not a string array, skipped"
                    )),
                },
                "watch" => match parse_string_array(value) {
                    Some(list) => cfg.watch = list,
                    None => warnings.push(format!("line {n}: watch is not a string array, skipped")),
                },
                "notes" => match parse_string_array(value) {
                    Some(list) => cfg.notes = list,
                    None => warnings.push(format!("line {n}: notes is not a string array, skipped")),
                },
                "notify" | "paused" => match quoted.parse::<bool>() {
                    Ok(v) => {
                        if key == "notify" {
                            cfg.notify = Some(v);
                        } else {
                            cfg.paused = Some(v);
                        }
                    }
                    Err(_) => warnings.push(format!(
                        "line {n}: {key} {quoted:?} is not true/false, skipped"
                    )),
                },
                k if k.starts_with("record_") => {
                    if let Err(e) = set_record(k, quoted, &mut cfg) {
                        warnings.push(format!("line {n}: {e}, skipped"));
                    }
                }
                k if k.starts_with("alert_") => {
                    if let Err(e) = set_alert(k, quoted, &mut cfg) {
                        warnings.push(format!("line {n}: {e}, skipped"));
                    }
                }
                _ => warnings.push(format!("line {n}: unknown key {key:?}, skipped")),
            }
        }
        (cfg, warnings)
    }
}

/// Drop a trailing `# comment` (only when preceded by whitespace so values
/// like `"#fff"` survive).
fn strip_comment(value: &str) -> &str {
    if let Some(pos) = value.find(" #") {
        &value[..pos]
    } else {
        value
    }
}

/// Store one `record_*` config value (the opt-in recording toggles —
/// `record_max_mb` has its own arm). Same true/false discipline as the
/// boolean sentinels.
fn set_record(key: &str, value: &str, cfg: &mut Config) -> Result<(), String> {
    let slot = match key {
        "record_fds" => &mut cfg.record_fds,
        "record_conns" => &mut cfg.record_conns,
        "record_net" => &mut cfg.record_net,
        _ => return Err(format!("{key} is not a recording key this build knows")),
    };
    *slot = Some(value.parse::<bool>().map_err(|_| {
        format!("{key} {value:?} is not true/false")
    })?);
    Ok(())
}

/// Store one `alert_*` config value into its Config slot — same names and
/// units as the CLI flags. Returns the message for a skipped line (bad
/// number, or an alert_ name that no flag answers to).
fn set_alert(key: &str, value: &str, cfg: &mut Config) -> Result<(), String> {
    let num = |slot: &mut Option<f64>| {
        value
            .parse::<f64>()
            .map(|v| *slot = Some(v))
            .map_err(|_| format!("{key} {value:?} is not a number"))
    };
    let int = |slot: &mut Option<u64>| {
        value
            .parse::<u64>()
            .map(|v| *slot = Some(v))
            .map_err(|_| format!("{key} {value:?} is not a number"))
    };
    match key {
        "alert_cpu" => num(&mut cfg.alert_cpu),
        "alert_io" => num(&mut cfg.alert_io),
        "alert_load" => num(&mut cfg.alert_load),
        "alert_psi" => num(&mut cfg.alert_psi),
        "alert_disk_eta" => num(&mut cfg.alert_disk_eta),
        "alert_inodes" => int(&mut cfg.alert_inodes),
        "alert_gpu_mem_pct" => int(&mut cfg.alert_gpu_mem_pct),
        "alert_deleted_gb" => num(&mut cfg.alert_deleted_gb),
        "alert_exe_changed" => value
            .parse::<bool>()
            .map(|v| cfg.alert_exe_changed = Some(v))
            .map_err(|_| format!("{key} {value:?} is not true/false")),
        "alert_new_remote" => value
            .parse::<bool>()
            .map(|v| cfg.alert_new_remote = Some(v))
            .map_err(|_| format!("{key} {value:?} is not true/false")),
        "alert_timers_stale" => num(&mut cfg.alert_timers_stale),
        "alert_leak" => num(&mut cfg.alert_leak),
        "alert_fd_leak" => num(&mut cfg.alert_fd_leak),
        "alert_thr_leak" => num(&mut cfg.alert_thr_leak),
        "alert_service_mem" => int(&mut cfg.alert_service_mem),
        "alert_service_cpu" => value
            .parse::<f64>()
            .map(|v| cfg.alert_service_cpu = Some(v))
            .map_err(|_| format!("{key} {value:?} is not a number")),
        "alert_service_io" => value
            .parse::<f64>()
            .map(|v| cfg.alert_service_io = Some(v))
            .map_err(|_| format!("{key} {value:?} is not a number")),
        "alert_listen_change" => value
            .parse::<bool>()
            .map(|v| cfg.alert_listen_change = Some(v))
            .map_err(|_| format!("{key} {value:?} is not true/false")),
        "alert_service_conns" => int(&mut cfg.alert_service_conns),
        "alert_mem_eta" => num(&mut cfg.alert_mem_eta),
        "alert_disk_busy" => num(&mut cfg.alert_disk_busy),
        "alert_temp" => num(&mut cfg.alert_temp),
        "alert_zombies" => int(&mut cfg.alert_zombies),
        "alert_dstate" => int(&mut cfg.alert_dstate),
        "alert_failed_units" => int(&mut cfg.alert_failed_units),
        "alert_mem" => int(&mut cfg.alert_mem),
        "alert_fd" => int(&mut cfg.alert_fd),
        "alert_mem_pct" => int(&mut cfg.alert_mem_pct),
        "alert_net" => int(&mut cfg.alert_net),
        "alert_mem_avail_mb" => int(&mut cfg.alert_mem_avail_mb),
        "alert_swap_pct" => int(&mut cfg.alert_swap_pct),
        "alert_retrans" => int(&mut cfg.alert_retrans),
        "alert_nic_drop" => int(&mut cfg.alert_nic_drop),
        "alert_oom" => int(&mut cfg.alert_oom),
        "alert_net_per_proc" => int(&mut cfg.alert_net_per_proc),
        "alert_deviation" => num(&mut cfg.alert_deviation),
        "alert_disk" => int(&mut cfg.alert_disk),
        "alert_conn" => int(&mut cfg.alert_conn),
        "alert_threads" => int(&mut cfg.alert_threads),
        "alert_container" => value
            .parse::<bool>()
            .map(|v| cfg.alert_container = Some(v))
            .map_err(|_| format!("{key} {value:?} is not true/false")),
        "alert_container_cpu" => num(&mut cfg.alert_container_cpu),
        "alert_container_mem_pct" => int(&mut cfg.alert_container_mem_pct),
        "alert_repeat" => int(&mut cfg.alert_repeat),
        "alert_count" => value
            .parse::<u32>()
            .map(|v| cfg.alert_count = Some(v))
            .map_err(|_| format!("{key} {value:?} is not a number")),
        "alert_exec" => {
            cfg.alert_exec = Some(value.to_string());
            Ok(())
        }
        "alert_webhook" => {
            cfg.alert_webhook = Some(value.to_string());
            Ok(())
        }
        "serve_token" => {
            cfg.serve_token = Some(value.to_string());
            Ok(())
        }
        _ => Err(format!("unknown key {key:?}")),
    }
}

/// Parse a flat TOML string array: `["a", "b"]` — brackets, comma
/// separation, optional trailing comma. Escapes are not interpreted (watch
/// entries never contain quotes in practice). None when the value isn't
/// bracketed or an item is unquoted.
fn parse_string_array(value: &str) -> Option<Vec<String>> {
    let inner = value.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue; // trailing comma / empty array
        }
        let quoted = item
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(item);
        out.push(quoted.to_string());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn armed_sentinel_count_counts_every_threshold_kind() {
        // f64 + u64 + bool threshold kinds each count once
        let (cfg, _) = Config::parse(
            "alert_load = 4\nalert_mem = 2048\nalert_listen_change = true\n",
        );
        assert_eq!(cfg.armed_sentinel_count(), 3);
        // nothing armed → 0
        assert_eq!(Config::default().armed_sentinel_count(), 0);
        // the starter template is a menu — zero armed
        let (tmpl_cfg, _) = Config::parse(&Config::template());
        assert_eq!(tmpl_cfg.armed_sentinel_count(), 0);
        // the names variant mirrors the count
        let (cfg2, _) = Config::parse("alert_load = 4\nalert_service_conns = 200\n");
        let names = cfg2.armed_sentinel_names();
        assert_eq!(names.len(), cfg2.armed_sentinel_count());
        assert!(names.contains(&"alert-load") && names.contains(&"alert-service-conns"));
    }

    #[test]
    fn the_template_round_trips_clean_through_the_parser() {
        // lockstep: every key in the starter profile must parse with a
        // type-valid example and zero warnings — a sentinel added to the
        // parser without the template (or with a broken example) fails here
        let (cfg, warnings) = Config::parse(&Config::template());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(cfg.alert_load.is_none(), "the template is a menu, not an armed profile");
        // every family is present
        let body = Config::template();
        for key in [
            "alert_load",
            "alert_service_cpu",
            "alert_listen_change",
            "alert_exe_changed",
            "alert_leak",
            "alert_exec",
        ] {
            assert!(body.contains(&format!("# {key} = …")), "{key} missing from template");
        }
    }

    #[test]
    fn the_service_trio_and_listen_change_parse_and_fold() {
        let text = "# edge-1 watchdog profile
alert_load = 4
alert_service_cpu = 80
alert_service_mem = 512
alert_service_io = 200.5
alert_listen_change = true
alert_service_conns = 200
";
        let (cfg, warnings) = Config::parse(text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(cfg.alert_load, Some(4.0));
        assert_eq!(cfg.alert_service_cpu, Some(80.0));
        assert_eq!(cfg.alert_service_mem, Some(512));
        assert_eq!(cfg.alert_service_io, Some(200.5));
        assert_eq!(cfg.alert_listen_change, Some(true));
        assert_eq!(cfg.alert_service_conns, Some(200));

        // a typo'd sentinel is reported, not swallowed — the explicit
        // profile's strictness rides the warnings vec
        let (typo_cfg, warnings) = Config::parse("alert_lod = 4\n");
        assert!(typo_cfg.alert_load.is_none());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("unknown key"), "{warnings:?}");
        // wrong type reports too
        let (_, warnings) = Config::parse("alert_listen_change = maybe\n");
        assert!(warnings[0].contains("is not true/false"), "{warnings:?}");
        // line numbers are 1-based
        let (_, warnings) = Config::parse("# header\nalert_lod = 4\n");
        assert!(warnings[0].starts_with("line 2:"), "{warnings:?}");

        // the fold: config fills the unset, explicit CLI keeps winning
        // the fold lives on Cli; reach it the way the tests in cli.rs do —
        // a Cli parsed from args (clap derives Parser for it there)
        let mut cli = {
            use clap::Parser as _;
            crate::cli::Cli::parse_from(["witr", "--alert-load", "8"])
        };
        cli.apply_config(&cfg);
        assert_eq!(cli.alert_load, Some(8.0), "CLI wins");
        assert_eq!(cli.alert_service_cpu, Some(80.0), "config fills");
        assert!(cli.alert_listen_change, "bool folds in");
        // folding twice is stable (the profile survives a reload re-fold)
        cli.apply_config(&cfg);
        assert_eq!(cli.alert_load, Some(8.0));
        assert_eq!(cli.alert_service_cpu, Some(80.0));
    }


    use super::*;

    #[test]
    fn parse_full_config() {
        let text = "\
# witr-rs config
refresh_secs = 5
sort = \"cpu\"       # hottest first
notify = true
paused = false
watch = [\"nginx|nginx|www\", \"tailspid|sleep|\"]

[ignored-section]
";
        let (cfg, warnings) = Config::parse(text);
        assert_eq!(
            cfg,
            Config {
                refresh_secs: Some(5),
                sort: Some("cpu".into()),
                notify: Some(true),
                paused: Some(false),
                watch: vec!["nginx|nginx|www".into(), "tailspid|sleep|".into()],
                notes: Vec::new(),
                ..Default::default()
            }
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn parse_alert_key_deviation() {
        let (cfg, w) = Config::parse("alert_deviation = 5\n");
        assert_eq!(cfg.alert_deviation, Some(5.0));
        assert!(w.is_empty(), "{w:?}");
        let (cfg, w) = Config::parse("alert_deviation = lots\n");
        assert!(cfg.alert_deviation.is_none());
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn parse_alert_keys_thread_and_container() {
        let (cfg, w) = Config::parse(
            "alert_threads = 500\nalert_container = true\nalert_webhook = \"http://h/hook\"\n",
        );
        assert_eq!(cfg.alert_threads, Some(500));
        assert_eq!(cfg.alert_container, Some(true));
        assert_eq!(cfg.alert_webhook.as_deref(), Some("http://h/hook"));
        assert!(w.is_empty(), "{w:?}");
        // bad values are skipped with a warning, not fatal
        let (cfg, w) = Config::parse("alert_threads = lots\nalert_container = maybe\n");
        assert!(cfg.alert_threads.is_none() && cfg.alert_container.is_none());
        assert_eq!(w.len(), 2);
        assert!(w.iter().all(|m| m.contains("skipped")));
    }

    #[test]
    fn parse_notes_and_save_roundtrips() {
        let (cfg, w) = Config::parse("notes = [\"nginx|nginx|www|reverse proxy\"]\n");
        assert_eq!(cfg.notes, vec!["nginx|nginx|www|reverse proxy"]);
        assert!(w.is_empty());
        // a note whose text contains `|` survives — splitn(4) keeps it whole
        let (cfg, _) = Config::parse("notes = [\"a|b|c|first | second\"]\n");
        assert_eq!(cfg.notes, vec!["a|b|c|first | second"]);
        let (cfg, w) = Config::parse("notes = oops\n");
        assert!(cfg.notes.is_empty());
        assert_eq!(w.len(), 1);

        // save preserves the rest of the file, like save_watch
        let dir = std::env::temp_dir().join(format!("witr-notes-test-{}", std::process::id()));
        let path = Config::path_under(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "refresh_secs = 3\nnotes = [\"old|x|y|stale\"]\n").unwrap();
        Config::save_notes_under(&dir, &["nginx|nginx|www|hello world".to_string()]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let (cfg, _) = Config::parse(&text);
        assert_eq!(cfg.notes, vec!["nginx|nginx|www|hello world"]);
        assert_eq!(cfg.refresh_secs, Some(3), "untouched key survives");
        assert_eq!(text.matches("notes =").count(), 1, "exactly one notes line");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn parse_watch_array_edge_cases() {
        // empty array, trailing comma, bare (unquoted) items
        let (cfg, w) = Config::parse("watch = []\n");
        assert!(cfg.watch.is_empty());
        assert!(w.is_empty());
        let (cfg, w) = Config::parse("watch = [\"a|b|c\",]\n");
        assert_eq!(cfg.watch, vec!["a|b|c"]);
        assert!(w.is_empty());
        let (cfg, w) = Config::parse("watch = [a|b|c]\n");
        assert_eq!(cfg.watch, vec!["a|b|c"]);
        assert!(w.is_empty());
        // not an array at all → warning, default kept
        let (cfg, w) = Config::parse("watch = oops\n");
        assert!(cfg.watch.is_empty());
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("not a string array"));
    }

    #[test]
    fn save_watch_roundtrips_and_preserves_the_rest() {
        let dir = std::env::temp_dir().join(format!("witr-cfg-test-{}", std::process::id()));
        let path = Config::path_under(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "# my config\nrefresh_secs = 7\nwatch_old = \"keep me\"\nwatch = [\"old|exe|u\"]\nnotify = true\n",
        )
        .unwrap();
        Config::save_watch_under(&dir, &["nginx|nginx|www".into()]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let (cfg, _) = Config::parse(&text);
        assert_eq!(cfg.watch, vec!["nginx|nginx|www"]);
        assert_eq!(cfg.refresh_secs, Some(7), "untouched key survives");
        assert_eq!(cfg.notify, Some(true));
        assert!(text.starts_with("# my config"), "comment survives");
        assert!(text.contains("keep me"), "similarly-named keys are untouched");
        assert!(!text.contains("old|exe|u"), "stale entry replaced");
        assert_eq!(text.matches("watch =").count(), 1, "exactly one watch line");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn parse_alert_keys_types_units_and_warnings() {
        let (cfg, w) = Config::parse(
            "\
alert_cpu = 80.5
alert_mem = 512
alert_psi = 10
alert_count = 3
alert_exec = notify-send hi
alert_webhook = \"http://127.0.0.1:9000/hook\"
alert_load = fast
alert_nope = 1
",
        );
        assert_eq!(cfg.alert_cpu, Some(80.5));
        assert_eq!(cfg.alert_mem, Some(512));
        assert_eq!(cfg.alert_psi, Some(10.0));
        assert_eq!(cfg.alert_count, Some(3));
        assert_eq!(cfg.alert_exec.as_deref(), Some("notify-send hi"));
        assert_eq!(cfg.alert_webhook.as_deref(), Some("http://127.0.0.1:9000/hook"));
        assert_eq!(cfg.alert_load, None, "bad number skipped");
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().any(|x| x.contains("alert_load") && x.contains("not a number")));
        assert!(w.iter().any(|x| x.contains("unknown key") && x.contains("alert_nope")));
        let (tok_cfg, tok_w) = Config::parse("serve_token = \"s3cr3t\"\n");
        assert_eq!(tok_cfg.serve_token.as_deref(), Some("s3cr3t"));
        assert!(tok_w.is_empty());
        let (sil_cfg, sil_w) = Config::parse("alert_silence = [\"backup=30m\", \"!cron\"]\n");
        assert_eq!(sil_cfg.alert_silence, vec!["backup=30m", "!cron"]);
        assert!(sil_w.is_empty());
        let (np_cfg, np_w) = Config::parse("alert_new_proc = [\"xmrig\", \"!cron\"]\n");
        assert_eq!(np_cfg.alert_new_proc, vec!["xmrig", "!cron"]);
        assert!(np_w.is_empty());
        let (bad_cfg, bad_w) = Config::parse("alert_silence = backup\n");
        assert!(bad_cfg.alert_silence.is_empty());
        assert!(bad_w.iter().any(|x| x.contains("alert_silence")));
    }

    #[test]
    fn parse_skips_bad_lines_and_reports() {
        let text = "\
refresh_secs = fast
sort = mem
notify = maybe
wat = 1
no_equals_here
";
        let (cfg, warnings) = Config::parse(text);
        assert_eq!(cfg.refresh_secs, None, "bad number skipped");
        assert_eq!(cfg.sort.as_deref(), Some("mem"));
        assert_eq!(cfg.notify, None, "bad bool skipped");
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("unknown key")));
        assert!(warnings.iter().any(|w| w.contains("not key = value")));
    }

    #[test]
    fn parse_tolerates_bare_values_and_missing_file() {
        // unquoted strings and ints work like quoted ones
        let (cfg, w) = Config::parse("refresh_secs = 2\nsort = mem\n");
        assert_eq!(cfg.refresh_secs, Some(2));
        assert_eq!(cfg.sort.as_deref(), Some("mem"));
        assert!(w.is_empty());
        // nothing set → all defaults
        assert_eq!(Config::parse("").0, Config::default());
    }

    #[test]
    fn path_lands_in_the_right_place() {
        let p = Config::path_under(&std::path::PathBuf::from("/home/u"));
        #[cfg(target_os = "macos")]
        assert_eq!(
            p,
            std::path::PathBuf::from("/home/u/Library/Application Support/witr-rs/config.toml")
        );
        #[cfg(target_os = "linux")]
        assert_eq!(p, std::path::PathBuf::from("/home/u/.config/witr-rs/config.toml"));
        #[cfg(windows)]
        assert_eq!(p, std::path::PathBuf::from("/home/u/AppData/Roaming/witr-rs/config.toml"));
    }
}
