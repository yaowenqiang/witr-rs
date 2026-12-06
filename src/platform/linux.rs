//! Linux: everything comes from procfs; container runtime CLIs and
//! systemctl are consulted best-effort for attribution.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::{FileOverview, LockEntry, Pid, Process, Socket, Source};
use crate::util::{now_unix, run_ok, strip_deleted_suffix};
use crate::platform::{Capabilities, PlatError, PlatResult, Platform, SystemStats, Users};

const CLK_TCK: f64 = 100.0; // kernel CONFIG_HZ userspace value on effectively all distros
const CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// One sweep's /proc/diskstats counters — the diff baseline for busy% and
/// IOPS (device → io_ticks_ms, reads, writes; plus when it was taken).
type DiskPrev = Option<(
    std::time::Instant,
    std::collections::HashMap<String, (u64, u64, u64)>,
)>;

pub struct Linux {
    users: Users,
    /// /proc/stat tick snapshot from the previous [`Linux::system_stats`]
    /// call — CPU% is a tick delta, so the first call reports no percents.
    prev_stat: std::cell::RefCell<Option<StatSnapshot>>,
    /// /proc/diskstats counters from the previous [`Linux::system_stats`]
    /// call — busy% and IOPS are wall-time deltas, same shape as prev_stat
    /// (device → io_ticks_ms, reads, writes; plus when it was taken).
    prev_disks: std::cell::RefCell<DiskPrev>,
}

impl Linux {
    pub fn new(users: Users) -> Self {
        Linux {
            users,
            prev_stat: std::cell::RefCell::new(None),
            prev_disks: std::cell::RefCell::new(None),
        }
    }

    fn boot_time(&self) -> Option<i64> {
        let stat = read_ok(Path::new("/proc/stat"))?;
        for line in stat.lines() {
            if let Some(v) = line.strip_prefix("btime ") {
                return v.trim().parse().ok();
            }
        }
        None
    }
}

fn read_ok(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn readlink_ok(p: &Path) -> Option<String> {
    std::fs::read_link(p).ok().map(|s| s.to_string_lossy().into_owned())
}

// ---------- system resources (system page 'y') ----------

/// One cpu line's tick buckets from /proc/stat: `idle` includes iowait,
/// everything else counts as busy.
#[derive(Debug, Clone, Copy, PartialEq)]
struct StatTicks {
    idle: u64,
    total: u64,
}

/// The aggregate `cpu` line plus every `cpuN` line of one /proc/stat read.
#[derive(Debug, Clone, Default, PartialEq)]
struct StatSnapshot {
    total: Option<StatTicks>,
    cores: Vec<StatTicks>,
}

/// Tick buckets for one cpu line ("12 0 345 6789 0 0 0 0 0 0").
fn sum_ticks(nums: &str) -> StatTicks {
    let mut vals = nums
        .split_whitespace()
        .filter_map(|v| v.parse::<u64>().ok());
    let user = vals.next().unwrap_or(0);
    let nice = vals.next().unwrap_or(0);
    let system = vals.next().unwrap_or(0);
    let idle = vals.next().unwrap_or(0);
    let iowait = vals.next().unwrap_or(0);
    let mut total = user + nice + system + idle + iowait;
    for extra in vals {
        total += extra;
    }
    StatTicks {
        idle: idle + iowait,
        total,
    }
}

/// (aggregate, per-core) from a /proc/stat body; the btime and intr lines
/// don't start with "cpu" and drop out naturally.
fn parse_stat_snapshot(text: &str) -> StatSnapshot {
    let mut snap = StatSnapshot::default();
    for line in text.lines() {
        let Some(body) = line.strip_prefix("cpu") else {
            continue;
        };
        if let Some(nums) = body.strip_prefix(' ') {
            snap.total = Some(sum_ticks(nums));
        } else if body.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Some((_, nums)) = body.split_once(' ') {
                snap.cores.push(sum_ticks(nums));
            }
        }
    }
    snap
}

/// Busy percent between two tick snapshots; None when no ticks elapsed
/// or the counters went backwards (cpu hotplug reordering — rare).
fn busy_between(prev: StatTicks, cur: StatTicks) -> Option<f64> {
    let d_total = cur.total.checked_sub(prev.total)?;
    let d_idle = cur.idle.checked_sub(prev.idle)?;
    (d_total > 0).then(|| (1.0 - d_idle as f64 / d_total as f64).clamp(0.0, 1.0) * 100.0)
}

/// (mem_used, mem_avail, mem_total, swap_used, swap_total) in KiB.
type MemInfoKb = (
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<u64>,
);

/// MemAvailable-based used (what free(1) reports) plus swap, from
/// /proc/meminfo — the avail figure feeds the absolute-floor
/// --alert-mem-avail-mb sentinel (a percentage threshold lies on big-RAM
/// boxes; "MB left" doesn't).
fn parse_meminfo(text: &str) -> MemInfoKb {
    let get_kb = |key: &str| -> Option<u64> {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
    };
    let mem_total = get_kb("MemTotal:");
    let avail = get_kb("MemAvailable:").or_else(|| get_kb("MemFree:"));
    let mem_used = mem_total.zip(avail).map(|(t, a)| t.saturating_sub(a));
    let swap_total = get_kb("SwapTotal:");
    let swap_free = get_kb("SwapFree:");
    let swap_used = swap_total.zip(swap_free).map(|(t, f)| t.saturating_sub(f));
    (mem_used, avail, mem_total, swap_used, swap_total)
}

/// `0.52 0.58 0.59 2/1234 5678` → (1, 5, 15-minute load averages).
fn parse_loadavg(text: &str) -> (Option<f64>, Option<f64>, Option<f64>) {
    let mut it = text.split_whitespace();
    (
        it.next().and_then(|v| v.parse().ok()),
        it.next().and_then(|v| v.parse().ok()),
        it.next().and_then(|v| v.parse().ok()),
    )
}

/// One /proc/pressure/<res> body: `some avg10=0.00 avg60=… total=…` plus
/// (usually) a `full …` line. cpu has no `full` line (a fully stalled CPU
/// can't exist) — reported 0. → (some, full) avg10 percents.
fn parse_psi_file(text: &str) -> (f64, f64) {
    let get_avg10 = |line: &str| -> Option<f64> {
        line.split_whitespace()
            .find(|f| f.starts_with("avg10="))
            .and_then(|f| f.strip_prefix("avg10="))
            .and_then(|v| v.parse().ok())
    };
    let mut out = (0.0, 0.0);
    for line in text.lines() {
        if line.starts_with("some ") {
            out.0 = get_avg10(line).unwrap_or(0.0);
        } else if line.starts_with("full ") {
            out.1 = get_avg10(line).unwrap_or(0.0);
        }
    }
    out
}

/// The three /proc/pressure reads → one [`super::PsiStats`]. Any missing
/// resource (pre-4.20 kernel, PSI disabled) leaves that resource zeroed;
/// all three missing still yields Some — the page then shows zeros rather
/// than hiding a section the kernel merely doesn't instrument.
fn read_psi() -> Option<super::PsiStats> {
    let read = |res: &str| -> (f64, f64) {
        read_ok(&Path::new("/proc/pressure").join(res))
            .map(|t| parse_psi_file(&t))
            .unwrap_or((0.0, 0.0))
    };
    let (cpu_some, cpu_full) = read("cpu");
    let (mem_some, mem_full) = read("memory");
    let (io_some, io_full) = read("io");
    Some(super::PsiStats {
        cpu_some,
        cpu_full,
        mem_some,
        mem_full,
        io_some,
        io_full,
    })
}

/// Hottest readable sensor under /sys/class/hwmon: tempN_input
/// (millidegrees) labeled by tempN_label, else the chip's `name` file,
/// else "hwmon<i>". The kernel only exposes what drivers publish — this
/// needs no root and covers the common x86/ARM server parts.
fn thermal_sensor() -> Option<(String, f64)> {
    let mut best: Option<(String, f64)> = None;
    let mut chips: Vec<PathBuf> = std::fs::read_dir("/sys/class/hwmon")
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    chips.sort();
    for chip in chips {
        let chip_name = std::fs::read_to_string(chip.join("name"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let mut temps: Vec<PathBuf> = match std::fs::read_dir(&chip) {
            Ok(d) => d.flatten().map(|e| e.path()).collect(),
            Err(_) => continue,
        };
        temps.sort();
        for t in temps {
            let Some(name) = t.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(idx) = name.strip_prefix("temp").and_then(|r| r.strip_suffix("_input")) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&t) else {
                continue;
            };
            let Ok(milli) = text.trim().parse::<i64>() else {
                continue;
            };
            let label = std::fs::read_to_string(chip.join(format!("temp{idx}_label")))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| {
                    if chip_name.is_empty() {
                        format!("hwmon{idx}")
                    } else {
                        chip_name.clone()
                    }
                });
            let c = milli as f64 / 1000.0;
            if best.as_ref().is_none_or(|(_, bc)| c > *bc) {
                best = Some((label, c));
            }
        }
    }
    best
}

/// /proc/net/dev → cumulative per-interface counters. Two header lines,
/// then `iface: rx_bytes …` with tx_bytes as the 9th whitespace field
/// (index 8 after the iface piece). Loopback drops out — intra-machine
/// traffic would double count a throughput alert. The rx/tx drop+error
/// counters (rx field 3, tx field 11) ride along for the drop sentinel.
fn parse_net_dev(text: &str) -> Vec<super::NicCounters> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let (Ok(rx), Ok(tx)) = (fields[0].parse::<u64>(), fields[8].parse::<u64>()) else {
            continue;
        };
        // the 16-counter kernel layout: rx errs/drop at 2/3, tx at 10/11.
        // Missing fields (ancient kernels?) fall back to 0 rather than
        // dropping the interface's byte counters.
        let num = |i: usize| fields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        out.push(super::NicCounters {
            name: iface.to_string(),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_drops: num(2) + num(3),
            tx_drops: num(10) + num(11),
        });
    }
    out
}

/// /proc/net/snmp → cumulative TCP RetransSegs since boot. Two lines per
/// protocol (header, then values): find the `Tcp:` header, index the
/// `RetransSegs` column by name, read the same column from the value line.
/// The sentinel diffs it into segments/s — the top cause of "the network
/// got slow" that load and PSI never see.
fn parse_snmp_retrans(text: &str) -> Option<u64> {
    let mut cols: Option<usize> = None;
    for line in text.lines() {
        let Some((proto, rest)) = line.split_once(':') else {
            continue;
        };
        if proto.trim() != "Tcp" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        match cols {
            None => {
                cols = fields.iter().position(|f| *f == "RetransSegs");
            }
            Some(i) => return fields.get(i).and_then(|v| v.parse::<u64>().ok()),
        }
    }
    None
}

/// /proc/vmstat's `oom_kill N` line — the host-wide kernel OOM kill total
/// since boot, cgroup kills included (the counter lives in the same
/// per-NUMA accounting as the alloc stalls that caused it). The
/// --alert-oom sentinel diffs it into a trailing-window kill count.
fn parse_vmstat_oom(text: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        l.strip_prefix("oom_kill ")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

/// Service cgroup resources: walk /sys/fs/cgroup/system.slice/*.service
/// and read memory.current + cpu.stat's usage_usec per unit — pure file
/// reads, no systemd CLI (the slice directory name IS the unit name).
/// Only cgroup v2; empty on v1 or when nothing is populated.
/// The owning systemd unit for a cgroup path: a middle `.service`
/// segment ("/system.slice/prometheus.service/libpod-x.scope" →
/// "prometheus.service"). The leaf never counts — a plain unit path
/// (nginx.service) would otherwise attribute to itself. Pure.
fn cgroup_owner_unit(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let body = segs.get(..segs.len().saturating_sub(1))?;
    body.iter()
        .find(|s| s.ends_with(".service"))
        .map(|s| s.to_string())
}

/// Per-service cgroup disk I/O resolved per device — (unit → [(device,
/// read, write)]) from each unit's io.stat, the major:minor prefixes
/// matched against /proc/diskstats into kernel device names (the
/// container attribution's twin at the service layer). Linux cgroup v2
/// only; empty elsewhere.
pub fn service_cgroup_io_by_device()
-> std::collections::HashMap<String, Vec<crate::model::ContainerDeviceIo>> {
    let names = device_name_map();
    let mut out = std::collections::HashMap::new();
    let root = std::path::Path::new("/sys/fs/cgroup/system.slice");
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(unit) = fname.to_str() else {
            continue;
        };
        if !unit.ends_with(".service") {
            continue;
        }
        let Some(text) = read_ok(&entry.path().join("io.stat")) else {
            continue;
        };
        let devices = parse_io_stat_devices(&text, &names);
        if !devices.is_empty() {
            out.insert(
                unit.to_string(),
                devices
                    .into_iter()
                    .map(|(d, r, w)| crate::model::ContainerDeviceIo {
                        device: d,
                        read_bytes: r,
                        write_bytes: w,
                    })
                    .collect(),
            );
        }
    }
    out
}

/// pid → owning systemd unit: the cgroup path's LAST `.service`
/// segment — the leaf for a unit's own processes
/// (/system.slice/nginx.service → nginx.service), the middle segment
/// for a unit's containers (/system.slice/prometheus.service/libpod-x.scope
/// → prometheus.service). One /proc walk, the Services-connections
/// matrix's attribution layer.
pub fn pid_service_map() -> std::collections::HashMap<Pid, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let Some(cg) = read_ok(&entry.path().join("cgroup")) else {
            continue;
        };
        let Some(path) = cg.lines().find_map(|l| l.strip_prefix("0::")) else {
            continue;
        };
        let unit = path
            .trim()
            .split('/')
            .rev()
            .find(|seg| seg.ends_with(".service"));
        if let Some(unit) = unit {
            out.insert(pid, unit.to_string());
        }
    }
    out
}

/// Per-service cgroup disk I/O: (unit → cumulative read/write bytes)
/// from each unit's io.stat — the --services IO column's raw input and
/// the --alert-service-io sentinel's counter sweep. Linux cgroup v2
/// only; empty elsewhere.
pub fn service_cgroup_io() -> std::collections::HashMap<String, (u64, u64)> {
    let mut out = std::collections::HashMap::new();
    let root = std::path::Path::new("/sys/fs/cgroup/system.slice");
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(unit) = fname.to_str() else {
            continue;
        };
        if !unit.ends_with(".service") {
            continue;
        }
        let Some(text) = read_ok(&entry.path().join("io.stat")) else {
            continue;
        };
        let (r, w) = parse_io_stat(&text);
        if r > 0 || w > 0 {
            out.insert(unit.to_string(), (r, w));
        }
    }
    out
}

/// Container id (12 chars) → owning unit, from the container processes'
/// cgroup paths — the same walk the pressure sweep does, but keyed for
/// the Containers page's Service column.
pub fn container_service_map() -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(_pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let Some(cg) = read_ok(&entry.path().join("cgroup")) else {
            continue;
        };
        let Some(path) = cg.lines().find_map(|l| l.strip_prefix("0::")) else {
            continue;
        };
        let path = path.trim();
        let Some((runtime, id)) = classify_cgroup(path) else {
            continue;
        };
        // a plain systemd unit classification is not a container
        if runtime == "systemd" {
            continue;
        }
        let Some(unit) = cgroup_owner_unit(path) else {
            continue;
        };
        let key: String = id.chars().take(12).collect();
        out.entry(key).or_insert(unit);
    }
    out
}

pub fn service_cgroup_resources() -> std::collections::HashMap<String, (u64, u64)> {
    let mut out = std::collections::HashMap::new();
    let root = std::path::Path::new("/sys/fs/cgroup/system.slice");
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(unit) = fname.to_str() else {
            continue;
        };
        if !unit.ends_with(".service") {
            continue;
        }
        let mem = std::fs::read_to_string(entry.path().join("memory.current"))
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok());
        let cpu = std::fs::read_to_string(entry.path().join("cpu.stat"))
            .ok()
            .and_then(|t| parse_cgroup_cpu_stat(&t));
        if let (Some(m), Some(c)) = (mem, cpu) {
            out.insert(unit.to_string(), (m, c));
        }
    }
    out
}

/// `cpu.stat`'s cumulative `usage_usec` line — the first line in practice,
/// matched by key so field reordering can't break it. `None` when the
/// file has no usable usage_usec.
fn parse_cgroup_cpu_stat(text: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        l.strip_prefix("usage_usec")
            .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
    })
}

/// The deleted-but-held walk (Linux): every /proc/<pid>/fd link whose
/// target ends in " (deleted)" stats through to the inode for a real
/// size, deduped by (device, inode) — two processes holding the same
/// deleted file count its bytes once, both named. Size desc; a hold
/// whose stat fails (permission, gone) skips silently.
// unix-only body: the dev/ino dedup reads MetadataExt, which doesn't
// exist off unix (linux.rs compiles on every target — flat module tree)
#[cfg(target_os = "linux")]
fn deleted_files_walk() -> Vec<super::DeletedFile> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let mut out: Vec<super::DeletedFile> = Vec::new();
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let proc_name = std::fs::read_to_string(entry.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy().to_string();
            let Some(path) = target.strip_suffix(" (deleted)") else {
                continue;
            };
            let Ok(md) = std::fs::metadata(PathBuf::from(&fd.path())) else {
                continue;
            };
            if !seen.insert((md.dev(), md.ino())) {
                continue;
            }
            out.push(super::DeletedFile {
                pid,
                name: if proc_name.is_empty() {
                    "?".into()
                } else {
                    proc_name.clone()
                },
                path: path.to_string(),
                size_mb: md.size() / 1024 / 1024,
            });
        }
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.size_mb));
    out
}

/// /proc/diskstats rows for real block devices — `(device, io_ticks_ms,
/// reads, writes, in_flight)`. Loop/ram/floppy pseudo-devices are skipped
/// (they never hold interesting IO); partitions are dropped by the
/// caller, which knows the full device-name set.
fn parse_diskstats(text: &str) -> Vec<(String, u64, u64, u64, u32)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 14 {
                return None;
            }
            let name = f[2];
            if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("fd") {
                return None;
            }
            Some((
                name.to_string(),
                f[12].parse().ok()?, // io_ticks_ms: wall time with IO in flight
                f[3].parse().ok()?,  // reads completed
                f[7].parse().ok()?,  // writes completed
                f[11].parse().ok()?, // requests issued but not completed
            ))
        })
        .collect()
}

/// One kernel-log line → the OOM victim it names: "nginx (pid 1234)".
/// Matches the classic "Out of memory: Killed process 1234 (nginx)
/// total-vm:…" anywhere in the line (journal prefixes and oom-report
/// wrappers vary by kernel); everything else is None.
fn parse_oom_victim(line: &str) -> Option<String> {
    let i = line.find("Killed process ")?;
    let rest = &line[i + "Killed process ".len()..];
    let mut it = rest.split_whitespace();
    let pid = it.next()?;
    let name = it
        .next()
        .unwrap_or("?")
        .trim_start_matches('(')
        .trim_end_matches([')', ',']);
    Some(format!("{name} (pid {pid})"))
}

/// Drop partition rows (vda1) whose whole device (vda) also reported —
/// the device row is the one that answers "which disk is busy".
fn drop_partitions(
    mut rows: Vec<(String, u64, u64, u64, u32)>,
) -> Vec<(String, u64, u64, u64, u32)> {
    let names: std::collections::HashSet<String> =
        rows.iter().map(|(n, ..)| n.clone()).collect();
    rows.retain(|(n, ..)| {
        // a partition's parent is the name minus its suffix: trailing
        // digits (vda1) or "p<digits>" (nvme0n1p1)
        let base1 = n.trim_end_matches(|c: char| c.is_ascii_digit());
        let base2 = base1.strip_suffix('p').unwrap_or(base1);
        let is_partition =
            |base: &str| base != n.as_str() && names.contains(base);
        !is_partition(base1) && !is_partition(base2)
    });
    rows
}

/// cpu.stat's `throttled_usec <n>` line → n. This cgroup's tasks spent
/// that many microseconds runnable-but-stopped by the CFS quota — the
/// "container is slow but CPU looks idle" signature.
fn parse_cpu_stat_throttled(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("throttled_usec"))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
}

/// cgroup io.stat → (cumulative rbytes, wbytes) summed across every
/// device line. Lines are `<major:minor> rbytes=N wbytes=N rios=N wios=N`;
/// the root group sometimes prints bare "(unknown)" rows with no counters
/// — skipped like any line without the tokens.
fn parse_io_stat(text: &str) -> (u64, u64) {
    let grab = |line: &str, key: &str| -> u64 {
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mut read = 0u64;
    let mut write = 0u64;
    for line in text.lines() {
        read += grab(line, "rbytes=");
        write += grab(line, "wbytes=");
    }
    (read, write)
}

/// cgroup io.stat → per-device (name, rbytes, wbytes), the `major:minor`
/// prefixes resolved through the diskstats name map. Devices that don't
/// map (dm-crypt anonymous pools and friends) keep the raw `major:minor`
/// string — the attribution is still true, just less pretty.
fn parse_io_stat_devices(
    text: &str,
    names: &std::collections::HashMap<(u64, u64), String>,
) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(devt) = it.next() else {
            continue;
        };
        let Some((maj, min)) = devt.split_once(':') else {
            continue;
        };
        let (Ok(maj), Ok(min)) = (maj.parse::<u64>(), min.parse::<u64>()) else {
            continue;
        };
        let grab = |key: &str| -> u64 {
            it.clone()
                .find_map(|tok| tok.strip_prefix(key))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let (r, w) = (grab("rbytes="), grab("wbytes="));
        if r == 0 && w == 0 {
            continue;
        }
        let name = names
            .get(&(maj, min))
            .cloned()
            .unwrap_or_else(|| devt.to_string());
        out.push((name, r, w));
    }
    out
}

/// /proc/diskstats → (major, minor) → name — every row, partitions
/// included: a container's io.stat can name either the whole device or a
/// partition, and attribution needs the exact match, not the family.
fn device_name_map() -> std::collections::HashMap<(u64, u64), String> {
    let mut map = std::collections::HashMap::new();
    let Some(text) = read_ok(Path::new("/proc/diskstats")) else {
        return map;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (Ok(maj), Ok(min)) = (f[0].parse::<u64>(), f[1].parse::<u64>()) else {
            continue;
        };
        map.insert((maj, min), f[2].to_string());
    }
    map
}

/// memory.events' `oom_kill <n>` line → n. Exact-prefix match — memory
/// events also carries a bare `oom` counter (hits without kills) that
/// must not satisfy this.
fn parse_memory_events_oom(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("oom_kill"))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
}

/// Per-container cgroup pressure (see [`super::container_pressure`]). One
/// /proc sweep finds each container's cgroup path via its first visible
/// pid ([`classify_cgroup`] does the id extraction), then cpu.stat and
/// memory.events are read per unique path — a handful of file reads, no
/// runtime CLI involved. Keys are 12-char id prefixes, matching what
/// `stats --format {{.ID}}` hands the stats merge.
pub fn container_pressure_cgroup() -> std::collections::HashMap<String, super::ContainerPressure>
{
    let mut cg_paths: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return std::collections::HashMap::new();
    };
    for entry in entries.flatten() {
        let Ok(_pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let Some(cg) = read_ok(&entry.path().join("cgroup")) else {
            continue;
        };
        let Some(path) = cg.lines().find_map(|l| l.strip_prefix("0::")) else {
            continue;
        };
        let Some((_, id)) = classify_cgroup(path.trim()) else {
            continue;
        };
        let key: String = id.chars().take(12).collect();
        cg_paths.entry(key).or_insert_with(|| path.trim().to_string());
    }
    let disk_names = device_name_map();
    let mut out = std::collections::HashMap::new();
    for (id, path) in cg_paths {
        let root = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
        let throttled_usec = read_ok(&root.join("cpu.stat"))
            .and_then(|t| parse_cpu_stat_throttled(&t))
            .unwrap_or(0);
        let oom_kills = read_ok(&root.join("memory.events"))
            .and_then(|t| parse_memory_events_oom(&t))
            .unwrap_or(0);
        let io_text = read_ok(&root.join("io.stat"));
        let (io_read, io_write) = io_text
            .as_deref()
            .map(parse_io_stat)
            .unwrap_or((0, 0));
        let io_by_device = io_text
            .as_deref()
            .map(|t| parse_io_stat_devices(t, &disk_names))
            .unwrap_or_default();
        if throttled_usec > 0
            || oom_kills > 0
            || io_read > 0
            || io_write > 0
            || !io_by_device.is_empty()
        {
            out.insert(
                id,
                super::ContainerPressure {
                    throttled_usec,
                    oom_kills,
                    io_read,
                    io_write,
                    io_by_device,
                },
            );
        }
    }
    out
}

/// ss's humanized byte counters ("12.3M", "1.5G" — current iproute2
/// prints raw integers, older ones suffix) → bytes.
fn parse_ss_human_bytes(v: &str) -> Option<u64> {
    let cut = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(v.len());
    let n: f64 = v[..cut].parse().ok()?;
    let mult = match v[cut..].trim() {
        "K" | "Ki" | "kB" => 1024.0,
        "M" | "Mi" | "MB" => 1_048_576.0,
        "G" | "Gi" | "GB" => 1_073_741_824.0,
        _ => return None,
    };
    Some((n * mult) as u64)
}

/// One `ss -tinp` record (the socket line plus its tab-indented tcp_info
/// continuation) → (owning pids, inode, cumulative bytes). Attribution
/// comes from `users:(("name",pid=N,fd=M))` — every listed pid holds a
/// descriptor on the socket (forked servers share it, so the bytes count
/// for each). Bytes are `bytes_sent` + `bytes_received` from tcp_info:
/// raw integers on current iproute2, humanized ("12.3M") accepted too.
fn parse_ss_net_record(record: &str) -> (Vec<Pid>, Option<u64>, Option<u64>) {
    let mut pids = Vec::new();
    for rest in record.split("pid=") {
        // a pid= token only counts inside a users:(...) group — the token
        // is always followed by digits then ,fd= or )}
        let digits: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() || !rest[digits.len()..].starts_with(",fd=") {
            continue;
        }
        if let Ok(pid) = digits.parse::<Pid>() {
            if pid > 0 && !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    let mut inode = None;
    for tok in record.split_whitespace() {
        if let Some(n) = tok.strip_prefix("inode:") {
            inode = n.parse::<u64>().ok();
            break;
        }
    }
    let grab = |key: &str| -> Option<u64> {
        for tok in record.split_whitespace() {
            if let Some(v) = tok.strip_prefix(key) {
                return v.parse::<u64>().ok().or_else(|| parse_ss_human_bytes(v));
            }
        }
        None
    };
    let bytes = match (grab("bytes_sent:"), grab("bytes_received:")) {
        (Some(s), Some(r)) => Some(s + r),
        _ => None,
    };
    (pids, inode, bytes)
}

/// Per-pid cumulative TCP bytes from one `ss -Htinp` sweep (sent +
/// received; the caller diffs two sweeps into a throughput). Sockets ss
/// couldn't attribute (`-p` needs privileges for other users) fall back
/// to the /proc fd inode map. `None` when ss(8) is missing — everything
/// downstream stays unset, like nvidia-smi's absence.
pub(crate) fn ss_net_bytes() -> Option<HashMap<Pid, u64>> {
    let text = run_ok("ss", &["-Htinp"], CMD_TIMEOUT)?;
    // group physical lines into records: a line not starting with
    // whitespace begins a socket; tab-indented lines continue it
    let mut owned: Vec<String> = Vec::new();
    let mut pending = String::new();
    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            if !pending.is_empty() {
                pending.push(' ');
                pending.push_str(line.trim());
            }
        } else {
            if !pending.is_empty() {
                owned.push(std::mem::take(&mut pending));
            }
            pending = line.to_string();
        }
    }
    if !pending.is_empty() {
        owned.push(pending);
    }
    let mut out: HashMap<Pid, u64> = HashMap::new();
    let mut inode_map: Option<HashMap<u64, Pid>> = None;
    for record in &owned {
        let (pids, inode, bytes) = parse_ss_net_record(record);
        let Some(bytes) = bytes else {
            continue; // LISTEN sockets and the like carry no byte counters
        };
        if !pids.is_empty() {
            for pid in pids {
                *out.entry(pid).or_insert(0) += bytes;
            }
        } else if let Some(ino) = inode {
            let map = inode_map.get_or_insert_with(inode_owner_map);
            if let Some(pid) = map.get(&ino).copied() {
                *out.entry(pid).or_insert(0) += bytes;
            }
        }
    }
    Some(out)
}

/// The /proc/<pid>/stat fields witr uses. comm may contain spaces and
/// parentheses, so the parse cuts at the LAST ')' — everything after it is
/// field 3+ of stat(5), indexed here by the canonical field number.
#[derive(Debug, Clone)]
pub struct StatInfo {
    pub comm: String,
    /// field 4: parent pid
    pub ppid: Pid,
    /// field 3: state letter (R/S/D/Z/T)
    pub state: char,
    /// field 5: process group id
    pub pgid: Pid,
    /// field 6: session id (the session leader's pid)
    pub sid: Pid,
    /// field 7: controlling terminal as a dev_t (0 = none)
    pub tty_nr: u64,
    /// field 22: start time in clock ticks since boot
    pub starttime: u64,
    /// fields 14+15: utime + stime in clock ticks
    pub cpu_ticks: u64,
    /// field 24: resident set size in pages
    pub rss_pages: u64,
    /// field 20: live thread count (nlwp)
    pub num_threads: u32,
}

/// /proc/<pid>/status's `VmSwap: <n> kB` line → KiB. One extra read per
/// pid on the listing: the price of answering "who is actually sitting in
/// swap" — the machine-level swap percent never names a culprit.
fn parse_status_vmswap(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("VmSwap:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
}

fn parse_stat(raw: &str) -> Option<StatInfo> {
    let rparen = raw.rfind(')')?;
    let comm = raw[raw.find('(')? + 1..rparen].to_string();
    let rest = raw[rparen + 2..].split_whitespace().collect::<Vec<_>>();
    // rest[i] = field i+3: rest[0]=state(3) rest[1]=ppid(4) rest[2]=pgid(5)
    // rest[3]=sid(6) rest[4]=tty_nr(7) rest[11]=utime(14) rest[12]=stime(15)
    // rest[17]=num_threads(20) rest[19]=starttime(22) rest[21]=rss(24, pages)
    let state = rest.first()?.chars().next()?;
    let ppid: Pid = rest.get(1)?.parse().ok()?;
    let pgid: Pid = rest.get(2)?.parse().unwrap_or(0);
    let sid: Pid = rest.get(3)?.parse().unwrap_or(0);
    let tty_nr: u64 = rest.get(4)?.parse().unwrap_or(0);
    let starttime: u64 = rest.get(19)?.parse().ok()?;
    let utime: u64 = rest.get(11)?.parse().unwrap_or(0);
    let stime: u64 = rest.get(12)?.parse().unwrap_or(0);
    let rss: i64 = rest.get(21)?.parse().unwrap_or(0);
    let num_threads: u32 = rest.get(17)?.parse().unwrap_or(0);
    Some(StatInfo {
        comm,
        ppid,
        state,
        pgid,
        sid,
        tty_nr,
        starttime,
        cpu_ticks: utime + stime,
        rss_pages: rss.max(0) as u64,
        num_threads,
    })
}

/// Decode a /proc stat tty_nr (a dev_t) into the short terminal name ps
/// prints: pts/N (major 136), ttyN (major 4), tty/console (major 5),
/// otherwise dev(major:minor). 0 = no controlling terminal → "-".
fn tty_name(tty_nr: u64) -> String {
    if tty_nr == 0 {
        return "-".to_string();
    }
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    match major {
        136 => format!("pts/{minor}"),
        4 => format!("tty{minor}"),
        // /dev/tty (5:0), /dev/console (5:1); other major-5 minors are
        // oddballs (ptmx…) — keep the dev() literal
        5 if minor == 0 => "tty".to_string(),
        5 if minor == 1 => "console".to_string(),
        _ => format!("dev({major}:{minor})"),
    }
}

fn parse_uid_from_status(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            // real, effective, saved, fs
            return v.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

fn socket_state_name(st: &str, proto: &str) -> String {
    // /proc/net/tcp6 carries the same state codes as tcp — strip the
    // family suffix so the map covers both; otherwise every tcp6 state
    // (LISTEN included) falls through to the udp catch-all.
    match (proto.strip_suffix('6').unwrap_or(proto), st) {
        ("tcp", "01") => "ESTABLISHED".into(),
        ("tcp", "02") => "SYN_SENT".into(),
        ("tcp", "03") => "SYN_RECV".into(),
        ("tcp", "04") => "FIN_WAIT1".into(),
        ("tcp", "05") => "FIN_WAIT2".into(),
        ("tcp", "06") => "TIME_WAIT".into(),
        ("tcp", "07") => "CLOSE".into(),
        ("tcp", "08") => "CLOSE_WAIT".into(),
        ("tcp", "0A") => "LISTEN".into(),
        ("tcp", _) => format!("0x{}", st),
        _ => "UNCONNECTED".into(),
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn hex_v4(s: &str) -> Option<String> {
    let b = hex_bytes(s)?;
    if b.len() != 4 {
        return None;
    }
    // /proc/net/tcp stores IPv4 little-endian.
    Some(format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0]))
}

fn hex_v6(s: &str) -> Option<String> {
    if s.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in s.as_bytes().chunks(8).enumerate() {
        let cs = std::str::from_utf8(chunk).ok()?;
        let b = hex_bytes(cs)?;
        // Each 32-bit word is stored little-endian.
        bytes[i * 4..i * 4 + 4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
    }
    Some(
        std::net::Ipv6Addr::from(bytes)
            .to_string(),
    )
}

/// One line of /proc/net/{tcp,udp}[6] (minus the header).
fn parse_net_entry(line: &str, proto: &str) -> Option<(String, u16, String, String, u64)> {
    // local remote state ... inode is the 10th column.
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 10 {
        return None;
    }
    let (local, rem) = (cols[1], cols[2]);
    let (lip, lport) = local.split_once(':')?;
    let lport = u16::from_str_radix(lport, 16).ok()?;
    let local_addr = if proto.ends_with('6') {
        hex_v6(lip)?
    } else {
        hex_v4(lip)?
    };
    let state = socket_state_name(cols[3], proto);
    let inode: u64 = cols[9].parse().ok()?;
    Some((local_addr, lport, rem.to_string(), state, inode))
}

fn read_socket_table(proto: &str) -> Vec<(String, u16, String, String, u64)> {
    let path = format!("/proc/net/{}", proto);
    let Some(text) = read_ok(Path::new(&path)) else {
        return Vec::new();
    };
    text.lines()
        .skip(1)
        .filter_map(|l| parse_net_entry(l, proto))
        .collect()
}

/// remote column + inode + owner map → finished Socket.
fn build_socket(
    proto: &str,
    addr: String,
    port: u16,
    rem: String,
    state: String,
    inode: u64,
    owners: &HashMap<u64, Pid>,
) -> Socket {
    let (peer_addr, peer_port) = match rem.split_once(':') {
        Some((ip, pt)) => {
            let pt = u16::from_str_radix(pt, 16).unwrap_or(0);
            let ip = if proto.ends_with('6') {
                hex_v6(ip)
            } else {
                hex_v4(ip)
            };
            match ip {
                Some(ip) if pt != 0 => (Some(ip), Some(pt)),
                _ => (None, None),
            }
        }
        None => (None, None),
    };
    Socket {
        proto: proto.to_string(),
        local_addr: addr,
        local_port: port,
        peer_addr,
        peer_port,
        state,
        pid: owners.get(&inode).copied(),
    }
}

/// inode -> pid, from /proc/<pid>/fd/* links ("socket:[inode]").
fn inode_owner_map() -> HashMap<u64, Pid> {
    let mut map = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in procs.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue; // other user's process without root
        };
        for fd in fds.flatten() {
            if let Some(target) = readlink_ok(&fd.path()) {
                if let Some(inode) = target
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse().ok())
                {
                    map.insert(inode, pid);
                }
            }
        }
    }
    map
}

/// One /proc/locks row:
/// `1: FLOCK ADVISORY WRITE 4242 00:1f:12345 0 EOF` →
/// (id, kind, mode, pid, device:inode).
fn parse_proc_lock_line(line: &str) -> Option<(String, String, String, Pid, String)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    Some((
        f[0].trim_end_matches(':').to_string(),
        f[1].to_string(),
        f[3].to_string(),
        f[4].parse().ok()?,
        f[5].to_string(),
    ))
}

fn comm_of(pid: Pid) -> String {
    read_ok(Path::new(&format!("/proc/{}/comm", pid)))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Fast pid sweep for the brief-process poller: one /proc readdir, no
/// per-pid stat parsing. None never happens on Linux (empty table is a
/// valid answer).
pub(crate) fn all_pids() -> Option<Vec<Pid>> {
    let dirs = std::fs::read_dir("/proc").ok()?;
    let mut out = Vec::new();
    for d in dirs.flatten() {
        if let Ok(pid) = d.file_name().to_string_lossy().parse::<Pid>() {
            if pid > 0 {
                out.push(pid);
            }
        }
    }
    Some(out)
}

/// Process name for the brief-process poller — one /proc/<pid>/comm read.
pub(crate) fn comm_for(pid: Pid) -> Option<String> {
    let comm = comm_of(pid);
    (!comm.is_empty()).then_some(comm)
}

/// Read cumulative disk counters out of a /proc/<pid>/io file into `p`.
/// Missing keys / unreadable file leave the fields untouched (None).
fn fill_io_from_proc(io_path: &Path, p: &mut Process) {
    let Ok(io) = std::fs::read_to_string(io_path) else {
        return;
    };
    for line in io.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            let val = v.trim().parse().ok();
            match k {
                "read_bytes" => p.io_read_bytes = val,
                "syscr" => p.io_read_ops = val,
                "write_bytes" => p.io_write_bytes = val,
                "syscw" => p.io_write_ops = val,
                _ => {}
            }
        }
    }
}

/// (open fds, soft "Max open files" limit) from procfs. None when either
/// file is unreadable (other user's process without root).
fn fd_usage(pid: Pid) -> Option<(u64, u64)> {
    let used = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as u64;
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).ok()?;
    let soft = parse_max_open_files(&limits)?;
    Some((used, soft))
}

/// Soft limit from a /proc/<pid>/limits "Max open files" row:
/// `Max open files  1024  4096  1048576` → fields[3].
fn parse_max_open_files(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    line.split_whitespace().nth(3)?.parse().ok()
}

/// fd link targets worth showing in the "all open files" view: real files
/// on disk, not kernel-internal handles (sockets, pipes, eventfds, memfds,
/// procfs/sysfs bookkeeping, terminals).
fn open_file_target(target: &str) -> bool {
    !(target.starts_with("socket:[")
        || target.starts_with("pipe:[")
        || target.starts_with("anon_inode:")
        || target.starts_with("/memfd:")
        || target.starts_with("/proc/")
        || target.starts_with("/sys/")
        || target == "/dev/null"
        || target.starts_with("/dev/tty")
        || target.starts_with("/dev/pts/"))
}

/// R/W/RW from the O_ACCMODE bits in /proc/<pid>/fdinfo/<fd>; "" when the
/// fdinfo isn't readable.
fn fdinfo_access(pid: Pid, fd: &str) -> String {
    let Ok(data) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else {
        return String::new();
    };
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("flags:") {
            if let Ok(flags) = i64::from_str_radix(rest.trim(), 8) {
                return match flags & 3 {
                    0 => "R",
                    1 => "W",
                    2 => "RW",
                    _ => "",
                }
                .into();
            }
        }
    }
    String::new()
}

/// Inode of `path` — std has no portable inode, so this is unix-only; the
/// module type-checks everywhere, hence the cfg pair.
fn inode_of(path: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// inode -> path map for one pid's fd table, cached per scan. /proc/locks
/// emits device:inode but its device numbering doesn't always match what
/// userspace stat returns, so matching is on the inode alone (collisions
/// across filesystems are vanishingly rare).
fn fd_inode_paths(
    pid: Pid,
    cache: &mut HashMap<Pid, HashMap<String, String>>,
) -> &HashMap<String, String> {
    cache.entry(pid).or_insert_with(|| {
        let mut m = HashMap::new();
        if let Ok(fds) = std::fs::read_dir(format!("/proc/{}/fd", pid)) {
            for fd in fds.flatten() {
                if let Some(target) = readlink_ok(&fd.path()) {
                    if let Some(ino) = inode_of(std::path::Path::new(&target)) {
                        m.insert(ino.to_string(), target);
                    }
                }
            }
        }
        m
    })
}

impl Platform for Linux {
    fn name(&self) -> &'static str {
        "linux"
    }

    fn file_overview(&self, pid: Pid) -> FileOverview {
        FileOverview {
            files: self.open_files(pid),
            locks: self.list_locks(Some(pid)),
            fd_usage: fd_usage(pid),
        }
    }

    fn fd_count(&self, pid: Pid) -> Option<u64> {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .ok()
            .map(|d| d.count() as u64)
    }

    fn fd_counts(&self) -> Option<std::collections::HashMap<Pid, u64>> {
        let mut out = std::collections::HashMap::new();
        let dirs = std::fs::read_dir("/proc").ok()?;
        for d in dirs.flatten() {
            let Ok(pid) = d.file_name().to_string_lossy().parse::<Pid>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            if let Some(n) = self.fd_count(pid) {
                out.insert(pid, n);
            }
        }
        Some(out)
    }

    fn list_all_open_files(&self) -> Vec<LockEntry> {
        let mut out = Vec::new();
        let mut comms: HashMap<Pid, String> = HashMap::new();
        let Ok(dirs) = std::fs::read_dir("/proc") else {
            return out;
        };
        for d in dirs.flatten() {
            let Ok(pid) = d.file_name().to_string_lossy().parse::<Pid>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue; // permission denied or the process just exited
            };
            for fd in fds.flatten() {
                let Some(target) = readlink_ok(&fd.path()) else {
                    continue;
                };
                if !open_file_target(&target) {
                    continue;
                }
                let fdnum = fd.file_name().to_string_lossy().to_string();
                let owner = comms.entry(pid).or_insert_with(|| comm_of(pid)).clone();
                out.push(LockEntry {
                    id: fdnum.clone(),
                    kind: "OPEN".into(),
                    mode: fdinfo_access(pid, &fdnum),
                    pid: Some(pid),
                    owner,
                    path: target,
                });
            }
        }
        out
    }

    fn list_locks(&self, pid: Option<Pid>) -> Vec<LockEntry> {
        let Some(text) = read_ok(Path::new("/proc/locks")) else {
            return Vec::new();
        };
        let mut fd_cache: HashMap<Pid, HashMap<String, String>> = HashMap::new();
        let mut comm_cache: HashMap<Pid, String> = HashMap::new();
        text.lines()
            .filter_map(|line| {
                let (id, kind, mode, holder, dev_inode) = parse_proc_lock_line(line)?;
                if let Some(want) = pid {
                    if holder != want {
                        return None;
                    }
                }
                // resolve the holder's fd table only for the locks we keep
                let inode = dev_inode.rsplit(':').next().unwrap_or(&dev_inode);
                let path = fd_inode_paths(holder, &mut fd_cache)
                    .get(inode)
                    .cloned()
                    .unwrap_or(dev_inode);
                let owner = comm_cache
                    .entry(holder)
                    .or_insert_with(|| comm_of(holder))
                    .clone();
                Some(LockEntry {
                    id,
                    kind,
                    mode,
                    pid: Some(holder),
                    owner,
                    path,
                })
            })
            .collect()
    }


    fn capabilities(&self) -> Capabilities {
        Capabilities {
            file_lookup: true,
            env: true,
        }
    }

    fn list_processes(&self) -> PlatResult<Vec<Process>> {
        let btime = self
            .boot_time()
            .ok_or_else(|| PlatError::Failed("cannot read boot time".into()))?;
        let mut procs = Vec::new();
        let entries =
            std::fs::read_dir("/proc").map_err(|e| PlatError::Failed(format!("read /proc: {}", e)))?;
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Ok(pid) = fname.to_string_lossy().parse::<Pid>() else {
                continue;
            };
            let base = entry.path();
            let Some(stat) = read_ok(&base.join("stat")) else {
                continue;
            };
            let Some(s) = parse_stat(&stat) else {
                continue;
            };
            let (ppid, state, starttime, cpu_ticks, rss_pages, tty_nr) = (
                s.ppid,
                s.state,
                s.starttime,
                s.cpu_ticks,
                s.rss_pages,
                s.tty_nr,
            );
            let uid = read_ok(&base.join("status"))
                .and_then(|s| parse_uid_from_status(&s));
            let kernel_thread = pid == 2 || ppid == 2;
            let started = if !kernel_thread {
                Some(btime + (starttime as f64 / CLK_TCK).round() as i64)
            } else {
                None
            };
            let cpu = (!kernel_thread && started.is_some()).then(|| {
                let elapsed = now_unix() - started.unwrap();
                if elapsed > 0 {
                    (cpu_ticks as f64 / CLK_TCK) / elapsed as f64 * 100.0
                } else {
                    0.0
                }
            });
            let cpu_time_ms = (!kernel_thread && cpu_ticks > 0)
                .then_some((cpu_ticks as f64 * 1000.0 / CLK_TCK) as u64);
            let mem_kb = (rss_pages > 0).then_some(rss_pages * 4); // 4 KiB pages
            let swap_kb = read_ok(&Path::new("/proc").join(pid.to_string()).join("status"))
                .and_then(|st| parse_status_vmswap(&st))
                .filter(|kb| *kb > 0);
            procs.push(Process {
                pid,
                ppid: Some(ppid),
                name: s.comm,
                user: uid.and_then(|u| self.users.name_for(u)),
                uid,
                started,
                kernel_thread,
                cpu: cpu.filter(|c| *c > 0.05),
                mem_kb: mem_kb.filter(|m| *m > 0),
                cpu_time_ms,
                state: Some(state.to_string()),
                tty: Some(tty_name(tty_nr)),
                pgid: Some(s.pgid),
                sid: Some(s.sid),
                threads: (s.num_threads > 0).then_some(s.num_threads),
                swap_kb,
                ..Default::default()
            });
        }
        Ok(procs)
    }

    fn detail(&self, brief: &Process, want_env: bool) -> Process {
        let mut p = brief.clone();
        let base = Path::new("/proc").join(brief.pid.to_string());
        // lifetime-average CPU, unfiltered (the listing drops 0.0% rows to
        // cut table noise, but in the detail pane 0.0% is meaningful)
        if !p.kernel_thread {
            if let (Some(stat), Some(btime)) = (read_ok(&base.join("stat")), self.boot_time()) {
                if let Some(s) = parse_stat(&stat) {
                    let started_at = btime + (s.starttime as f64 / CLK_TCK).round() as i64;
                    let elapsed = now_unix() - started_at;
                    p.cpu = Some(if elapsed > 0 {
                        (s.cpu_ticks as f64 / CLK_TCK) / elapsed as f64 * 100.0
                    } else {
                        0.0
                    });
                }
            }
        }
        if let Some(exe) = readlink_ok(&base.join("exe")) {
            let (path, deleted) = strip_deleted_suffix(&exe);
            p.exe = Some(path.to_string());
            p.exe_deleted = deleted;
        }
        p.cwd = readlink_ok(&base.join("cwd"));
        if let Ok(raw) = std::fs::read(base.join("cmdline")) {
            let parts: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            if !parts.is_empty() {
                p.cmdline = parts;
            }
        }
        if want_env && !p.kernel_thread {
            match std::fs::read(base.join("environ")) {
                Ok(raw) => {
                    p.env = Some(
                        raw.split(|&b| b == 0)
                            .filter(|s| !s.is_empty())
                            .filter_map(|kv| {
                                let s = String::from_utf8_lossy(kv);
                                let (k, v) = s.split_once('=')?;
                                Some((k.to_string(), v.to_string()))
                            })
                            .collect(),
                    );
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => { /* leave None */ }
                Err(_) => { /* leave None */ }
            }
        }
        // memory / threads from status; a fresh VmRSS beats the statm
        // snapshot the brief listing took
        if let Some(status) = read_ok(&base.join("status")) {
            let mut vm_kb = None;
            let mut rss_kb = None;
            let mut private_kb = None;
            let mut threads = None;
            for line in status.lines() {
                let mut it = line.split_whitespace();
                match it.next().unwrap_or("") {
                    "VmSize:" => vm_kb = it.next().and_then(|v| v.parse().ok()),
                    "VmRSS:" => rss_kb = it.next().and_then(|v| v.parse().ok()),
                    "RssAnon:" => private_kb = it.next().and_then(|v| v.parse().ok()),
                    "Threads:" => threads = it.next().and_then(|v| v.parse().ok()),
                    _ => {}
                }
            }
            p.vm_kb = vm_kb;
            p.private_kb = private_kb;
            p.threads = threads;
            if let Some(kb) = rss_kb {
                p.mem_kb = Some(kb).filter(|m| *m > 0);
            }
        }
        // disk I/O (same-user only; kernel threads and other users -> None)
        fill_io_from_proc(&base.join("io"), &mut p);
        // cgroup v2 panel: the control-group path from /proc/<pid>/cgroup's
        // "0::" line (a v1-only system has no such line — skip), plus the
        // group's memory.current and cpu.stat usage_usec read back from
        // /sys/fs/cgroup<path>. The root group is the whole machine, not
        // per-process information, so "/" stays empty.
        if let Some(cg) = read_ok(&base.join("cgroup")) {
            if let Some(path) = cg.lines().find_map(|l| l.strip_prefix("0::")) {
                let path = path.trim();
                if path != "/" {
                    p.cgroup = Some(path.to_string());
                    let cg_root =
                        Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
                    if let Some(txt) = read_ok(&cg_root.join("memory.current")) {
                        p.cgroup_mem_bytes = txt.trim().parse().ok();
                    }
                    if let Some(stat) = read_ok(&cg_root.join("cpu.stat")) {
                        for line in stat.lines() {
                            if let Some(v) = line.strip_prefix("usage_usec ") {
                                p.cgroup_cpu_usec = v.trim().parse().ok();
                            }
                        }
                    }
                }
            }
        }
        p.capabilities = self.process_capabilities(brief.pid);
        p.hup_ignored = sigign_hup(brief.pid);
        p
    }

    /// Listing pass for the TUI IO column: read each pid's cumulative disk
    /// counters straight from /proc/<pid>/io (a tiny file per pid). Same-user
    /// processes succeed; under ptrace_scope other users' io files are
    /// unreadable and stay `None`, which the column treats as "no data".
    fn enrich_listing(&self, procs: &mut [Process]) {
        for p in procs.iter_mut() {
            fill_io_from_proc(
                &Path::new("/proc").join(p.pid.to_string()).join("io"),
                p,
            );
        }
    }

    /// Three /proc file reads — microseconds, sampled every refresh. CPU
    /// needs two calls (tick delta), so the first reports memory/load only.
    fn system_stats(&self) -> Option<SystemStats> {
        let stat = read_ok(Path::new("/proc/stat"))?;
        let snapshot = parse_stat_snapshot(&stat);
        let mut out = SystemStats::default();

        let mut prev = self.prev_stat.borrow_mut();
        if let Some(p) = prev.as_ref() {
            out.cpu_percent = p
                .total
                .zip(snapshot.total)
                .and_then(|(a, b)| busy_between(a, b));
            out.cores = p
                .cores
                .iter()
                .zip(&snapshot.cores)
                .filter_map(|(a, b)| busy_between(*a, *b))
                .collect();
        }
        *prev = Some(snapshot);
        drop(prev);

        if let Some(mi) = read_ok(Path::new("/proc/meminfo")) {
            let (mu, ma, mt, su, st) = parse_meminfo(&mi);
            out.mem_used_mb = mu.map(|kb| kb / 1024);
            out.mem_avail_mb = ma.map(|kb| kb / 1024);
            out.mem_total_mb = mt.map(|kb| kb / 1024);
            out.swap_used_mb = su.map(|kb| kb / 1024);
            out.swap_total_mb = st.map(|kb| kb / 1024);
        }
        if let Some(la) = read_ok(Path::new("/proc/loadavg")) {
            let (l1, l5, l15) = parse_loadavg(&la);
            out.load1 = l1;
            out.load5 = l5;
            out.load15 = l15;
        }
        // PSI (kernel 4.20+; also gated on the kernel command line): three
        // more µs-cheap /proc reads, same cadence as the rest
        out.psi = read_psi();
        out.temp = thermal_sensor();
        if let Some(snmp) = read_ok(Path::new("/proc/net/snmp")) {
            out.retrans_segs = parse_snmp_retrans(&snmp);
        }
        if let Some(vm) = read_ok(Path::new("/proc/vmstat")) {
            out.oom_kills = parse_vmstat_oom(&vm);
        }
        // whole-GPU readings ride the same sweep (one nvidia-smi call;
        // absent driver = cached probe = empty vec, sections hide)
        if let Some(gpus) = crate::gpu::machine_sample() {
            out.gpus = gpus;
        }
        // per-device IO: diff this sweep's counters against the previous
        // call's — busy% is io_ticks delta over elapsed wall time (the
        // iostat %util, clamped at 100: NVMe's parallelism can hold more
        // than one device-second of IO per wall second), IOPS likewise
        let now = std::time::Instant::now();
        let rows = drop_partitions(parse_diskstats(
            &read_ok(Path::new("/proc/diskstats")).unwrap_or_default(),
        ));
        {
            let mut prev = self.prev_disks.borrow_mut();
            match prev.take() {
                Some((at, counters)) => {
                    let secs = now.duration_since(at).as_secs_f64().max(0.001);
                    let ms = secs * 1000.0;
                    for (name, io_ticks, reads, writes, in_flight) in &rows {
                        let Some((pt, pr, pw)) = counters.get(name) else {
                            continue;
                        };
                        out.disks.push(super::DiskIoSample {
                            device: name.clone(),
                            busy_pct: Some(
                                ((*io_ticks).saturating_sub(*pt) as f64 / ms * 100.0)
                                    .clamp(0.0, 100.0),
                            ),
                            in_flight: *in_flight,
                            read_iops: Some((*reads).saturating_sub(*pr) as f64 / secs),
                            write_iops: Some((*writes).saturating_sub(*pw) as f64 / secs),
                        });
                    }
                }
                None => {
                    // first sweep: queue depth only — no previous to diff
                    for (name, _t, _r, _w, in_flight) in &rows {
                        out.disks.push(super::DiskIoSample {
                            device: name.clone(),
                            in_flight: *in_flight,
                            ..Default::default()
                        });
                    }
                }
            }
            *prev = Some((
                now,
                rows.iter()
                    .map(|(n, t, r, w, _)| (n.clone(), (*t, *r, *w)))
                    .collect(),
            ));
        }
        Some(out)
    }

    fn net_counters(&self) -> Vec<super::NicCounters> {
        read_ok(Path::new("/proc/net/dev"))
            .map(|t| parse_net_dev(&t))
            .unwrap_or_default()
    }

    /// The deleted-but-held file walk: readlink every /proc/<pid>/fd link,
    /// stat the ones the kernel marked "(deleted)", dedup by (dev, inode)
    /// so two holders of one file count its bytes once. Sorted size desc.
    fn deleted_files(&self) -> Vec<super::DeletedFile> {
        #[cfg(target_os = "linux")]
        return deleted_files_walk();
        #[cfg(not(target_os = "linux"))]
        return Vec::new();
    }

    /// The systemd timers patrol list (see `parse_timers` for the row
    /// shape). None where there's no systemd.
    fn list_timers(&self) -> Option<Vec<super::TimerRow>> {
        let text = crate::util::run_ok(
            "systemctl",
            &["list-timers", "--no-pager", "--all"],
            std::time::Duration::from_secs(8),
        )?;
        let mut rows = super::parse_timers(&text);
        // one batched `show` fills in the OnUnitActiveSec periods (the
        // monotonic-type timers the staleness sentinel judges); blocks are
        // blank-line separated, each carrying Id= and the properties
        let units: Vec<&str> = rows.iter().map(|r| r.unit.as_str()).collect();
        let show = crate::util::run_ok(
            "systemctl",
            &[
                "show",
                "load",
                &units.join(" "),
                "--no-pager",
                "-p",
                "Id",
                "-p",
                "OnUnitActiveUSec",
            ],
            std::time::Duration::from_secs(8),
        );
        if let Some(show) = show {
            let mut periods: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();
            let mut current = String::new();
            for line in show.lines() {
                if line.is_empty() {
                    current.clear();
                    continue;
                }
                if let Some(id) = line.strip_prefix("Id=") {
                    current = id.to_string();
                } else if let Some(us) = line.strip_prefix("OnUnitActiveUSec=") {
                    if let Ok(us) = us.trim().parse::<u64>() {
                        if us > 0 {
                            periods.insert(current.clone(), us / 1_000_000);
                        }
                    }
                }
            }
            for r in rows.iter_mut() {
                r.period_secs = periods.get(&r.unit).copied();
            }
        }
        Some(rows)
    }

    /// The systemd failed-unit list — the super helper asks
    /// `systemctl --failed` and returns None where there's no systemd.
    fn failed_units(&self) -> Option<Vec<String>> {
        super::systemd_failed_units()
    }

    /// One unit's report — the super helper runs one `systemctl show`
    /// sweep and returns None where there's no systemd or the unit is
    /// missing.
    fn unit_report(&self, unit: &str) -> Option<super::UnitReport> {
        super::systemd_unit_report(unit)
    }

    /// The OOM killer's victims, from `journalctl -k` over the trailing
    /// window — the classic kernel line names pid and binary. Unreadable
    /// (no journalctl, no privilege) means `None` and the alert stays
    /// count-only.
    fn oom_victims(&self, since_secs: u64) -> Option<Vec<String>> {
        let log = crate::util::run_ok(
            "journalctl",
            &[
                "-k",
                "--since",
                &format!("-{since_secs}s"),
                "-o",
                "cat",
                "--no-pager",
            ],
            CMD_TIMEOUT,
        )?;
        let mut victims: Vec<String> = Vec::new();
        for line in log.lines() {
            if let Some(who) = parse_oom_victim(line) {
                if !victims.contains(&who) {
                    victims.push(who);
                }
            }
            if victims.len() >= 3 {
                break; // the detail line is a pointer, not a report
            }
        }
        Some(victims)
    }

    /// Effective capabilities from /proc/<pid>/status CapEff, decoded to the
    /// kernel's names. A process in another user namespace (rootless
    /// container) holds them only over that namespace — report none, like
    /// Go witr.
    fn process_capabilities(&self, pid: Pid) -> Vec<String> {
        if in_other_user_namespace(pid) {
            return Vec::new();
        }
        let Some(status) = read_ok(&Path::new("/proc").join(pid.to_string()).join("status"))
        else {
            return Vec::new();
        };
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                return decode_capabilities(hex.trim());
            }
        }
        Vec::new()
    }

    fn port_to_sockets(&self, port: u16) -> PlatResult<Vec<Socket>> {
        let owners = inode_owner_map();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for proto in ["tcp", "tcp6", "udp", "udp6"] {
            for (addr, p, rem, state, inode) in read_socket_table(proto) {
                if p != port || !seen.insert(inode) {
                    continue;
                }
                out.push(build_socket(proto, addr, p, rem, state, inode, &owners));
            }
        }
        Ok(out)
    }

    fn list_sockets(&self) -> PlatResult<Vec<Socket>> {
        socket_snapshot_impl(false)
    }

    fn list_all_sockets(&self) -> PlatResult<Vec<Socket>> {
        socket_snapshot_impl(true)
    }

    fn container_processes(&self, id: &str) -> Vec<Process> {
        let procs = self.list_processes().unwrap_or_default();
        procs
            .into_iter()
            .filter(|p| {
                read_ok(&std::path::PathBuf::from(format!("/proc/{}/cgroup", p.pid)))
                    .map(|cg| cg.contains(id))
                    .unwrap_or(false)
            })
            .collect()
    }

    fn open_files(&self, pid: Pid) -> Vec<String> {
        let mut files: Vec<String> = Vec::new();
        let mut unknown_socks = 0usize;
        let mut pipes = 0usize;
        // inode -> "tcp 127.0.0.1:5432 -> 10.0.0.1:443 (ESTABLISHED)" from
        // the kernel tables, so socket fds show their endpoints instead of
        // a bare socket:[inode] (a few file reads, no /proc scan)
        let mut sock_info: HashMap<u64, String> = HashMap::new();
        let no_owners = HashMap::new();
        for proto in ["tcp", "tcp6", "udp", "udp6"] {
            for (addr, port, rem, state, inode) in read_socket_table(proto) {
                let s = build_socket(proto, addr, port, rem, state, inode, &no_owners);
                let line = match (s.peer_addr, s.peer_port) {
                    (Some(pa), Some(pp)) => format!(
                        "{} {}:{} -> {}:{} ({})",
                        s.proto, s.local_addr, s.local_port, pa, pp, s.state
                    ),
                    _ => format!("{} {}:{} ({})", s.proto, s.local_addr, s.local_port, s.state),
                };
                sock_info.entry(inode).or_insert(line);
            }
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{}/fd", pid)) else {
            return files; // other user's process without root
        };
        for fd in fds.flatten() {
            if let Some(target) = readlink_ok(&fd.path()) {
                if let Some(rest) = target
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                {
                    match rest.parse::<u64>().ok().and_then(|i| sock_info.get(&i)) {
                        Some(line) => {
                            let l = format!("socket {line}");
                            if !files.contains(&l) {
                                files.push(l);
                            }
                        }
                        None => unknown_socks += 1, // unix / netlink socket
                    }
                } else if target.starts_with("pipe:") {
                    pipes += 1;
                } else if target.starts_with("anon_inode:") {
                    continue;
                } else {
                    let (p, deleted) = strip_deleted_suffix(&target);
                    let line = if deleted {
                        format!("{} (deleted)", p)
                    } else {
                        p.to_string()
                    };
                    if !files.contains(&line) {
                        files.push(line);
                    }
                }
            }
        }
        if unknown_socks > 0 {
            files.push(format!("[{} unix/netlink socket(s)]", unknown_socks));
        }
        if pipes > 0 {
            files.push(format!("[{} pipe(s)]", pipes));
        }
        files.truncate(200);
        files
    }

    fn file_to_pids(&self, path: &str) -> PlatResult<Vec<Pid>> {
        let want = std::fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string());
        let mut out = Vec::new();
        let entries =
            std::fs::read_dir("/proc").map_err(|e| PlatError::Failed(format!("read /proc: {}", e)))?;
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Some(target) = readlink_ok(&fd.path()) {
                    let (t, _deleted) = strip_deleted_suffix(&target);
                    if t == want {
                        out.push(pid);
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    fn container_of(&self, pid: Pid) -> Option<Source> {
        let cg = read_ok(&std::path::PathBuf::from(format!("/proc/{}/cgroup", pid)))?;
        for line in cg.lines() {
            let Some(path) = line.splitn(3, ':').nth(2) else {
                continue;
            };
            let Some((runtime, id)) = classify_cgroup(path) else {
                continue;
            };
            // a plain systemd unit is its own attribution — no runtime
            // lookup applies (the cgroup path is authoritative and cheaper
            // than `systemctl status <pid>`)
            if runtime == "systemd" {
                return Some(Source {
                    kind: "systemd".into(),
                    label: Some(id.clone()),
                    detail: Some(if path.contains(".slice/user@") {
                        format!("systemd user unit {id}")
                    } else {
                        format!("systemd unit {id}")
                    }),
                    ..Default::default()
                });
            }
            let mut label = id.chars().take(12).collect::<String>();
            let mut detail = format!("runtime: {}", runtime);
            if runtime == "docker" || runtime == "colima" {
                if let Some(name) = run_ok(
                    "docker",
                    &["ps", "--filter", &format!("id={}", label), "--format", "{{.Names}}"],
                    CMD_TIMEOUT,
                ) {
                    let name = name.trim();
                    if !name.is_empty() {
                        detail = format!("docker container \"{}\"", name);
                        label = name.to_string();
                    }
                }
            }
            if runtime == "kubernetes" {
                // resolve the owning pod from the cluster (best effort:
                // no kubectl / no access leaves the bare container id)
                if let Some(pods) = crate::k8s::pods() {
                    if let Some(pod) = crate::k8s::find_pod(&pods, &id) {
                        let short = id.chars().take(12).collect::<String>();
                        detail = format!("kubernetes pod {pod} · container {short}");
                        label = pod;
                    }
                }
            }
            return Some(Source {
                kind: "container".into(),
                label: Some(label),
                detail: Some(detail),
                ..Default::default()
            });
        }
        None
    }

    fn service_source(&self, chain: &[Process]) -> Option<Source> {
        let init = chain.first()?;
        let target = chain.last()?;
        if !init.name.contains("systemd") && init.pid != 1 {
            return None;
        }
        let out = match run_ok(
            "systemctl",
            &["status", &target.pid.to_string(), "--no-pager"],
            CMD_TIMEOUT,
        ) {
            Some(o) => o,
            None => {
                return Some(Source {
                    kind: "init".into(),
                    label: Some(init.name.clone()),
                    detail: Some("systemctl unavailable; started under init".into()),
                    ..Default::default()
                })
            }
        };
        let mut unit_line: Option<(String, Option<String>)> = None;
        let mut loaded_from: Option<String> = None;
        for line in out.lines() {
            let t = line.trim_start();
            let bullet = t
                .strip_prefix('●')
                .or_else(|| t.strip_prefix('*'))
                .map(|rest| rest.trim());
            if let Some(l) = bullet {
                let mut it = l.splitn(2, " - ");
                let unit = it.next().unwrap_or("").trim().to_string();
                let desc = it.next().map(|s| s.trim().to_string());
                unit_line = Some((unit, desc));
            }
            // Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)
            if let Some(rest) = t.strip_prefix("Loaded:") {
                loaded_from = rest
                    .split(['(', ';'])
                    .map(|t| t.trim())
                    .find(|t| {
                        t.ends_with(".service")
                            || t.ends_with(".timer")
                            || t.ends_with(".scope")
                            || t.ends_with(".slice")
                    })
                    .map(|t| t.to_string());
            }
        }
        match unit_line {
            Some((unit, desc)) => {
                let detail = match (desc, loaded_from) {
                    (Some(d), Some(p)) => Some(format!("{} — loaded from {}", d, p)),
                    (Some(d), None) => Some(d),
                    (None, Some(p)) => Some(format!("loaded from {}", p)),
                    (None, None) => None,
                };
                Some(Source {
                    kind: "systemd".into(),
                    label: Some(unit.clone()),
                    detail,
                    ..enrich_systemd_unit(&unit)
                })
            }
            None => Some(Source {
                kind: "init".into(),
                label: Some(init.name.clone()),
                detail: Some(format!("pid {} is not part of a systemd unit", target.pid)),
                ..Default::default()
            }),
        }
    }

    fn service_pid(&self, name: &str) -> Option<Pid> {
        // Accept both "nginx" and "nginx.service".
        let unit = if name.ends_with(".service") {
            name.to_string()
        } else {
            format!("{}.service", name)
        };
        let out = run_ok(
            "systemctl",
            &["show", &unit, "--no-pager", "--property=MainPID"],
            CMD_TIMEOUT,
        )?;
        let pid: Pid = out
            .lines()
            .find_map(|l| l.strip_prefix("MainPID="))
            .and_then(|v| v.trim().parse().ok())?;
        (pid > 0).then_some(pid)
    }
}

/// One sweep over /proc/net/{tcp,tcp6,udp,udp6}. `all_states` keeps tcp
/// connections in any state (Ports-tab 'a' toggle); otherwise only
/// listening tcp + bound udp, mirroring the Go witr's default view.
fn socket_snapshot_impl(all_states: bool) -> PlatResult<Vec<Socket>> {
    let owners = inode_owner_map();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        for (addr, p, rem, state, inode) in read_socket_table(proto) {
            let keep = if proto.starts_with("tcp") {
                all_states || state == "LISTEN"
            } else {
                true
            };
            if !keep || !seen.insert(inode) {
                continue;
            }
            out.push(build_socket(proto, addr, p, rem, state, inode, &owners));
        }
    }
    out.sort_by_key(|a| (a.proto.clone(), a.local_port));
    Ok(out)
}

/// Best-effort `systemctl show` enrichment for a unit: description file,
/// restart count and the timer that triggers it (when one exists).
fn enrich_systemd_unit(unit: &str) -> Source {
    let mut src = Source::default();
    let Ok(out) = crate::util::run(
        "systemctl",
        &[
            "show",
            unit,
            "--no-pager",
            "--property=Description,FragmentPath,SourcePath,NRestarts,Triggers",
        ],
        std::time::Duration::from_secs(3),
    ) else {
        return src;
    };
    let mut triggers: Vec<String> = Vec::new();
    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "Description" if !v.is_empty() && v != unit => {
                src.detail = Some(v.to_string());
            }
            "FragmentPath" if !v.is_empty() => src.detail = src.detail.map(|d| format!("{d} — loaded from {v}")),
            "SourcePath" if !v.is_empty() && !out.contains("FragmentPath=") => {
                src.detail = src.detail.map(|d| format!("{d} — loaded from {v}"))
            }
            "NRestarts" => src.restarts = v.parse::<u32>().ok(),
            "Triggers" if !v.is_empty() => {
                triggers = v.split_whitespace().map(|t| t.to_string()).collect()
            }
            _ => {}
        }
    }
    if let Some(timer) = triggers.iter().find(|t| t.ends_with(".timer")) {
        if let Some(extra) = src.detail.as_mut() {
            extra.push_str(&format!(" — triggered by {timer}"));
        } else {
            src.detail = Some(format!("triggered by {timer}"));
        }
    }
    src
}

fn in_other_user_namespace(pid: Pid) -> bool {
    let (Ok(own), Ok(theirs)) = (
        std::fs::read_link("/proc/self/ns/user"),
        std::fs::read_link(format!("/proc/{}/ns/user", pid)),
    ) else {
        return false;
    };
    own != theirs
}

/// Capability bit names from include/uapi/linux/capability.h.
fn cap_name(bit: u32) -> Option<&'static str> {
    Some(match bit {
        0 => "CAP_CHOWN",
        1 => "CAP_DAC_OVERRIDE",
        2 => "CAP_DAC_READ_SEARCH",
        3 => "CAP_FOWNER",
        4 => "CAP_FSETID",
        5 => "CAP_KILL",
        6 => "CAP_SETGID",
        7 => "CAP_SETUID",
        8 => "CAP_SETPCAP",
        9 => "CAP_LINUX_IMMUTABLE",
        10 => "CAP_NET_BIND_SERVICE",
        11 => "CAP_NET_BROADCAST",
        12 => "CAP_NET_ADMIN",
        13 => "CAP_NET_RAW",
        14 => "CAP_IPC_LOCK",
        15 => "CAP_IPC_OWNER",
        16 => "CAP_SYS_MODULE",
        17 => "CAP_SYS_RAWIO",
        18 => "CAP_SYS_CHROOT",
        19 => "CAP_SYS_PTRACE",
        20 => "CAP_SYS_PACCT",
        21 => "CAP_SYS_ADMIN",
        22 => "CAP_SYS_BOOT",
        23 => "CAP_SYS_NICE",
        24 => "CAP_SYS_RESOURCE",
        25 => "CAP_SYS_TIME",
        26 => "CAP_SYS_TTY_CONFIG",
        27 => "CAP_MKNOD",
        28 => "CAP_LEASE",
        29 => "CAP_AUDIT_WRITE",
        30 => "CAP_AUDIT_CONTROL",
        31 => "CAP_SETFCAP",
        32 => "CAP_MAC_OVERRIDE",
        33 => "CAP_MAC_ADMIN",
        34 => "CAP_SYSLOG",
        35 => "CAP_WAKE_ALARM",
        36 => "CAP_BLOCK_SUSPEND",
        37 => "CAP_AUDIT_READ",
        38 => "CAP_PERFMON",
        39 => "CAP_BPF",
        40 => "CAP_CHECKPOINT_RESTORE",
        _ => return None,
    })
}

fn decode_capabilities(hex: &str) -> Vec<String> {
    let Ok(val) = u64::from_str_radix(hex, 16) else {
        return Vec::new();
    };
    if val == 0 {
        return Vec::new();
    }
    (0..64)
        .filter(|bit| val & (1u64 << bit) != 0)
        .filter_map(|bit| cap_name(bit).map(|n| n.to_string()))
        .collect()
}

/// True when the process ignores SIGHUP (nohup / disown): signal 1 = bit 0
/// of /proc/<pid>/status SigIgn. Unreadable status degrades to false —
/// no evidence, no note.
fn sigign_hup(pid: Pid) -> bool {
    let Some(status) = read_ok(&Path::new("/proc").join(pid.to_string()).join("status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(hex) = line.strip_prefix("SigIgn:") {
            return hup_bit(hex.trim());
        }
    }
    false
}

/// The SIGHUP bit of a hex signal mask (SigIgn layout: bit n = signal n+1).
fn hup_bit(hex: &str) -> bool {
    u64::from_str_radix(hex, 16).is_ok_and(|m| m & 0x1 != 0)
}

/// Classify a cgroup v2 path into an ownership context: the runtime that
/// owns the container ("docker" / "containerd" / "podman" / "kubernetes" /
/// "colima" / "lxc") plus its container id, or ("systemd", unit) for plain
/// systemd units, or None for anything else (root cgroup, init.scope,
/// session scopes — everything the paths above didn't claim). Pure so the
/// whole classification table is unit-testable.
fn classify_cgroup(path: &str) -> Option<(String, String)> {
    let (runtime, id) = if let Some(rest) = path.strip_prefix("/docker/") {
        ("docker", rest)
    } else if let Some(rest) = path
        .strip_prefix("/system.slice/docker-")
        .and_then(|s| s.strip_suffix(".scope"))
    {
        ("docker", rest)
    } else if let Some(rest) = path
        .strip_prefix("/system.slice/containerd-")
        .and_then(|s| s.strip_suffix(".scope"))
        .or_else(|| path.split("cri-containerd:").nth(1))
        .or_else(|| path.split("cri-containerd-").nth(1))
    {
        ("containerd", rest)
    } else if let Some(rest) = path
        .split("libpod-")
        .nth(1)
        .and_then(|s| s.split(".scope").next())
    {
        ("podman", rest)
    } else if path.contains("kubepods") {
        // .../kubepods/<qos>/pod<uid>/<container-id>, often wrapped in a
        // systemd scope whose name prefixes the id (docker-, cri-o-,
        // cri-containerd-)
        let raw = path.rsplit('/').next().unwrap_or(path);
        let bare = raw
            .strip_suffix(".scope")
            .unwrap_or(raw)
            .trim_start_matches("docker-")
            .trim_start_matches("cri-containerd-")
            .trim_start_matches("crio-");
        ("kubernetes", bare)
    } else if path.contains("colima") {
        // colima's docker cgroups live under its own slice
        let id = path.rsplit('/').next().unwrap_or(path);
        ("colima", id)
    } else if let Some(rest) = path.strip_prefix("/lxc/") {
        ("lxc", rest)
    } else if path.contains(".slice/") {
        // a plain systemd unit: the leaf is a unit file (nginx.service,
        // foo.timer, user manager's app.slice units). .scope is excluded —
        // container and session scopes were matched (or deliberately
        // skipped) above, and init.scope is systemd itself, not a unit.
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let is_unit = [".service", ".socket", ".timer", ".mount", ".path", ".swap", ".target"]
            .iter()
            .any(|ext| leaf.ends_with(ext));
        if is_unit {
            ("systemd", leaf)
        } else {
            return None;
        }
    } else {
        return None;
    };
    let id = id.split('/').next().unwrap_or(id);
    Some((runtime.to_string(), id.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_device_rows_parse_and_map_device_names() {
        // pure pieces: parse_io_stat_devices resolves major:minor through
        // the diskstats map; an unmapped device keeps its raw name
        let names = [((253u64, 0u64), "vda".to_string())].into_iter().collect();
        let rows = parse_io_stat_devices(
            "253:0 rbytes=100 wbytes=200 rios=1 wios=2 dbytes=0 dios=0\n7:0 rbytes=5 wbytes=6\n",
            &names,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            ("vda".to_string(), 100, 200),
            "the mapped device wins"
        );
        assert_eq!(rows[1], ("7:0".to_string(), 5, 6), "unmapped keeps major:minor");
    }

    #[test]
    fn cgroup_owner_unit_names_the_middle_service_segment() {
        // quadlet-style: the unit wraps the container scope
        assert_eq!(
            cgroup_owner_unit("/system.slice/prometheus.service/libpod-abc.scope"),
            Some("prometheus.service".to_string())
        );
        // nested deeper still finds it
        assert_eq!(
            cgroup_owner_unit("/system.slice/web.service/docker-abc.scope/child"),
            Some("web.service".to_string())
        );
        // a plain unit path never attributes to itself (the leaf is
        // excluded)
        assert_eq!(cgroup_owner_unit("/system.slice/nginx.service"), None);
        // a unit's task-group path would name the unit — but classify
        // never hands one over (no container id), so the helper's
        // mechanical answer is fine to keep
        assert_eq!(
            cgroup_owner_unit("/system.slice/nginx.service/tasks"),
            Some("nginx.service".to_string())
        );
        // plain docker sits directly under system.slice — unattributed
        assert_eq!(cgroup_owner_unit("/system.slice/docker-abc.scope"), None);
        // k8s pod paths carry no unit segment
        assert_eq!(cgroup_owner_unit("/kubelet/kubepods/burstable/podabc/xyz"), None);
        assert_eq!(cgroup_owner_unit(""), None);
        assert_eq!(cgroup_owner_unit("/"), None);
    }

    #[test]
    fn cgroup_cpu_stat_takes_the_usage_line() {
        let stat = "usage_usec 19476239407\nuser_usec 123\nsystem_usec 456\nnr_periods 7\n";
        assert_eq!(parse_cgroup_cpu_stat(stat), Some(19_476_239_407));
        // a reordered file still matches by key
        let reordered = "nr_periods 9\nnr_bursts 0\nusage_usec 42\n";
        assert_eq!(parse_cgroup_cpu_stat(reordered), Some(42));
        assert_eq!(parse_cgroup_cpu_stat("nr_periods 9\n"), None);
        assert_eq!(parse_cgroup_cpu_stat(""), None);
        // a usage_usec without a number doesn't shadow a later good line
        assert_eq!(parse_cgroup_cpu_stat("usage_usec \nusage_usec 5\n"), Some(5));
    }


    use super::*;

    #[test]
    fn parse_io_stat_devices_names_the_devices() {
        let names = std::collections::HashMap::from([
            ((8u64, 0u64), "vda".to_string()),
            ((253u64, 1u64), "dm-1".to_string()),
        ]);
        let text = "8:0 rbytes=1024 wbytes=2048 rios=1 wios=2\n253:9 rbytes=10 wbytes=20 rios=0 wios=0\n253:2 rbytes=0 wbytes=0\n(unknown)\n";
        let rows = parse_io_stat_devices(text, &names);
        assert_eq!(rows.len(), 2, "{rows:?}");
        // mapped to the kernel name; zero-io rows and (unknown) junk skip
        assert_eq!(rows[0], ("vda".to_string(), 1024, 2048));
        // unmapped keeps the raw major:minor
        assert_eq!(rows[1], ("253:9".to_string(), 10, 20));
    }

    #[test]
    fn parse_oom_victim_names_the_dead_process() {
        // the classic x86 report, with and without the journal prefix
        assert_eq!(
            parse_oom_victim(
                "Out of memory: Killed process 1234 (nginx) total-vm:204800kB, anon-rss:10240kB"
            ),
            Some("nginx (pid 1234)".to_string())
        );
        assert_eq!(
            parse_oom_victim(
                "kernel: Out of memory: Killed process 42 (python3), uid 1000, oom_score_adj 0"
            ),
            Some("python3 (pid 42)".to_string())
        );
        // everything else stays None
        assert_eq!(parse_oom_victim("oom-kill:constraint=CONSTRAINT_NONE"), None);
        assert_eq!(parse_oom_victim("systemd[1]: nginx.service: A fatal signal"), None);
    }

    #[test]
    fn parse_vmstat_oom_finds_the_kill_line() {
        let vm = "\
nr_free_pages 21345
pgfault 1234567
oom_kill 3
pgmajfault 99
";
        assert_eq!(parse_vmstat_oom(vm), Some(3));
        // kernels without the counter (or a truncated read) report none
        assert_eq!(parse_vmstat_oom("nr_free_pages 1\npgfault 2\n"), None);
    }

    #[test]
    fn net_dev_parse_skips_headers_and_loopback() {
        let text = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1111 22 0 0 0 0 0 0  3333 44 0 0 0 0 0 0
  eth0: 1000 10 0 0 0 0 0 0  2000 20 0 0 0 0 0 0
wlp3s0: 5000 50 0 0 0 0 0 0  6000 60 0 0 0 0 0 0
";
        let nics = parse_net_dev(text);
        assert_eq!(
            nics,
            vec![
                crate::platform::NicCounters {
                    name: "eth0".into(),
                    rx_bytes: 1000,
                    tx_bytes: 2000,
                    rx_drops: 0,
                    tx_drops: 0
                },
                crate::platform::NicCounters {
                    name: "wlp3s0".into(),
                    rx_bytes: 5000,
                    tx_bytes: 6000,
                    rx_drops: 0,
                    tx_drops: 0
                },
            ]
        );
        // iface with no colon (corrupt line) and short rows drop out
        assert!(parse_net_dev("garbage\n eth9: 1 2\n").is_empty());
        // drop+error counters ride along (rx errs/drop at 2/3, tx at 10/11)
        let drops = parse_net_dev("\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
 eth1: 100 10 3 7 0 0 0 0  200 20 5 11 0 0 0 0
");
        assert_eq!(drops.len(), 1);
        assert_eq!(drops[0].rx_drops, 10, "rx errs + drop");
        assert_eq!(drops[0].tx_drops, 16, "tx errs + drop");
    }

    #[test]
    fn ss_record_parser() {
        // observed format: raw integers, users: attribution, continuation
        // lines already joined by the caller
        let rec = "ESTAB 0 0 10.3.8.14:40936 169.254.0.138:8186 users:((\"tat_agent\",pid=1575777,fd=16)) uid:0 inode:284014 sk:1001 cgroup:0::/ <-> cubic rto:204 bytes_sent:1543563 bytes_acked:1543564 bytes_received:1326261 segs_out:495493";
        let (pids, inode, bytes) = parse_ss_net_record(rec);
        assert_eq!(pids, vec![1_575_777]);
        assert_eq!(inode, Some(284_014));
        assert_eq!(bytes, Some(1_543_563 + 1_326_261));

        // forked server: several pids hold the socket — all count
        let rec = "ESTAB 0 0 10.0.0.1:8443 10.0.0.2:5000 users:((\"nginx\",pid=100,fd=6),(\"nginx\",pid=101,fd=6)) inode:99 bytes_sent:1000 bytes_received:2000";
        let (pids, _, bytes) = parse_ss_net_record(rec);
        assert_eq!(pids, vec![100, 101]);
        assert_eq!(bytes, Some(3000));

        // humanized counters (older iproute2) parse via the suffix table —
        // ss suffixes are binary multiples (12.3M = 12.3 × 1024²)
        let rec = "ESTAB 0 0 a:b c:d users:((\"x\",pid=7,fd=3)) inode:5 bytes_sent:12.3M bytes_received:1.5G";
        let (_, _, bytes) = parse_ss_net_record(rec);
        assert_eq!(bytes, Some(12_897_484 + 1_610_612_736));

        // a bare "pid=" elsewhere must not invent attribution; listen
        // sockets carry no byte counters → bytes None (the sweep skips)
        let rec = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=9,fd=3)) inode:11";
        let (pids, inode, bytes) = parse_ss_net_record(rec);
        assert_eq!(pids, vec![9]);
        assert_eq!(inode, Some(11));
        assert_eq!(bytes, None);
    }

    #[test]
    fn status_vmswap_parse() {
        let status = "Name:\tbash\nVmRSS:\t  1234 kB\nVmSwap:\t\t 5678 kB\nThreads:\t1\n";
        assert_eq!(parse_status_vmswap(status), Some(5678));
        // no swap line → None (field absent on kernels without swap)
        assert_eq!(parse_status_vmswap("Name:\tinit\nVmRSS:\t100 kB\n"), None);
        // a zero reading stays a reading (Some(0)) — the column filter
        // decides visibility, not the parser
        assert_eq!(parse_status_vmswap("VmSwap:\t0 kB\n"), Some(0));
    }

    #[test]
    fn io_stat_sums_across_devices_and_skips_unknown_rows() {
        let text = "253:0 rbytes=12210176 wbytes=2715648 rios=234 wios=663 dbytes=0 dios=0\n259:4 rbytes=4096 wbytes=8192 rios=2 wios=4\n(unknown)\n";
        let (r, w) = parse_io_stat(text);
        assert_eq!(r, 12_210_176 + 4096);
        assert_eq!(w, 2_715_648 + 8192);
        // a cgroup with no I/O at all parses to zeros
        assert_eq!(parse_io_stat("(unknown)\n"), (0, 0));
    }

    #[test]
    fn cgroup_pressure_parsers() {
        let cpu_stat = "\
nr_periods 1234
nr_throttled 12
throttled_usec 987654321
nr_bursts 0
burst_usec 0
";
        assert_eq!(parse_cpu_stat_throttled(cpu_stat), Some(987_654_321));
        assert_eq!(parse_cpu_stat_throttled("nr_periods 1\n"), None);
        // memory.events: oom vs oom_kill are different counters — the
        // bare `oom` line (hits without kills) must not match
        let mem_events = "pgscan 100\noom 2\noom_kill 1\npgsteal 50\n";
        assert_eq!(parse_memory_events_oom(mem_events), Some(1));
        assert_eq!(
            parse_memory_events_oom("oom 5\noom_kill 0\n"),
            Some(0),
            "a zero kill count is still a reading"
        );
        assert_eq!(parse_memory_events_oom("oom 5\n"), None);
    }

    #[test]
    fn socket_state_names_cover_both_address_families() {
        // tcp6 shares tcp's state codes; before the family-strip, every
        // tcp6 socket (LISTEN included) fell through to "UNCONNECTED"
        assert_eq!(socket_state_name("0A", "tcp"), "LISTEN");
        assert_eq!(socket_state_name("0A", "tcp6"), "LISTEN");
        assert_eq!(socket_state_name("01", "tcp6"), "ESTABLISHED");
        assert_eq!(socket_state_name("06", "tcp6"), "TIME_WAIT");
        // unknown tcp code keeps the raw hex; udp families stay UNCONNECTED
        assert_eq!(socket_state_name("FF", "tcp6"), "0xFF");
        assert_eq!(socket_state_name("01", "udp"), "UNCONNECTED");
        assert_eq!(socket_state_name("01", "udp6"), "UNCONNECTED");
    }

    #[test]
    fn stat_parse() {
        // fields after ')': state(3) ppid(4) pgid(5) sid(6) tty_nr(7) ...
        // num_threads(20)=token 17, starttime(22)=token 19, vsize(23),
        // rss(24)=token 21. tty_nr 0 = no controlling terminal.
        let filler = |n: usize| vec!["0"; n].join(" ");
        // tokens 8..16 are filler; token 17 carries the thread count
        let line = format!(
            "1234 (nginx: worker) S 350 1234 1234 0 -1 4194560 ... {} 9 0 123456 789012 123",
            filler(9)
        );
        let s = parse_stat(&line).unwrap();
        assert_eq!(s.comm, "nginx: worker");
        assert_eq!(s.ppid, 350);
        assert_eq!(s.pgid, 1234);
        assert_eq!(s.sid, 1234);
        assert_eq!(s.state, 'S');
        assert_eq!(s.num_threads, 9);
        assert_eq!(s.starttime, 123456);
        assert_eq!(s.cpu_ticks, 0);
        assert_eq!(s.rss_pages, 123);
        assert_eq!(s.tty_nr, 0);
        assert_eq!(tty_name(s.tty_nr), "-");
        // kernel MKDEV: (major << 8) | (minor & 0xff) | ((minor >> 8) << 12)
        assert_eq!(tty_name((136 << 8) | 3), "pts/3");
        // high pty minor (>=256) is stored above bit 20 in the raw dev_t
        // (it lands above bit 12 only after the >>12 decode shift)
        assert_eq!(
            tty_name((136 << 8) | (300 & 0xff) | ((300 >> 8) << 20)),
            "pts/300"
        );
        assert_eq!(tty_name((4 << 8) | 2), "tty2");
        assert_eq!(tty_name((5 << 8) | 1), "console");
        assert_eq!(tty_name((5 << 8) | 2), "dev(5:2)");
    }

    #[test]
    fn net_tcp_line() {
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
        let (addr, port, rem, state, inode) = parse_net_entry(line, "tcp").unwrap();
        assert_eq!(addr, "127.0.0.1");
        assert_eq!(port, 8080);
        assert_eq!(state, "LISTEN");
        assert_eq!(inode, 12345);
        assert_eq!(rem, "00000000:0000");
    }

    #[test]
    fn v6_format() {
        // ::1 in /proc/net/tcp6 layout
        assert_eq!(hex_v6("00000000000000000000000001000000").unwrap(), "::1");
        assert_eq!(hex_v4("0100007F").unwrap(), "127.0.0.1");
    }

    #[test]
    fn proc_lock_line() {
        let (id, kind, mode, pid, dev) =
            parse_proc_lock_line("1: FLOCK ADVISORY WRITE 4242 00:1f:12345 0 EOF").unwrap();
        assert_eq!(id, "1");
        assert_eq!(kind, "FLOCK");
        assert_eq!(mode, "WRITE");
        assert_eq!(pid, 4242);
        assert_eq!(dev, "00:1f:12345");
        // too short / bad pid -> None
        assert!(parse_proc_lock_line("1: POSIX ADVISORY READ 42").is_none());
        assert!(parse_proc_lock_line("1: POSIX ADVISORY READ x 00:1f:1 0 EOF").is_none());
    }

    #[test]
    fn max_open_files_parse() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max open files            1024                 4096                 files\n\
                      Max locked memory         65536                65536                bytes";
        assert_eq!(parse_max_open_files(limits), Some(1024));
        assert_eq!(parse_max_open_files("Max stack size 8388608 unlimited"), None);
        assert_eq!(parse_max_open_files(""), None);
    }

    #[test]
    fn proc_io_fill() {
        let dir = std::env::temp_dir().join(format!("witr-io-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let io = dir.join("io");
        std::fs::write(
            &io,
            "rchar: 100\nwchar: 200\nsyscr: 10\nsyscw: 20\nread_bytes: 4096\nwrite_bytes: 8192\n",
        )
        .unwrap();
        let mut p = Process::default();
        fill_io_from_proc(&io, &mut p);
        assert_eq!(p.io_read_bytes, Some(4096));
        assert_eq!(p.io_write_bytes, Some(8192));
        assert_eq!(p.io_read_ops, Some(10));
        assert_eq!(p.io_write_ops, Some(20));
        // unreadable path leaves fields untouched
        let mut q = Process::default();
        fill_io_from_proc(&dir.join("nonexistent"), &mut q);
        assert_eq!(q.io_read_bytes, None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn open_file_target_classification() {
        assert!(open_file_target("/usr/lib/libSystem.dylib"));
        assert!(open_file_target("/var/run/nginx.pid"));
        // kernel-internal handles and bookkeeping paths are dropped
        assert!(!open_file_target("socket:[12345]"));
        assert!(!open_file_target("pipe:[777]"));
        assert!(!open_file_target("anon_inode:[eventfd]"));
        assert!(!open_file_target("/memfd:name (deleted)"));
        assert!(!open_file_target("/proc/123/fd"));
        assert!(!open_file_target("/sys/fs/cgroup/x"));
        assert!(!open_file_target("/dev/null"));
        assert!(!open_file_target("/dev/ttys001"));
        assert!(!open_file_target("/dev/pts/3"));
    }

    #[test]
    fn cgroup_docker() {
        let line = "11:pids:/docker/9f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a";
        let p = line.splitn(3, ':').nth(2).unwrap();
        assert!(p.strip_prefix("/docker/").is_some());
    }

    #[test]
    fn classify_cgroup_spans_runtimes_units_and_unknown() {
        let full = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
        let cases = [
            // classic runtime placements
            (
                format!("/docker/{full}"),
                Some(("docker", full)),
            ),
            (
                format!("/system.slice/docker-{full}.scope"),
                Some(("docker", full)),
            ),
            (
                format!("/system.slice/containerd-{full}.scope"),
                Some(("containerd", full)),
            ),
            (
                format!("/system.slice/libpod-{full}.scope"),
                Some(("podman", full)),
            ),
            // kubepods: scope-wrapped container ids lose their wrapper
            (
                format!("/kubepods.slice/kubepods-besteffort-pod1234.slice/docker-{full}.scope"),
                Some(("kubernetes", full)),
            ),
            (
                format!("/kubepods.slice/kubepods-burstable-pod1234.slice/crio-{full}.scope"),
                Some(("kubernetes", full)),
            ),
            // plain systemd units (system + user manager)
            (
                "/system.slice/nginx.service".to_string(),
                Some(("systemd", "nginx.service")),
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/firefox.service"
                    .to_string(),
                Some(("systemd", "firefox.service")),
            ),
        ];
        for (path, want) in cases {
            let got = classify_cgroup(&path);
            assert_eq!(
                got.as_ref().map(|(r, i)| (r.as_str(), i.as_str())),
                want,
                "{path}"
            );
        }
        // everything else stays unclassified: the root group, systemd
        // itself, session scopes, a machine scope, an lxc id still found
        assert_eq!(classify_cgroup("/"), None);
        assert_eq!(classify_cgroup("/init.scope"), None);
        assert_eq!(
            classify_cgroup("/user.slice/user-1000.slice/session-2.scope"),
            None
        );
        assert_eq!(
            classify_cgroup("/machine.slice/machine-qemu\\x2dvm.scope"),
            None
        );
        assert_eq!(
            classify_cgroup("/lxc/abc123")
                .as_ref()
                .map(|(r, i)| (r.as_str(), i.as_str())),
            Some(("lxc", "abc123"))
        );
    }

    #[test]
    fn hup_bit_detects_sighup_ignores() {
        // SigIgn hex masks: bit 0 = SIGHUP (signal 1)
        assert!(hup_bit("0000000000000001")); // only SIGHUP ignored (nohup)
        assert!(hup_bit("0000000000000007")); // SIGHUP + INT + QUIT
        assert!(!hup_bit("0000000000000004")); // SIGINT ignored, HUP not
        assert!(!hup_bit("0000000000000000"));
        assert!(!hup_bit("not-hex"));
    }

    #[test]
    fn proc_stat_parses_aggregate_and_cores() {
        let text = "\
cpu  100 0 50 800 10 0 10 5 0 0
cpu0 60 0 30 400 10 0 5 5 0 0
cpu1 40 0 20 400 0 0 5 0 0 0
intr 12345
btime 1700000000
";
        let snap = parse_stat_snapshot(text);
        let t = snap.total.expect("aggregate cpu line");
        // total = user+nice+sys+idle+iowait+irq+softirq+steal = 975
        assert_eq!(t.total, 975);
        // idle bucket includes iowait: 800+10
        assert_eq!(t.idle, 810);
        assert_eq!(snap.cores.len(), 2);
        assert_eq!(snap.cores[0].total, 510);
        // a header-only read still parses (empty snapshot)
        assert_eq!(parse_stat_snapshot("intr 1\n").total, None);
    }

    #[test]
    fn busy_percent_math() {
        let prev = StatTicks { idle: 810, total: 975 };
        let cur = StatTicks { idle: 900, total: 1175 };
        // 200 new ticks, 90 idle → 55% busy
        let p = busy_between(prev, cur).expect("delta");
        assert!((p - 55.0).abs() < 0.01, "{p}");
        // no elapsed ticks → None (not a fake 0%)
        assert_eq!(busy_between(cur, cur), None);
        // counters going backwards (hotplug) → None
        assert_eq!(busy_between(cur, prev), None);
    }

    #[test]
    fn meminfo_and_loadavg_parse() {
        let text = "\
MemTotal:       16384000 kB
MemFree:         1024000 kB
MemAvailable:    8192000 kB
SwapTotal:       2048000 kB
SwapFree:        1024000 kB
HugePages_Total:       0
";
        let (mu, ma, mt, su, st) = parse_meminfo(text);
        // the parser reports KiB; system_stats does the /1024 to MB
        assert_eq!(mt, Some(16_384_000));
        assert_eq!(mu, Some(8_192_000), "used = total - MemAvailable");
        assert_eq!(ma, Some(8_192_000), "avail rides along for the floor alert");
        // no MemAvailable → MemFree fallback (the fixture carries
        // MemFree: 1024000 kB — used = 16384000 − 1024000)
        let fallback = text.replace("MemAvailable:    8192000 kB\n", "");
        assert_eq!(parse_meminfo(&fallback).0, Some(15_360_000));
        assert_eq!(parse_meminfo(&fallback).1, Some(1_024_000));
        assert_eq!((su, st), (Some(1_024_000), Some(2_048_000)));
        let (l1, l5, l15) = parse_loadavg("0.52 0.58 0.59 2/1234 5678\n");
        assert_eq!((l1, l5, l15), (Some(0.52), Some(0.58), Some(0.59)));
    }

    #[test]
    fn psi_file_parses_some_full_avg10() {
        // the exact /proc/pressure/cpu shape: no `full` line on cpu
        let cpu = "some avg10=1.23 avg60=0.50 avg300=0.20 total=12345678\n";
        assert_eq!(parse_psi_file(cpu), (1.23, 0.0));
        // memory/io carry both lines
        let mem = "some avg10=4.00 avg60=2.00 avg300=1.00 total=999\n\
                   full avg10=0.10 avg60=0.05 avg300=0.01 total=5\n";
        assert_eq!(parse_psi_file(mem), (4.0, 0.1));
        // garbage / empty degrades to zeros, never a panic
        assert_eq!(parse_psi_file(""), (0.0, 0.0));
        assert_eq!(parse_psi_file("some avg10=oops avg60=0 total=0\n"), (0.0, 0.0));
    }

    #[test]
    fn psi_stats_line_and_worst_full() {
        let mut s = super::super::PsiStats {
            cpu_some: 1.0,
            mem_full: 7.5,
            io_some: 2.0,
            ..Default::default()
        };
        assert_eq!(s.worst_full(), 7.5, "mem full is the worst");
        s.io_full = 9.9;
        assert_eq!(s.worst_full(), 9.9);
        let line = super::super::PsiStats::default().line();
        assert!(line.contains("cpu 0.0/0.0") && line.contains("io 0.0/0.0"), "{line}");
    }
}
