use serde::{Deserialize, Serialize};

pub type Pid = i32;

/// Everything we know about one process. Fields are optional because
/// each platform fills in a different subset (and permissions limit more).
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Process {
    pub pid: Pid,
    pub ppid: Option<Pid>,
    pub name: String,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub cmdline: Vec<String>,
    pub cwd: Option<String>,
    pub user: Option<String>,
    pub uid: Option<u32>,
    /// Unix timestamp (seconds) the process started, when resolvable.
    pub started: Option<i64>,
    /// Only collected when the user asks for it; None = unavailable
    /// (other user's process, SIP, unsupported platform...).
    pub env: Option<Vec<(String, String)>>,
    pub kernel_thread: bool,
    /// Average CPU percent over the process lifetime (what ps pcpu reports).
    pub cpu: Option<f64>,
    /// Resident set size in KiB.
    pub mem_kb: Option<u64>,
    /// Virtual memory size in KiB (macOS ps vsz / Linux VmSize).
    pub vm_kb: Option<u64>,
    /// Anonymous (private) resident memory in KiB (Linux RssAnon).
    pub private_kb: Option<u64>,
    /// OS thread count, when the platform exposes it.
    pub threads: Option<u32>,
    /// Swap currently charged to this process (KiB, Linux VmSwap) — the
    /// "who is sitting in swap" answer when the machine saturates. None
    /// off Linux.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_kb: Option<u64>,
    /// Cumulative disk I/O: bytes + syscall ops (Linux /proc/<pid>/io).
    pub io_read_bytes: Option<u64>,
    pub io_read_ops: Option<u64>,
    pub io_write_bytes: Option<u64>,
    pub io_write_ops: Option<u64>,
    /// Cumulative CPU time in milliseconds — the sampling history uses the
    /// delta between refreshes for a true instantaneous percent.
    pub cpu_time_ms: Option<u64>,
    /// Kernel process state letter when the platform exposes it (Linux stat,
    /// macOS ps state=): R/S/D/Z/T. Z (zombie) and T (stopped) feed warnings.
    pub state: Option<String>,
    /// True when the process was forked from a non-init parent (Go witr's
    /// `{forked}` tag): ppid != 1 and the parent isn't the init system.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub forked: bool,
    /// Repository name when the process's working directory sits inside a git
    /// work tree, and the checked-out branch ("" when HEAD is detached).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    /// Container identity line for `-c` targets whose main process is visible
    /// on the host: "docker: web (id abc123def456) [running]".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Effective Linux capability names (from /proc/<pid>/status CapEff).
    /// Empty on other platforms or when unreadable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// NVIDIA GPU usage from `nvidia-smi pmon`: SM utilization percent and
    /// dedicated memory in MiB. Only filled when the host exposes an NVIDIA
    /// GPU and the caller enriches the listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_sm_pct: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_mem_mb: Option<u64>,
    /// True when the process ignores SIGHUP (nohup / disown): it survives
    /// terminal close. Linux only (/proc/<pid>/status SigIgn).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hup_ignored: bool,
    /// Controlling terminal: "ttys004" / "pts/3" style name, "-" when the
    /// process runs detached (no controlling terminal — daemons, and
    /// anything nohup'd), None when the platform doesn't report one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
    /// Process group id (stat field 5 / ps pgid=) — "these processes were
    /// spawned as one job" groups shell pipelines and job control.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pgid: Option<Pid>,
    /// Session id (stat field 6 / ps sess=) — the session leader's pid;
    /// processes sharing a sid belong to one login / daemon session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<Pid>,
    /// cgroup v2 path relative to /sys/fs/cgroup (Linux only, detail-time),
    /// with the cgroup's memory.current and cpu.stat usage_usec alongside.
    /// "Is this memory the process's own or the whole container's" — the
    /// cgroup view answers it. None off Linux / at the root cgroup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_mem_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_cpu_usec: Option<u64>,
    /// Owning host in fleet mode (`--remote` over several `--serve`
    /// peers) — filled by the fetch when more than one host is in play;
    /// local runs and single-host remote leave it None. Drives the HOST
    /// column on the fleet top board and the fleet CSV rows (whose
    /// section-divider lines never reached scripts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

impl Process {
    /// One-line command representation for display.
    pub fn command_line(&self) -> String {
        if self.cmdline.is_empty() {
            self.name.clone()
        } else {
            self.cmdline.join(" ")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Child {
    pub pid: Pid,
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Socket {
    pub proto: String, // tcp / tcp6 / udp / udp6
    pub local_addr: String,
    pub local_port: u16,
    pub peer_addr: Option<String>,
    pub peer_port: Option<u16>,
    pub state: String, // LISTEN / ESTABLISHED / UNCONNECTED ...
    pub pid: Option<Pid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Container {
    pub runtime: String, // docker / podman / nerdctl
    pub id: String,
    pub name: String,
    pub image: String,
    pub command: String, // truncated command from the runtime listing
    pub state: String,
    pub status: String, // human readable, e.g. "Up 2 weeks (healthy)"
    pub ports: String,  // published ports, e.g. "0.0.0.0:8088->8088/tcp"
    /// Owning Kubernetes pod ("namespace/name") when the container runs in
    /// k8s and kubectl could see it. None elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// Restart count from the runtime's inspect (docker/podman/nerdctl).
    /// None when not fetched or unsupported — 0 alone is meaningful (the
    /// restart policy never fired).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
    /// Live CPU percent + memory usage from a background
    /// `stats --no-stream` sweep. None until the first sweep lands (stats
    /// cost seconds per container, so they ride a slower cadence than the
    /// listing itself).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_mb: Option<u64>,
    /// Docker Compose project this container belongs to
    /// (`com.docker.compose.project` label), however the runtime formats
    /// its labels. None outside compose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose: Option<String>,
    /// The systemd unit whose cgroup subtree carries this container
    /// ("/system.slice/prometheus.service/libpod-x.scope" →
    /// "prometheus.service") — quadlet and unit-managed runtimes; plain
    /// docker scopes sit directly under system.slice and stay None.
    /// Linux cgroup v2 only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Cumulative cgroup CPU-throttle time (usec) — Linux reads
    /// cpu.stat's throttled_usec for the container's cgroup. None off
    /// Linux / off cgroup v2 / when no container pid was found to supply
    /// the path. Consumers diff it against their previous sweep for a
    /// live "this container is CPU-starved" percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throttled_usec: Option<u64>,
    /// Cumulative oom_kill count from the cgroup's memory.events — the
    /// kernel OOM-killed inside this container, even when the runtime
    /// restarts it so fast the exit code never says OOM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kills: Option<u64>,
    /// Cumulative cgroup disk I/O (io.stat rbytes/wbytes summed across
    /// devices) — Linux reads it on the same sweep as the throttle/OOM
    /// signals; consumers diff for a live rate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_read_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_write_bytes: Option<u64>,
    /// Per-device cumulative disk I/O (cgroup io.stat lines matched to
    /// kernel device names) — the "which container hammers which disk"
    /// answer, Linux with cgroup v2 only. None where the platform can't
    /// attribute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_by_device: Option<Vec<ContainerDeviceIo>>,
}

/// One container's cumulative I/O against one device.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ContainerDeviceIo {
    pub device: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// One service-manager unit: a systemd unit (Linux), a launchd job (macOS)
/// or a Windows service (SCM). The Services tab lists these; `pid` links a
/// running unit into the process tables (systemd resolves MainPID lazily,
/// on Enter).
// Deserialize feeds the fleet --services merge (peers' /api/services
// tables arrive as JSON and gain their owning host here)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub manager: String, // systemd / launchd / scm
    pub name: String,    // unit name / launchd label / service name
    pub state: String,   // active/running · exited · failed · stopped…
    pub desc: String,    // unit description / service display name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<Pid>,
    /// cgroup memory.current (bytes) — Linux systemd services only; None
    /// elsewhere or when the slice isn't populated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_current: Option<u64>,
    /// cgroup cpu.stat usage_usec (cumulative, µs) — same platform scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_time_us: Option<u64>,
    /// cgroup io.stat resolved per device — the "which service hammers
    /// which disk" layer between the process table and the containers.
    /// Linux systemd only; None elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_by_device: Option<Vec<ContainerDeviceIo>>,
    /// The fleet label (bare host:port) this unit came from — set by the
    /// fleet --services merge when more than one peer is in play. Local
    /// runs and single-host remote leave it None, exactly like
    /// [`Process::host`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The unit's non-LISTEN connection count from the peer's snapshot —
    /// set by the fleet --services merge; local tables leave it None and
    /// the CONNS column hides (zero dead width).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conns: Option<u64>,
}

impl Container {
    /// The bracketed state/health tag: healthy when reported healthy, the
    /// health verdict otherwise, else the state when it isn't "running".
    pub fn state_tag(&self) -> String {
        let health = self.status.rsplit(['(', ')']).find(|s| {
            matches!(
                s.trim(),
                "healthy" | "unhealthy" | "starting" | "restarting"
            )
        });
        if let Some(h) = health {
            return h.trim().to_string();
        }
        if self.state != "running" && !self.state.is_empty() {
            return self.state.clone();
        }
        String::new()
    }

    /// "docker: web (id abc123def456) [running]" — the identity line shown
    /// for `-c` targets, mirroring Go witr's FormatContainerLine.
    pub fn format_line(&self) -> String {
        let mut parts = if self.runtime.is_empty() {
            self.name.clone()
        } else {
            format!("{}: {}", self.runtime, self.name)
        };
        let short: String = self.id.chars().take(12).collect();
        if !short.is_empty() {
            parts.push_str(&format!(" (id {short})"));
        }
        let tag = self.state_tag();
        if !tag.is_empty() {
            parts.push_str(&format!(" [{tag}]"));
        }
        if let Some(pod) = &self.pod {
            parts.push_str(&format!(" · pod {pod}"));
        }
        if self.restarts.is_some_and(|n| n > 0) {
            parts.push_str(&format!(" ({} restarts)", self.restarts.unwrap()));
        }
        parts
    }

    /// Substring/exact match across name, image, command, ports and ID
    /// prefix (≥ 4 hex chars, like docker accepts).
    pub fn matches_query(&self, query: &str, exact: bool) -> bool {
        let q = query.to_lowercase();
        let hex_ok = q.len() >= 4 && !q.is_empty() && q.chars().all(|c| c.is_ascii_hexdigit());
        if hex_ok {
            let id = self.id.to_lowercase();
            if if exact {
                id == q || (id.len() > 12 && id[..12] == *q)
            } else {
                id.starts_with(&q)
            } {
                return true;
            }
        }
        let fields = [
            self.name.to_lowercase(),
            self.image.to_lowercase(),
            self.command.to_lowercase(),
            self.ports.to_lowercase(),
        ];
        for f in fields {
            if f.is_empty() {
                continue;
            }
            if exact {
                if f == q {
                    return true;
                }
            } else if f.contains(&q) {
                return true;
            }
        }
        false
    }
}

/// One file lock, for the Locks tab and the detail page's Locks section.
/// On Linux this comes from /proc/locks (paths resolved through the
/// holder's fd table); on macOS from `lsof` lock flags plus a
/// `.lock`/`.pid` filename heuristic (the kernel doesn't export lock
/// tables there — see platform::macos::list_locks).
#[derive(Debug, Clone, Serialize)]
pub struct LockEntry {
    /// /proc/locks id, or the lsof fd token (e.g. "3uW") on macOS.
    pub id: String,
    /// POSIX / FLOCK / MAND (Linux); always "FLOCK" on macOS. Serialized as
    /// "type" to match the Go witr's LockedFile field name.
    #[serde(rename = "type")]
    pub kind: String,
    /// READ / WRITE / RW.
    pub mode: String,
    pub pid: Option<Pid>,
    /// Holder's process name.
    pub owner: String,
    /// Resolved file path; falls back to the device:inode literal on Linux
    /// when the holder's fd table isn't readable.
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Source {
    /// systemd | launchd | windows-service | cron | container | supervisor | ssh | shell | init
    pub kind: String,
    pub label: Option<String>,
    pub detail: Option<String>,
    /// Restart count reported by the service manager (systemd NRestarts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum TargetSpec {
    Name { pattern: String, exact: bool },
    Pid { pid: Pid },
    Port { port: u16 },
    File { path: String },
    Container { query: String, exact: bool },
}

impl TargetSpec {
    pub fn describe(&self) -> String {
        match self {
            TargetSpec::Name { pattern, exact } => {
                if *exact {
                    format!("process named \"{}\" (exact)", pattern)
                } else {
                    format!("process matching \"{}\"", pattern)
                }
            }
            TargetSpec::Pid { pid } => format!("pid {}", pid),
            TargetSpec::Port { port } => format!("port {}", port),
            TargetSpec::File { path } => format!("file {}", path),
            TargetSpec::Container { query, exact } => {
                if *exact {
                    format!("container named \"{}\" (exact)", query)
                } else {
                    format!("container matching \"{}\"", query)
                }
            }
        }
    }

    /// Short label for the multi-target divider: `----- [pid: 12] -----`.
    pub fn divider_label(&self) -> String {
        match self {
            TargetSpec::Name { pattern, .. } => format!("name: {pattern}"),
            TargetSpec::Pid { pid } => format!("pid: {pid}"),
            TargetSpec::Port { port } => format!("port: {port}"),
            TargetSpec::File { path } => format!("file: {path}"),
            TargetSpec::Container { query, .. } => format!("container: {query}"),
        }
    }
}

/// What one `file_overview` probe yields for a process: open-file display
/// lines, file locks, and fd-table usage when the platform can read it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FileOverview {
    pub files: Vec<String>,
    pub locks: Vec<LockEntry>,
    /// (open fds, soft "Max open files" limit). None when either side is
    /// unreadable or unlimited.
    pub fd_usage: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetReport {
    /// Bump when a serialized field changes meaning, so `--json` consumers
    /// can branch safely (current: 1).
    pub schema_version: u32,
    pub target: TargetSpec,
    /// false = nothing matched (report carries the reason in `error`)
    pub found: bool,
    pub error: Option<String>,
    /// The process(es) the target resolved to. Multiple when a name
    /// matches several processes.
    pub matches: Vec<Process>,
    /// Ancestor chain, root first, the matched process last.
    pub ancestry: Vec<Process>,
    /// Direct children of each matched process.
    pub children: Vec<Child>,
    pub source: Option<Source>,
    pub sockets: Vec<Socket>,
    pub warnings: Vec<String>,
    /// File locks held by the matched process. Only collected when the
    /// caller asks for deep file data (CLI / TUI detail page).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locks: Vec<LockEntry>,
    /// Open-file display lines, same collection gate as `locks`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_files: Option<Vec<String>>,
    /// (open fds, soft limit) for the matched process, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fd_usage: Option<(u64, u64)>,
    /// Aggregated risk signals for the (first) matched process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<crate::risk::Risk>,
    /// The lookup hit a permission wall (socket owners / file holders hidden
    /// to this user). Drives exit code 3.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub permission_denied: bool,
    /// For `-c` targets whose main process is NOT visible on this host
    /// (Docker Desktop, podman machine): the runtime-side view of the
    /// container, rendered as a fallback report. `found` is false then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<Container>,
    /// sha256 + code-signature verdict of the first match's binary. Only
    /// collected when the caller asks for deep binary info (export /
    /// detail page) — hashing is too expensive for listings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<crate::binary_id::BinaryIdentity>,
}

impl TargetReport {
    #[allow(clippy::too_many_arguments)]
    pub fn not_found(target: TargetSpec, error: String) -> Self {
        TargetReport {
            schema_version: 1,
            target,
            found: false,
            error: Some(error),
            matches: Vec::new(),
            ancestry: Vec::new(),
            children: Vec::new(),
            source: None,
            sockets: Vec::new(),
            warnings: Vec::new(),
            locks: Vec::new(),
            open_files: None,
            fd_usage: None,
            risk: None,
            permission_denied: false,
            container: None,
            binary: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container() -> Container {
        Container {
            runtime: "docker".into(),
            id: "abc123def456".into(),
            name: "web".into(),
            image: "nginx".into(),
            command: String::new(),
            state: "running".into(),
            status: "Up 2 weeks".into(),
            ports: String::new(),
            pod: None,
            restarts: None,
            cpu_pct: None,
            mem_used_mb: None,
            mem_total_mb: None,
    throttled_usec: None,
    oom_kills: None,
    io_by_device: None,
    compose: None,
    service: None,
    io_read_bytes: None,
    io_write_bytes: None,
        }
    }

    #[test]
    fn format_line_pod_and_restarts() {
        // plain running state gets no bracket tag (only non-running states)
        let mut c = container();
        assert_eq!(c.format_line(), "docker: web (id abc123def456)");
        c.pod = Some("prod/web".into());
        assert_eq!(c.format_line(), "docker: web (id abc123def456) · pod prod/web");
        c.restarts = Some(2);
        assert_eq!(
            c.format_line(),
            "docker: web (id abc123def456) · pod prod/web (2 restarts)"
        );
        // zero restarts is noise — omitted
        c.restarts = Some(0);
        assert!(c.format_line().contains("pod prod/web"));
        assert!(!c.format_line().contains("restart"));
    }
}
