//! Windows: ToolHelp32 snapshot for the process table; PowerShell
//! (Get-CimInstance) batched per-target for cmdline/user/start time;
//! netstat -ano for port ownership; tasklist /svc for service names.

use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::model::{Pid, Process, Socket, Source};
use crate::platform::{
    Capabilities, MountUsage, PlatError, PlatResult, Platform, SystemStats, Users,
};
use crate::util::{basename, run, split_host_port};

const PS_TIMEOUT: Duration = Duration::from_secs(20);
const NETSTAT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Windows {
    users: Users,
}

impl Windows {
    pub fn new(users: Users) -> Self {
        Windows { users }
    }
}

// ---------- system resources (system page 'y') ----------

/// Parse the [`Windows::system_stats`] script output: `cpu <name> <pct>`
/// lines (name `_Total` or `0,1`) and one `mem <total_kib> <free_kib>`.
/// The perf-counter values are already cooked percents — no delta state.
fn parse_windows_system_stats(text: &str) -> SystemStats {
    let mut out = SystemStats::default();
    let mut total = 0u64;
    let mut free = 0u64;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("cpu") => {
                let (name, pct) = match (it.next(), it.next()) {
                    (Some(n), Some(p)) => (n, p),
                    _ => continue,
                };
                let Ok(pct) = pct.parse::<f64>() else {
                    continue;
                };
                if name == "_Total" {
                    out.cpu_percent = Some(pct.clamp(0.0, 100.0));
                } else if name.contains(',') {
                    out.cores.push(pct.clamp(0.0, 100.0));
                }
            }
            Some("mem") => {
                if let (Some(t), Some(f)) = (it.next(), it.next()) {
                    total = t.parse().unwrap_or(0);
                    free = f.parse().unwrap_or(0);
                }
            }
            _ => {}
        }
    }
    if total > 0 {
        out.mem_total_mb = Some(total / 1024);
        out.mem_used_mb = Some(total.saturating_sub(free) / 1024);
    }
    out
}

/// Parse the [`Windows::mount_usage`] script output: one
/// `disk <DeviceID> <size_bytes> <used_bytes>` row per local fixed disk.
fn parse_windows_mounts(text: &str) -> Vec<MountUsage> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("disk") {
            continue;
        }
        let (Some(target), Some(total), Some(used)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let (Ok(total), Ok(used)) = (total.parse::<u64>(), used.parse::<u64>()) else {
            continue;
        };
        if total == 0 {
            continue;
        }
        out.push(MountUsage {
            target: target.to_string(),
            total_mb: total / 1024 / 1024,
            used_mb: used / 1024 / 1024,
            ..Default::default()
        });
    }
    out
}

/// `disk <instance> <busy_pct> <queue> <rps> <wps>` rows from the
/// formatted physical-disk perf-counter class → per-device IO samples.
/// The instance name holds spaces ("0 C: D:"), so the four numbers are
/// read from the line's end, like the NIC parser. `_Total` is dropped —
/// it double-counts every real instance. The formatted class reports
/// cooked per-second values (no delta state, unlike the Linux diff), so
/// busy% is Some from the very first sweep; PercentDiskTime can exceed
/// 100 on multi-spindle instances, clamped like the Linux diff.
fn parse_windows_disks(text: &str) -> Vec<super::DiskIoSample> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("disk") {
            continue;
        }
        let fields: Vec<&str> = it.collect();
        if fields.len() < 5 {
            continue;
        }
        let name = fields[..fields.len() - 4].join(" ");
        if name.is_empty() || name == "_Total" {
            continue;
        }
        let Ok(vals) = fields[fields.len() - 4..]
            .iter()
            .map(|v| v.parse::<f64>())
            .collect::<Result<Vec<f64>, _>>()
        else {
            continue;
        };
        out.push(super::DiskIoSample {
            device: name,
            busy_pct: Some(vals[0].clamp(0.0, 100.0)),
            in_flight: vals[1].max(0.0) as u32,
            read_iops: Some(vals[2].max(0.0)),
            write_iops: Some(vals[3].max(0.0)),
        });
    }
    out
}

/// `nic <name> <rx_bytes> <tx_bytes>` lines → cumulative counters. Names
/// with spaces survive because the numbers are read from the line's end.
/// Loopback never appears as an adapter here, so no explicit skip.
fn parse_windows_nics(text: &str) -> Vec<super::NicCounters> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("nic") {
            continue;
        }
        let fields: Vec<&str> = it.collect();
        if fields.len() < 3 {
            continue;
        }
        let (Ok(rx), Ok(tx)) = (
            fields[fields.len() - 2].parse::<u64>(),
            fields[fields.len() - 1].parse::<u64>(),
        ) else {
            continue;
        };
        let name = fields[..fields.len() - 2].join(" ");
        if name.is_empty() {
            continue;
        }
        out.push(super::NicCounters {
            name,
            rx_bytes: rx,
            tx_bytes: tx,
            // Get-NetAdapterStatistics exposes Discarded/ErrorPackets but
            // the column mapping isn't verified — leave 0 (the drop
            // sentinel disarms on an all-zero total)
            rx_drops: 0,
            tx_drops: 0,
        });
    }
    out
}

// ---------- ToolHelp32 process snapshot ----------

#[derive(Debug, Clone)]
struct SnapProc {
    pid: Pid,
    ppid: Pid,
    exe: String,
}

fn toolhelp_snapshot() -> PlatResult<Vec<SnapProc>> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|e| PlatError::Failed(format!("CreateToolhelp32Snapshot: {}", e)))?;
            let mut out = Vec::new();
            let mut entry = PROCESSENTRY32W::default();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let exe = String::from_utf16_lossy(
                        &entry.szExeFile[..entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(0)],
                    );
                    out.push(SnapProc {
                        pid: entry.th32ProcessID as Pid,
                        ppid: entry.th32ParentProcessID as Pid,
                        exe,
                    });
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            Ok(out)
        }
    }
    #[cfg(not(windows))]
    {
        Err(PlatError::Unsupported("windows-only snapshot".into()))
    }
}

/// One thread snapshot, folded into pid → live-thread counts. Same cost
/// class as the process snapshot itself (one kernel walk), so the listing
/// can carry the Threads column the way Linux's /proc stat does.
fn thread_counts() -> Option<std::collections::HashMap<Pid, u32>> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD,
            THREADENTRY32,
        };
        let mut out: std::collections::HashMap<Pid, u32> = std::collections::HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).ok()?;
            let mut entry = THREADENTRY32::default();
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut entry).is_ok() {
                loop {
                    *out
                        .entry(entry.th32OwnerProcessID as Pid)
                        .or_insert(0) += 1;
                    if Thread32Next(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        Some(out)
    }
    #[cfg(not(windows))]
    {
        None // windows-only snapshot
    }
}

// ---------- Restart Manager file holders ----------

/// Which pids hold `path` open / locked, via the Restart Manager API
/// (rstrtmgr.dll) — the same mechanism MSI installers use to find apps to
/// shut down. Works without admin for most files and needs no Sysinternals.
#[cfg(windows)]
fn rm_file_pids(path: &str) -> PlatResult<Vec<Pid>> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_MORE_DATA;
    use windows::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, RM_PROCESS_INFO,
        CCH_RM_SESSION_KEY,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe {
        let mut session: u32 = 0;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr()))
            .ok()
            .map_err(|e| PlatError::Failed(format!("RmStartSession: {e}")))?;
        let result = (|| -> PlatResult<Vec<Pid>> {
            let path_w = wide(path);
            let paths = [PCWSTR(path_w.as_ptr())];
            RmRegisterResources(session, Some(&paths), None, None)
                .ok()
                .map_err(|e| PlatError::Failed(format!("RmRegisterResources: {e}")))?;
            // RmGetList is two-phase: the first call reports how many
            // entries are needed (ERROR_MORE_DATA), the second fills them.
            let mut needed: u32 = 0;
            let mut count: u32 = 0;
            let mut reasons: u32 = 0;
            let mut buf: Vec<RM_PROCESS_INFO> = Vec::new();
            let res = RmGetList(session, &mut needed, &mut count, Some(buf.as_mut_ptr()), &mut reasons);
            if res == ERROR_MORE_DATA {
                buf = vec![RM_PROCESS_INFO::default(); needed as usize];
                count = needed;
                RmGetList(session, &mut needed, &mut count, Some(buf.as_mut_ptr()), &mut reasons)
                    .ok()
                    .map_err(|e| PlatError::Failed(format!("RmGetList: {e}")))?;
            } else {
                res.ok()
                    .map_err(|e| PlatError::Failed(format!("RmGetList: {e}")))?;
            }
            buf.truncate(count as usize);
            Ok(buf
                .into_iter()
                .map(|info| info.Process.dwProcessId as Pid)
                .collect())
        })();
        let _ = RmEndSession(session);
        result
    }
}

// ---------- PowerShell helpers ----------

/// Minimal base64 (standard alphabet, padding) for -EncodedCommand.
fn base64_utf16le(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

fn run_powershell(script: &str) -> PlatResult<String> {
    let encoded = base64_utf16le(script);
    run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ],
        PS_TIMEOUT,
    )
    .map_err(|e| PlatError::Failed(format!("powershell: {}", e)))
}

#[derive(Debug, Deserialize)]
struct PsProc {
    pid: i64,
    #[serde(default)]
    ppid: Option<i64>,
    #[serde(default)]
    exe: Option<String>,
    #[serde(default)]
    cmd: Option<String>,
    #[serde(default)]
    started: Option<serde_json::Value>,
    #[serde(default)]
    user: Option<String>,
}

/// Parse the DateTime shapes PowerShell produces for CIM values:
/// PS 5.1 → "/Date(1694499200123)/" (UTC ms), PS 7 → ISO 8601 string.
fn ps_datetime_to_unix(v: &serde_json::Value) -> Option<i64> {
    let s = v.as_str()?;
    if let Some(rest) = s.strip_prefix("/Date(") {
        let ms: i64 = rest.trim_end_matches(")/").parse().ok()?;
        return Some(ms / 1000);
    }
    // ISO: 2026-09-12T08:31:05[.123][Z]
    let (date, rest) = s.split_once('T')?;
    let d: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    if d.len() != 3 {
        return None;
    }
    let time_part = rest.trim_end_matches('Z');
    let t: Vec<f64> = time_part
        .split(':')
        .filter_map(|x| x.parse().ok())
        .collect();
    if t.len() < 2 {
        return None;
    }
    let days = days_from_civil(d[0], d[1] as u32, d[2] as u32);
    Some(days * 86_400 + t[0] as i64 * 3600 + t[1] as i64 * 60 + (t.get(2).cloned().unwrap_or(0.0) as i64))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Query cmdline/exe/started/user for a batch of pids in one PowerShell call.
fn cim_details(pids: &[Pid]) -> Vec<PsProc> {
    if pids.is_empty() {
        return Vec::new();
    }
    let filter = pids
        .iter()
        .map(|p| format!("ProcessId={}", p))
        .collect::<Vec<_>>()
        .join(" OR ");
    let script = format!(
        "Get-CimInstance Win32_Process -Filter '{0}' | ForEach-Object {{ \
         $o = $_ | Invoke-CimMethod -MethodName GetOwner; \
         [PSCustomObject]@{{ pid = $_.ProcessId; ppid = $_.ParentProcessId; \
         exe = $_.ExecutablePath; cmd = $_.CommandLine; started = $_.CreationDate; \
         user = if ($o -and $o.User) {{ '{1}' + $o.Domain + '{1}' + $o.User }} else {{ $null }} }} }} \
         | ConvertTo-Json -Compress -Depth 3",
        filter, "\\"
    );
    let Ok(out) = run_powershell(&script) else {
        return Vec::new();
    };
    let text = out.trim();
    if text.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<PsProc>(text) {
        Ok(one) => vec![one],
        Err(_) => serde_json::from_str::<Vec<PsProc>>(text).unwrap_or_default(),
    }
}

// ---------- netstat ----------

/// Parse the `h <pid> <handles>` lines the fd_counts sweep emits.
fn parse_handle_counts(text: &str) -> Option<std::collections::HashMap<Pid, u64>> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("h") {
            continue;
        }
        if let (Some(pid), Some(handles)) = (
            parts.next().and_then(|s| s.parse().ok()),
            parts.next().and_then(|s| s.parse().ok()),
        ) {
            map.insert(pid, handles);
        }
    }
    (!map.is_empty()).then_some(map)
}

fn parse_netstat(text: &str, proto_hint: &str) -> Vec<Socket> {
    let _ = proto_hint;
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4
            || !(cols[0].eq_ignore_ascii_case("tcp") || cols[0].eq_ignore_ascii_case("udp"))
        {
            continue;
        }
        let pid: Pid = match cols.last().and_then(|c| c.parse().ok()) {
            Some(p) => p,
            None => continue,
        };
        let state = if cols.len() >= 5 {
            cols[3].to_string()
        } else {
            "UNCONNECTED".into()
        };
        let (Some((laddr, lport)), foreign) = (split_host_port(cols[1]), cols[2]) else {
            continue;
        };
        let (faddr, fport) = split_host_port(foreign)
            .filter(|(_, p)| *p != 0)
            .unwrap_or((String::new(), 0));
        let mut proto = cols[0].to_ascii_lowercase();
        // netstat prints IPv6 locals bracketed: [::]:445
        if cols[1].starts_with('[') {
            proto.push('6');
        }
        out.push(Socket {
            proto,
            local_addr: laddr,
            local_port: lport,
            peer_addr: if faddr.is_empty() { None } else { Some(faddr) },
            peer_port: if fport != 0 { Some(fport) } else { None },
            state,
            pid: Some(pid),
        });
    }
    out
}

fn netstat_sockets(port: u16) -> PlatResult<Vec<Socket>> {
    let mut out = Vec::new();
    for proto in ["tcp", "udp"] {
        let out_text = std::process::Command::new("netstat")
            .args(["-ano", "-p", proto])
            .output()
            .map_err(|e| PlatError::Failed(format!("netstat: {}", e)))?;
        let text = String::from_utf8_lossy(&out_text.stdout);
        out.extend(
            parse_netstat(&text, proto)
                .into_iter()
                .filter(|s| s.local_port == port),
        );
    }
    Ok(out)
}

/// Full netstat sweep for the TUI Ports tab. `listen_only` keeps tcp
/// LISTENING rows (the default view); the 'a' toggle keeps every state.
fn netstat_snapshot(listen_only: bool) -> PlatResult<Vec<Socket>> {
    let mut out = Vec::new();
    for proto in ["tcp", "udp"] {
        let out_text = std::process::Command::new("netstat")
            .args(["-ano", "-p", proto])
            .output()
            .map_err(|e| PlatError::Failed(format!("netstat: {}", e)))?;
        let text = String::from_utf8_lossy(&out_text.stdout);
        for s in parse_netstat(&text, proto) {
            let keep = if proto == "tcp" {
                !listen_only || s.state.eq_ignore_ascii_case("LISTENING")
            } else {
                true
            };
            if keep {
                out.push(s);
            }
        }
    }
    out.sort_by_key(|a| (a.proto.clone(), a.local_port));
    Ok(out)
}

// ---------- tasklist /svc ----------

/// CSV row `"name","pid","SvcA, Svc B"` → fields via quote-splitting.
fn parse_tasklist_csv(text: &str) -> Vec<(String, Pid, Vec<String>)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('"').enumerate().filter(|(i, _)| i % 2 == 1).map(|(_, f)| f).collect();
        if fields.len() < 3 {
            continue;
        }
        let Ok(pid) = fields[1].trim().parse() else { continue };
        let svcs = fields[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("n/a"))
            .collect();
        out.push((fields[0].to_string(), pid, svcs));
    }
    out
}

fn service_names(pid: Pid) -> Vec<String> {
    let Ok(out) = std::process::Command::new("tasklist")
        .args(["/svc", "/fo", "csv", "/nh", "/fi", &format!("PID eq {}", pid)])
        .output()
    else {
        return Vec::new();
    };
    parse_tasklist_csv(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .flat_map(|(_, _, svcs)| svcs)
        .collect()
}

/// tasklist /fo csv /nh row: `"name","pid","Console","1","123,456 K"` → (pid, mem_kb)
fn parse_tasklist_mem(text: &str) -> HashMap<Pid, u64> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line
            .split('"')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, f)| f)
            .collect();
        if fields.len() < 5 {
            continue;
        }
        let Ok(pid) = fields[1].trim().parse() else { continue };
        let mem: String = fields[4]
            .trim()
            .trim_end_matches(['K', 'k'])
            .trim()
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if let Ok(kb) = mem.parse() {
            map.insert(pid, kb);
        }
    }
    map
}

/// pid → cumulative CPU milliseconds, from one PowerShell pass over
/// Get-Process. ToolHelp32 carries no CPU accounting, so this is what feeds
/// the TUI's instantaneous-CPU% column (the sampling history in
/// history.rs takes the delta between refreshes). A failed probe (no
/// PowerShell, broken host) is cached for the process lifetime so the
/// refresh loop never pays for it twice.
fn cpu_time_map() -> Option<HashMap<Pid, u64>> {
    static UNAVAILABLE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if UNAVAILABLE.get().is_some() {
        return None;
    }
    let script = "Get-Process | Select-Object Id, \
                  @{n='cpuMs';e={[long]$_.TotalProcessorTime.TotalMilliseconds}} \
                  | ConvertTo-Json -Compress";
    match run("powershell", &["-NoProfile", "-Command", script], PS_TIMEOUT) {
        Ok(out) => parse_cpu_times(&out),
        Err(_) => {
            let _ = UNAVAILABLE.set(());
            None
        }
    }
}

/// `{"Id":123,"cpuMs":4567}` (or an array of those; PowerShell emits a bare
/// object for a single element, and `cpuMs` is null for protected
/// processes) → pid → cpu ms.
fn parse_cpu_times(json: &str) -> Option<HashMap<Pid, u64>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let items: Vec<serde_json::Value> = match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(_) => vec![v],
        _ => return None,
    };
    let mut map = HashMap::new();
    for it in items {
        let Some(pid) = it.get("Id").and_then(|p| p.as_i64()) else { continue };
        if let Some(ms) = it.get("cpuMs").and_then(|m| m.as_u64()) {
            map.insert(pid as Pid, ms);
        }
    }
    Some(map)
}

/// pid → (cumulative read bytes, cumulative write bytes), from one
/// PowerShell pass over Get-Process. PowerShell's extended type system
/// surfaces the Win32 IO_COUNTERS on Process objects as
/// ReadTransferCount/WriteTransferCount (null for protected processes).
/// A failed probe is cached for the process lifetime, like cpu_time_map.
fn io_transfer_map() -> Option<HashMap<Pid, (u64, u64)>> {
    static UNAVAILABLE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if UNAVAILABLE.get().is_some() {
        return None;
    }
    let script = "Get-Process | Select-Object Id, \
                  @{n='rb';e={[long]$_.ReadTransferCount}}, \
                  @{n='wb';e={[long]$_.WriteTransferCount}} \
                  | ConvertTo-Json -Compress";
    match run("powershell", &["-NoProfile", "-Command", script], PS_TIMEOUT) {
        Ok(out) => parse_io_transfers(&out),
        Err(_) => {
            let _ = UNAVAILABLE.set(());
            None
        }
    }
}

/// `{"Id":123,"rb":456,"wb":789}` (or an array; `rb`/`wb` are null for
/// protected processes and those entries are skipped) → pid → (r, w).
fn parse_io_transfers(json: &str) -> Option<HashMap<Pid, (u64, u64)>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let items: Vec<serde_json::Value> = match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(_) => vec![v],
        _ => return None,
    };
    let mut map = HashMap::new();
    for it in items {
        let Some(pid) = it.get("Id").and_then(|p| p.as_i64()) else { continue };
        let rb = it.get("rb").and_then(|m| m.as_u64());
        let wb = it.get("wb").and_then(|m| m.as_u64());
        if let (Some(rb), Some(wb)) = (rb, wb) {
            map.insert(pid as Pid, (rb, wb));
        }
    }
    Some(map)
}

impl Platform for Windows {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            file_lookup: cfg!(windows), // Restart Manager
            env: false,
        }
    }

    fn list_processes(&self) -> PlatResult<Vec<Process>> {
        let snap = toolhelp_snapshot()?;
        let mem = std::process::Command::new("tasklist")
            .args(["/fo", "csv", "/nh"])
            .output()
            .map(|o| parse_tasklist_mem(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
        let cpu = cpu_time_map().unwrap_or_default();
        let threads = thread_counts().unwrap_or_default();
        Ok(snap
            .into_iter()
            .map(|s| Process {
                pid: s.pid,
                ppid: Some(s.ppid),
                name: basename(&s.exe),
                mem_kb: mem.get(&s.pid).copied(),
                cpu_time_ms: cpu.get(&s.pid).copied(),
                threads: threads.get(&s.pid).copied().filter(|n| *n > 0),
                ..Default::default()
            })
            .collect())
    }

    /// Listing pass for the TUI IO column: one PowerShell pass over
    /// Get-Process. Kept out of [`Self::list_processes`] so CLI listings
    /// don't pay for a counter the table doesn't show.
    fn enrich_listing(&self, procs: &mut [Process]) {
        let Some(map) = io_transfer_map() else {
            return;
        };
        for p in procs.iter_mut() {
            if let Some((r, w)) = map.get(&p.pid) {
                p.io_read_bytes = Some(*r);
                p.io_write_bytes = Some(*w);
            }
        }
    }

    /// One PowerShell sweep: `Get-Process` exposes `HandleCount` for every
    /// process this user can see — the Windows analogue of an fd count
    /// (kernel handles: sockets, files, section objects...; Sysinternals
    /// surfaces the same counter as "Handles"). Paid once per call, same
    /// shape as the macOS lsof sweep.
    fn fd_counts(&self) -> Option<std::collections::HashMap<Pid, u64>> {
        let script = "Get-Process | ForEach-Object { \"h {0} {1}\" -f $_.Id, $_.HandleCount }\n";
        let text = run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PS_TIMEOUT,
        )
        .ok()?;
        parse_handle_counts(&text)
    }

    /// One PowerShell call: the OS class for memory, the formatted
    /// perf-counter classes for total + per-core CPU and the physical
    /// disks (cooked values — no delta state needed anywhere). Only
    /// sampled while the system page is open; load average doesn't exist
    /// on Windows.
    /// The SCM twins: one CIM sweep answers the failed-unit list (Stopped
    /// with a nonzero ExitCode — a hand-stopped service exits 0 and
    /// doesn't deserve a shout), the filtered object answers one unit's
    /// report with the SCM's own death record in ExitCode.
    fn failed_units(&self) -> Option<Vec<String>> {
        let script = "$ErrorActionPreference='SilentlyContinue'; \
                      Get-CimInstance Win32_Service | \
                      Where-Object { $_.State -ne 'Running' -and $_.ExitCode -ne 0 } | \
                      Select-Object Name | \
                      ConvertTo-Json -Compress";
        let text = crate::util::run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PS_TIMEOUT,
        )
        .ok()?;
        Some(super::parse_scm_failed(&text))
    }

    fn unit_report(&self, unit: &str) -> Option<super::UnitReport> {
        // strip quotes the CIM filter would choke on (service names with
        // a ' are legal; doubling it is PowerShell's escape)
        let safe = unit.replace('\'', "''");
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; \
             Get-CimInstance Win32_Service -Filter \"Name='{safe}'\" | \
             Select-Object Name,State,DisplayName,ProcessId,StartMode,ExitCode | \
             ConvertTo-Json -Compress"
        );
        let text = crate::util::run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            PS_TIMEOUT,
        )
        .ok()?;
        super::parse_scm_report(unit, &text)
    }

    fn system_stats(&self) -> Option<SystemStats> {
        let script = concat!(
            "$os = Get-CimInstance Win32_OperatingSystem\n",
            "\"mem {0} {1}\" -f $os.TotalVisibleMemorySize, $os.FreePhysicalMemory\n",
            "Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor | ",
            "ForEach-Object { \"cpu {0} {1}\" -f $_.Name, $_.PercentProcessorTime }\n",
            "Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk | ",
            "Where-Object { $_.Name -ne '_Total' } | ",
            "ForEach-Object { \"disk {0} {1} {2} {3} {4}\" -f $_.Name, $_.PercentDiskTime, ",
            "$_.CurrentDiskQueueLength, $_.DiskReadsPerSec, $_.DiskWritesPerSec }\n",
        );
        let text = run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PS_TIMEOUT,
        )
        .ok()?;
        let mut stats = parse_windows_system_stats(&text);
        stats.disks = parse_windows_disks(&text);
        Some(stats)
    }

    fn mount_usage(&self) -> Vec<MountUsage> {
        let script = concat!(
            "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ",
            "ForEach-Object { \"disk {0} {1} {2}\" -f $_.DeviceID, ",
            "$_.Size, ($_.Size - $_.FreeSpace) }\n",
        );
        let text = run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PS_TIMEOUT,
        )
        .unwrap_or_default();
        parse_windows_mounts(&text)
    }

    fn net_counters(&self) -> Vec<super::NicCounters> {
        let script = concat!(
            "Get-NetAdapterStatistics | ",
            "ForEach-Object { \"nic {0} {1} {2}\" -f $_.Name, ",
            "$_.ReceivedBytes, $_.SentBytes }\n",
        );
        let text = run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PS_TIMEOUT,
        )
        .unwrap_or_default();
        parse_windows_nics(&text)
    }

    fn detail(&self, brief: &Process, _want_env: bool) -> Process {
        let mut p = brief.clone();
        let details = cim_details(&[brief.pid]);
        if let Some(d) = details.first() {
            if let Some(ppid) = d.ppid {
                p.ppid = Some(ppid as Pid);
            }
            p.exe = d.exe.clone();
            if let Some(cmd) = &d.cmd {
                p.cmdline = vec![cmd.clone()];
            }
            p.started = d.started.as_ref().and_then(ps_datetime_to_unix);
            p.user = d.user.clone();
        }
        p
    }

    fn port_to_sockets(&self, port: u16) -> PlatResult<Vec<Socket>> {
        netstat_sockets(port)
    }

    fn list_sockets(&self) -> PlatResult<Vec<Socket>> {
        netstat_snapshot(true)
    }

    fn list_all_sockets(&self) -> PlatResult<Vec<Socket>> {
        netstat_snapshot(false)
    }

    fn file_to_pids(&self, path: &str) -> PlatResult<Vec<Pid>> {
        #[cfg(windows)]
        {
            rm_file_pids(path)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err(PlatError::Unsupported(
                "file holders need a Windows host (Restart Manager)".into(),
            ))
        }
    }

    fn container_of(&self, pid: Pid) -> Option<Source> {
        // No cgroups on Windows: fall back to the target's own command line
        // (Go witr's detectContainerFromCmdline).
        let cmdline = self.detail(
            &Process {
                pid,
                ..Default::default()
            },
            false,
        )
        .command_line();
        let label = container_from_cmdline(&cmdline)?;
        Some(Source {
            kind: "container".into(),
            label: Some(label),
            detail: Some("detected from the process command line".into()),
            ..Default::default()
        })
    }

    fn service_source(&self, chain: &[Process]) -> Option<Source> {
        let under_scm = chain.iter().any(|p| p.name.eq_ignore_ascii_case("services.exe"));
        if !under_scm {
            return None;
        }
        let target = chain.last()?;
        let svcs = service_names(target.pid);
        if !svcs.is_empty() {
            return Some(Source {
                kind: "windows-service".into(),
                label: Some(svcs.join(", ")),
                detail: Some("registered Windows service(s) (Service Control Manager)".into()),
                ..Default::default()
            });
        }
        Some(Source {
            kind: "windows-service".into(),
            label: None,
            detail: Some(format!(
                "descendant of the Service Control Manager (services.exe), but pid {} is itself not a registered service",
                target.pid
            )),
            ..Default::default()
        })
    }
}

/// Command-line container attribution for platforms without cgroups: the
/// runtime's name in the target's own command line, plus its `--name` when
/// present. Mirrors Go witr's detectContainerFromCmdline.
pub fn container_from_cmdline(cmdline: &str) -> Option<String> {
    if cmdline.is_empty() {
        return None;
    }
    let lower = cmdline.to_lowercase();
    let named = |flag: &str| -> Option<String> {
        let mut it = lower.split_whitespace();
        while let Some(tok) = it.next() {
            if tok == flag {
                if let Some(v) = it.next() {
                    if !v.starts_with('-') {
                        return Some(v.to_string());
                    }
                }
            }
            if let Some(v) = tok.strip_prefix(&format!("{}=", flag)) {
                return Some(v.to_string());
            }
        }
        None
    };
    let (kind, label) = if lower.contains("docker") {
        ("docker", named("--name").map(|n| format!("docker: {n}")))
    } else if lower.contains("podman") || lower.contains("libpod") {
        ("podman", named("--name").map(|n| format!("podman: {n}")))
    } else if lower.contains("colima") {
        ("colima", Some("colima: default".into()))
    } else if lower.contains("minikube") || lower.contains("kind") || lower.contains("kubepods") {
        ("kubernetes", None)
    } else if lower.contains("nerdctl") || lower.contains("containerd") {
        ("containerd", named("--name").map(|n| format!("containerd: {n}")))
    } else {
        return None;
    };
    Some(label.unwrap_or_else(|| kind.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        // UTF-16LE of "hi" = 68 00 69 00
        assert_eq!(base64_utf16le("hi"), "aABpAA==");
        assert_eq!(base64_utf16le(""), "");
    }

    #[test]
    fn windows_mounts_parse() {
        let text = "disk C: 512110190592 256055095296\ndisk D: 0 0\ngarbage\n";
        let m = parse_windows_mounts(text);
        assert_eq!(m.len(), 1, "zero-size and malformed rows drop out");
        assert_eq!(m[0].target, "C:");
        assert_eq!(m[0].total_mb, 512110190592 / 1024 / 1024);
        assert_eq!(m[0].used_mb, 256055095296 / 1024 / 1024);
    }

    #[test]
    fn windows_nics_parse() {
        let text = "\
nic Ethernet 1000 2000
nic Wi-Fi 2 (Intel(R) Wi-Fi 6 AX201) 5000 6000
nic Bad 1 2 x
garbage
";
        let nics = parse_windows_nics(text);
        assert_eq!(
            nics,
            vec![
                crate::platform::NicCounters {
                    name: "Ethernet".into(),
                    rx_bytes: 1000,
                    tx_bytes: 2000,
                    rx_drops: 0,
                    tx_drops: 0
                },
                crate::platform::NicCounters {
                    name: "Wi-Fi 2 (Intel(R) Wi-Fi 6 AX201)".into(),
                    rx_bytes: 5000,
                    tx_bytes: 6000,
                    rx_drops: 0,
                    tx_drops: 0
                },
            ]
        );
    }

    #[test]
    fn netstat_lines() {
        let text = "\n\n\n  Proto  Local Address          Foreign Address        State           PID\n  \
                    TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234\n  \
                    UDP    0.0.0.0:5353           *:*                                    5678\n  \
                    TCP    [::]:445               [::]:0                 LISTENING       7777\n";
        let socks = parse_netstat(text, "tcp");
        assert_eq!(socks.len(), 3);
        assert_eq!(socks[0].local_port, 135);
        assert_eq!(socks[0].state, "LISTENING");
        assert_eq!(socks[0].pid, Some(1234));
        assert_eq!(socks[1].state, "UNCONNECTED");
        assert_eq!(socks[1].proto, "udp");
        assert_eq!(socks[2].local_addr, "::");
        assert_eq!(socks[2].proto, "tcp6");
    }

    #[test]
    fn tasklist_csv_row() {
        let rows = parse_tasklist_csv("\"nginx.exe\",\"1234\",\"SvcA, SvcB\"\r\n\"idle\",\"0\",\"N/A\"\r\n");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "nginx.exe");
        assert_eq!(rows[0].1, 1234);
        assert_eq!(rows[0].2, vec!["SvcA", "SvcB"]);
        assert!(rows[1].2.is_empty());
    }

    #[test]
    fn cpu_times_json_shapes() {
        // multi-object array
        let m = parse_cpu_times(r#"[{"Id":123,"cpuMs":4567},{"Id":9,"cpuMs":null}]"#).unwrap();
        assert_eq!(m.get(&123), Some(&4567));
        assert!(!m.contains_key(&9)); // null cpuMs (protected process) skipped
        // single object (PowerShell drops the array for one element)
        let m = parse_cpu_times(r#"{"Id":55,"cpuMs":12}"#).unwrap();
        assert_eq!(m.get(&55), Some(&12));
        // garbage
        assert!(parse_cpu_times("not json").is_none());
        assert!(parse_cpu_times("null").is_none());
    }

    #[test]
    fn io_transfers_json_shapes() {
        let m =
            parse_io_transfers(r#"[{"Id":100,"rb":4096,"wb":8192},{"Id":9,"rb":null,"wb":5}]"#)
                .unwrap();
        assert_eq!(m.get(&100), Some(&(4096, 8192)));
        assert!(!m.contains_key(&9)); // null read counter (protected) skipped
        let m = parse_io_transfers(r#"{"Id":55,"rb":1,"wb":2}"#).unwrap();
        assert_eq!(m.get(&55), Some(&(1, 2)));
        assert!(parse_io_transfers("not json").is_none());
    }

    #[test]
    fn ps_datetime() {
        // 2023-09-12T04:53:20.123Z = 1694494400.123 unix
        assert_eq!(
            ps_datetime_to_unix(&serde_json::json!("/Date(1694494400123)/")),
            Some(1694494400)
        );
        assert_eq!(
            ps_datetime_to_unix(&serde_json::json!("2023-09-12T04:53:20.123")),
            ps_datetime_to_unix(&serde_json::json!("/Date(1694494400123)/"))
        );
        assert_eq!(ps_datetime_to_unix(&serde_json::json!(null)), None);
    }

    #[test]
    fn windows_system_stats_parse() {
        let text = "\
mem 16777216000 8388608000
cpu _Total 42
cpu 0,0 78
cpu 0,1 21
";
        let s = parse_windows_system_stats(text);
        assert_eq!(s.cpu_percent, Some(42.0));
        assert_eq!(s.cores, vec![78.0, 21.0]);
        assert_eq!(s.mem_total_mb, Some(16_384_000));
        assert_eq!(s.mem_used_mb, Some(16_384_000 - 8_192_000));
        // nothing usable → an all-empty stats struct (sections hide)
        let s = parse_windows_system_stats("garbage");
        assert_eq!(s, SystemStats::default());
    }

    #[test]
    fn windows_disk_parse_reads_numbers_from_the_lines_end() {
        // the instance name holds spaces and _Total double-counts
        let text = "\
disk 0 C: 12 0 140.5 32.25
disk 1 D: E: 103.7 4 0 12
disk _Total 55 4 140.5 44.25
disk 0 C: broken
disk
";
        let ds = parse_windows_disks(text);
        assert_eq!(ds.len(), 2, "{ds:?}");
        assert_eq!(ds[0].device, "0 C:");
        assert_eq!(ds[0].busy_pct, Some(12.0));
        assert_eq!(ds[0].in_flight, 0);
        assert_eq!(ds[0].read_iops, Some(140.5));
        assert_eq!(ds[0].write_iops, Some(32.25));
        // the combined instance keeps its full name; PercentDiskTime over
        // 100 clamps (multi-spindle can exceed it)
        assert_eq!(ds[1].device, "1 D: E:");
        assert_eq!(ds[1].busy_pct, Some(100.0));
        assert_eq!(ds[1].in_flight, 4);
        // junk rows (short, or unparseable numbers) drop silently
        let s = parse_windows_disks("nothing here");
        assert!(s.is_empty());
    }
}
