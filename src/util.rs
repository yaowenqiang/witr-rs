use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Copy text to the system clipboard using whatever CLI tool exists
/// (pbcopy on macOS, wl-copy/xclip on Linux, clip on Windows).
pub fn clipboard_copy(text: &str) -> Result<usize, String> {
    #[cfg(target_os = "macos")]
    let candidates: &[&[&str]] = &[&["pbcopy"]];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[&[&str]] = &[&["wl-copy"], &["xclip", "-selection", "clipboard"]];
    #[cfg(windows)]
    let candidates: &[&[&str]] = &[&["clip"]];

    for tool in candidates {
        let (cmd, args) = tool.split_first().unwrap();
        let Ok(mut child) = Command::new(cmd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue; // not installed — try the next one
        };
        use std::io::Write as _;
        let written = child
            .stdin
            .as_mut()
            .and_then(|s| s.write_all(text.as_bytes()).ok())
            .is_some();
        child.stdin.take(); // close stdin so the tool exits
        let _ = child.wait();
        if written {
            return Ok(text.len());
        }
    }
    Err("no clipboard tool found (pbcopy / wl-copy / xclip / clip)".into())
}

/// Run an external command, capture stdout, enforce a timeout.
/// Stdout is drained on a separate thread so big outputs can't deadlock
/// the wait; timed-out children are killed best-effort.
pub fn run(cmd: &str, args: &[&str], timeout: Duration) -> std::io::Result<String> {
    let trace = std::env::var_os("WITR_TRACE").is_some();
    let t0 = Instant::now();
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(pipe) = stdout.as_mut() {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break Some(st),
            None if Instant::now() >= deadline => break None,
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };

    match status {
        Some(st) if st.success() => {
            let out = reader.join().unwrap_or_default();
            if trace {
                eprintln!("[witr-trace] {} {:?} took {:?}", cmd, args.first().unwrap_or(&""), t0.elapsed());
            }
            Ok(out)
        }
        Some(st) => {
            if trace {
                eprintln!("[witr-trace] {} exited {} after {:?}", cmd, st.code().unwrap_or(-1), t0.elapsed());
            }
            Err(std::io::Error::other(format!(
                "{} exited with {}",
                cmd,
                st.code().unwrap_or(-1)
            )))
        }
        None => {
            if trace {
                eprintln!("[witr-trace] {} TIMEOUT after {:?}", cmd, t0.elapsed());
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("{} timed out", cmd),
            ))
        }
    }
}

/// Like [`run`], but any failure (missing binary, non-zero exit, timeout)
/// becomes None — for best-effort lookups.
/// systemd watchdog plumbing (Linux): the service unit carries
/// `WatchdogSec=` and systemd hands the process a `NOTIFY_SOCKET`; a
/// WATCHDOG=1 datagram inside the deadline proves the loop is alive, so a
/// hung witr-rs (blocked IO, deadlock) gets killed and restarted instead
/// of silently going deaf. Returns false off Linux, without the variable,
/// or when the datagram doesn't land — all "not supervised" cases the
/// caller simply ignores.
pub fn sd_notify(msg: &str) -> bool {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(s) if !s.is_empty() => notify_to(&s.to_string_lossy(), msg),
        _ => false,
    }
}

/// One sd_notify datagram. `@` prefixes the abstract namespace (the name
/// travels with a leading NUL byte, which std's unix-socket paths carry
/// through to the syscall verbatim).
pub fn notify_to(socket: &str, msg: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::net::UnixDatagram;
        let addr: std::path::PathBuf = if let Some(name) = socket.strip_prefix('@') {
            let mut bytes = vec![0u8];
            bytes.extend_from_slice(name.as_bytes());
            std::ffi::OsString::from_vec(bytes).into()
        } else {
            socket.into()
        };
        UnixDatagram::unbound()
            .and_then(|s| s.send_to(msg.as_bytes(), &addr).map(|_| ()))
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, msg);
        false
    }
}

pub fn run_ok(cmd: &str, args: &[&str], timeout: Duration) -> Option<String> {
    run(cmd, args, timeout).ok()
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Minimal HTTP GET over a raw TcpStream (the webhook sender's zero-dep
/// pattern, synchronous): http:// only, one redirect-free request, body
/// read to EOF (`Connection: close`). Errors carry the phase — DNS,
/// connect, HTTP status — for the caller's one-line message.
pub fn http_get(url: &str) -> Result<String, String> {
    use std::io::Read as _;
    let (auth, url) = split_userinfo(url);
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(format!("only http:// URLs are supported (no TLS): {url}"));
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/".to_string()),
    };
    if host_port.is_empty() {
        return Err(format!("no host in {url}"));
    }
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&host_port.as_str())
        .map_err(|e| format!("{host_port}: {e}"))?
        .collect::<Vec<_>>();
    let mut last_err = String::new();
    for addr in addrs {
        let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        else {
            last_err = format!("{addr}: connect failed");
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let auth_line = auth
            .as_deref()
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\n{auth_line}Connection: close\r\n\r\n"
        );
        use std::io::Write as _;
        if let Err(e) = stream.write_all(req.as_bytes()) {
            last_err = format!("{addr}: {e}");
            continue;
        }
        let mut raw = Vec::new();
        if let Err(e) = stream.read_to_end(&mut raw) {
            last_err = format!("{addr}: {e}");
            continue;
        }
        // split headers/body on the first blank line (either line ending)
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
        let Some((pos, skip)) = split else {
            last_err = format!("{addr}: malformed HTTP response");
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..pos]).to_string();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("");
        if status.as_bytes() != b"200" {
            return Err(format!("{path} → HTTP {status}"));
        }
        return Ok(String::from_utf8_lossy(&raw[pos + skip..]).to_string());
    }
    Err(last_err)
}

/// Split `http://token@host:9100/...` into `(Some("token"),
/// "http://host:9100/...")`. The userinfo slot is how a fleet fetch
/// authenticates against a `--serve-token` peer: zero extra flags, one
/// string in the URL. Only the `@` before the first `/` counts, so a
/// path may contain `@` freely; userinfo containing `@` itself doesn't
/// parse (the last `@` before the slash wins, so percent-free tokens
/// with `@` are the one thing to avoid).
fn split_userinfo(url: &str) -> (Option<String>, String) {
    let Some(rest) = url.strip_prefix("http://") else {
        return (None, url.to_string());
    };
    let slash = rest.find('/').unwrap_or(rest.len());
    let Some(at) = rest[..slash].rfind('@') else {
        return (None, url.to_string());
    };
    let token = rest[..at].to_string();
    let host_path = &rest[at + 1..];
    (Some(token), format!("http://{host_path}"))
}

/// The URL's displayable host — scheme and any userinfo stripped
/// (`http://sekret@10.0.0.7:9100/` → `10.0.0.7:9100`). The fleet rows'
/// host label rides every CSV/JSON/markdown line, so it must never carry
/// the bearer token.
pub fn display_host(url: &str) -> String {
    let (_, u) = split_userinfo(url);
    u.trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string()
}

/// Write text to `path` atomically: write to a sibling temp file, then
/// rename over the target. A crash mid-write leaves the old file intact —
/// the state-file's guarantee (a watchdog restart always finds either the
/// previous state or the current one, never a torn half).
pub fn write_atomic(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// uid → username resolver with a lookup cache (including negative
/// results): macOS system users are absent from /etc/passwd, so every uid
/// costs one `id -un` process unless cached.
pub struct Users {
    cache: std::cell::RefCell<HashMap<u32, Option<String>>>,
}

impl Users {
    /// Seed the cache from /etc/passwd (Unix); empty on Windows.
    pub fn load() -> Self {
        let mut seed: HashMap<u32, Option<String>> = HashMap::new();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() >= 3 {
                    if let Ok(uid) = f[2].parse::<u32>() {
                        seed.entry(uid).or_insert_with(|| Some(f[0].to_string()));
                    }
                }
            }
        }
        Users { cache: std::cell::RefCell::new(seed) }
    }

    pub fn name_for(&self, uid: u32) -> Option<String> {
        if let Some(hit) = self.cache.borrow().get(&uid) {
            return hit.clone();
        }
        let resolved = {
            #[cfg(unix)]
            {
                run_ok("id", &["-un", &uid.to_string()], Duration::from_secs(3))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            }
            #[cfg(not(unix))]
            {
                let _ = uid;
                None
            }
        };
        self.cache.borrow_mut().insert(uid, resolved.clone());
        resolved
    }
}

impl Default for Users {
    fn default() -> Self {
        Self::load()
    }
}

/// Days-since-epoch → (year, month, day). Howard Hinnant's civil_from_days.
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Format a unix timestamp as local naive time. We avoid a timezone
/// database dependency, so this uses the process' local offset (only
/// correct for the current offset — fine for display purposes).
pub fn fmt_time(unix: i64) -> String {
    fmt_time_utc(unix + local_utc_offset_secs())
}

/// Pure civil-time formatting (input already offset-adjusted).
fn fmt_time_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn local_utc_offset_secs() -> i64 {
    // Cheap way to get the current offset without libc/tz crates:
    // `date +%z` on unix. Falls back to UTC.
    #[cfg(unix)]
    {
        if let Some(out) = run_ok("date", &["+%z"], Duration::from_secs(2)) {
            let s = out.trim();
            if s.len() == 5 && (s.starts_with('+') || s.starts_with('-')) {
                let sign = if s.starts_with('-') { -1 } else { 1 };
                if let (Ok(h), Ok(m)) = (s[1..3].parse::<i64>(), s[3..5].parse::<i64>()) {
                    return sign * (h * 3600 + m * 60);
                }
            }
        }
    }
    0
}

/// Human-friendly byte size: "1.5G", "12.0M", "980K", "42B".
pub fn fmt_bytes(b: u64) -> String {
    if b >= 1024 * 1024 * 1024 {
        format!("{:.1}G", b as f64 / 1024.0 / 1024.0 / 1024.0)
    } else if b >= 1024 * 1024 {
        format!("{:.1}M", b as f64 / 1024.0 / 1024.0)
    } else if b >= 1024 {
        format!("{:.0}K", b as f64 / 1024.0)
    } else {
        format!("{b}B")
    }
}

/// Per-second rate ("12K/s") for IO columns and rate charts.
pub fn fmt_rate(bps: f64) -> String {
    if bps < 0.5 {
        return "0B/s".into();
    }
    format!("{}/s", fmt_bytes(bps as u64))
}

/// Human-friendly duration: "3d 2h", "2h 13m", "5m 12s", "42s".
/// UTC calendar date "YYYY-MM-DD" for a day-start stamp — the by-day
/// histogram's bucket label, deterministic across machines where the
/// local-time [`fmt_time`] is not.
pub fn fmt_day_utc(stamp: i64) -> String {
    let (y, mo, d) = civil_from_days(stamp.div_euclid(86_400));
    format!("{y:04}-{mo:02}-{d:02}")
}

pub fn fmt_age(seconds: i64) -> String {
    let s = seconds.max(0);
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, (s % 86_400) / 3600)
    } else if s >= 3600 {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}s", s)
    }
}

/// Parse `ps etime` style durations: "37", "12:05", "03:10:31", "1-03:10:31".
pub fn parse_etime_to_secs(s: &str) -> Option<i64> {
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<i64>().ok()?, r),
        None => (0, s),
    };
    let parts: Vec<i64> = rest.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let total = match parts.len() {
        3 => days * 86_400 + parts[0] * 3600 + parts[1] * 60 + parts[2],
        // no days part: "mm:ss" or plain seconds
        2 if days == 0 => parts[0] * 60 + parts[1],
        1 if days == 0 => parts[0],
        _ => return None,
    };
    Some(total)
}

/// Parse a human duration into seconds: "30" (bare seconds), "30s", "5m",
/// "2h", "1d", and compound forms like "1h30m". Returns None on garbage,
/// empty input or non-positive results.
/// Parse a `--since` value into a cutoff: either a duration ("30m",
/// "2h", "1d" — via [`parse_duration`], cutoff = now − duration) or an
/// absolute `@<unix-seconds>` timestamp (cutoff = the stamp). "Only
/// since the incident" wants the absolute form; None = unparsable.
pub fn parse_since_cutoff(raw: &str, now: i64) -> Option<i64> {
    if let Some(ts) = raw.strip_prefix('@') {
        return ts.parse::<i64>().ok();
    }
    parse_duration(raw).map(|d| now - d)
}

pub fn parse_duration(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total: i64 = 0;
    let mut num = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            num.push(ch);
            continue;
        }
        let val: f64 = num.parse().ok()?;
        num.clear();
        let mult: i64 = match ch {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86_400,
            _ => return None,
        };
        total += (val * mult as f64) as i64;
    }
    if !num.is_empty() {
        total += num.parse::<i64>().ok()?;
    }
    (total > 0).then_some(total)
}

/// Strip a trailing " (deleted)" that kernels append to exe paths.
pub fn strip_deleted_suffix(p: &str) -> (&str, bool) {
    match p.strip_suffix(" (deleted)") {
        Some(base) => (base, true),
        None => (p, false),
    }
}

pub fn basename(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_string()
}

/// Stable program identity across restarts: (name, basename(exe), user).
/// exe is reduced to its basename because listings and detail views report
/// it differently (ps comm gives "sleep", lsof gives "/bin/sleep") — a
/// restart must not look like a different program just because one view
/// resolved the path.
pub fn identity(p: &crate::model::Process) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    p.name.hash(&mut h);
    p.exe.as_deref().map(basename).hash(&mut h);
    p.user.hash(&mut h);
    h.finish()
}

/// The same triple as [identity], as a human-readable `"name|exe|user"`
/// string — the persisted form of a watchlist entry (config `watch = [...]`).
/// Same normalization, so a config entry written from one incarnation of a
/// process still matches after a restart under a new pid.
pub fn identity_key(p: &crate::model::Process) -> String {
    format!(
        "{}|{}|{}",
        p.name,
        p.exe.as_deref().map(basename).unwrap_or_default(),
        p.user.as_deref().unwrap_or_default()
    )
}

/// "1.2.3.4:80", "[::]:443", "*:22" → (addr, port)
pub fn split_host_port(s: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let port = rest[close + 1..].strip_prefix(':')?;
        (host.to_string(), port.parse().ok()?)
    } else {
        let (h, p) = s.rsplit_once(':')?;
        (h.to_string(), p.parse().ok()?)
    };
    Some((host, port))
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_since_cutoff_handles_durations_and_absolute_stamps() {
        let now = 1_700_000_000;
        // duration → cutoff relative to now
        assert_eq!(parse_since_cutoff("1h", now), Some(now - 3600));
        assert_eq!(parse_since_cutoff("30m", now), Some(now - 1800));
        // @absolute → the stamp itself
        assert_eq!(parse_since_cutoff("@1700000000", now), Some(1_700_000_000));
        // a stamp far in the past slices correctly regardless of now
        assert!(parse_since_cutoff("@1", now).unwrap() < now);
        // unparsable forms → None
        assert_eq!(parse_since_cutoff("nonsense", now), None);
        assert_eq!(parse_since_cutoff("@", now), None);
        assert_eq!(parse_since_cutoff("@abc", now), None);
    }


    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn notify_to_delivers_a_datagram() {
        let dir = std::env::temp_dir().join(format!("witr-sd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
        assert!(notify_to(sock_path.to_str().unwrap(), "WATCHDOG=1"));
        let mut buf = [0u8; 64];
        let (n, _) = listener.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"WATCHDOG=1");
        // a socket that isn't there → false, never a panic
        assert!(!notify_to(dir.join("missing.sock").to_str().unwrap(), "READY=1"));
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn etime_formats() {
        assert_eq!(parse_etime_to_secs("42"), Some(42));
        assert_eq!(parse_etime_to_secs("12:05"), Some(725));
        assert_eq!(parse_etime_to_secs("03:10:31"), Some(11431));
        assert_eq!(parse_etime_to_secs("1-03:10:31"), Some(97831));
        assert_eq!(parse_etime_to_secs("bad"), None);
    }

    #[test]
    fn duration_parse() {
        assert_eq!(parse_duration("30"), Some(30));
        assert_eq!(parse_duration("30s"), Some(30));
        assert_eq!(parse_duration(" 5m "), Some(300));
        assert_eq!(parse_duration("2h"), Some(7200));
        assert_eq!(parse_duration("1d"), Some(86_400));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("0"), None);
        assert_eq!(parse_duration("-5m"), None);
        assert_eq!(parse_duration("nope"), None);
        assert_eq!(parse_duration(""), None);
    }

    #[test]
    fn deleted_suffix() {
        let (p, deleted) = strip_deleted_suffix("/usr/bin/foo (deleted)");
        assert_eq!(p, "/usr/bin/foo");
        assert!(deleted);
        let (p, deleted) = strip_deleted_suffix("/usr/bin/foo");
        assert_eq!(p, "/usr/bin/foo");
        assert!(!deleted);
    }

    #[test]
    fn display_host_strips_scheme_and_token() {
        assert_eq!(
            display_host("http://sekret@10.0.0.7:9100"),
            "10.0.0.7:9100"
        );
        assert_eq!(
            display_host("http://sekret@10.0.0.7:9100/"),
            "10.0.0.7:9100"
        );
        assert_eq!(display_host("http://host:9100"), "host:9100");
        // the token must never survive into a display label
        assert!(!display_host("http://sekret@host/").contains("sekret"));
    }

    #[test]
    fn split_userinfo_peels_the_bearer_token_off_the_url() {
        assert_eq!(
            split_userinfo("http://sekret@10.0.0.7:9100/api/ps"),
            (Some("sekret".into()), "http://10.0.0.7:9100/api/ps".to_string())
        );
        // token only, no path
        assert_eq!(
            split_userinfo("http://sekret@host:9100"),
            (Some("sekret".into()), "http://host:9100".to_string())
        );
        // no userinfo: URL passes through untouched
        assert_eq!(
            split_userinfo("http://host:9100/api/ps"),
            (None, "http://host:9100/api/ps".to_string())
        );
        // an @ in the path is not a separator
        assert_eq!(
            split_userinfo("http://host/api@v2"),
            (None, "http://host/api@v2".to_string())
        );
        // non-http (rejected later) passes through for the real error
        assert_eq!(
            split_userinfo("https://t@host"),
            (None, "https://t@host".to_string())
        );
        // the last @ before the slash wins
        assert_eq!(
            split_userinfo("http://a@b@host:1"),
            (Some("a@b".into()), "http://host:1".to_string())
        );
    }

    #[test]
    fn http_get_body_status_and_https_rejection() {
        // one-shot server: a canned 200 (body split across the header
        // boundary) then a 404, both on Connection: close
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::Write as _;
            // each exchange in its own scope: the socket must drop (FIN)
            // before the next accept, or the client's read-to-EOF blocks
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"processes\"",
                );
            }
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let body = http_get(&format!("http://{addr}/api/ps")).unwrap();
        assert_eq!(body, r#"{"processes""#);
        let err = http_get(&format!("http://{addr}/nope")).unwrap_err();
        assert!(err.contains("404"), "{err}");
        server.join().unwrap();
        assert!(http_get("https://example.com/x")
            .unwrap_err()
            .contains("http://"));
    }

    #[test]
    fn identity_key_ignores_pid_and_path_prefix() {
        let mk = |pid, exe: &str, user: &str| crate::model::Process {
            pid,
            name: "sleep".into(),
            exe: Some(exe.into()),
            user: Some(user.into()),
            ..Default::default()
        };
        // same program, new pid + different path form → same key
        let a = mk(100, "/bin/sleep", "root");
        let b = mk(200, "sleep", "root");
        assert_eq!(identity_key(&a), identity_key(&b));
        assert_eq!(identity_key(&a), "sleep|sleep|root");
        // a different user is a different identity
        assert_ne!(identity_key(&a), identity_key(&mk(100, "/bin/sleep", "www")));
    }

    #[test]
    fn age_format() {
        assert_eq!(fmt_age(42), "42s");
        assert_eq!(fmt_age(312), "5m 12s");
        assert_eq!(fmt_age(8000), "2h 13m");
        assert_eq!(fmt_age(265_000), "3d 1h");
    }

    #[test]
    fn epoch() {
        // pure UTC formatting (no local offset applied)
        assert_eq!(fmt_time_utc(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_time_utc(1_000_000_000), "2001-09-09 01:46:40");
        // fmt_time must differ from UTC by exactly the machine's offset
        // (one now_unix() — calling it twice can straddle a second boundary)
        let now = now_unix();
        assert_eq!(fmt_time_utc(now + local_utc_offset_secs()), fmt_time(now));
    }
}
