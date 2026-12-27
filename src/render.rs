use std::collections::HashMap;
use std::fmt::Write as _;

use crate::model::{Pid, Process, TargetReport};
use crate::util::{fmt_age, fmt_time};

/// One-line explanation for a socket state, shown for `--port` targets
/// where the state itself is the interesting part.
pub fn socket_explanation(state: &str) -> Option<&'static str> {
    match state {
        "LISTEN" => Some("listening for connections"),
        "ESTABLISHED" => Some("active connection"),
        "TIME_WAIT" => Some("connection closed, waiting for delayed packets"),
        "CLOSE_WAIT" => Some("remote side closed; the app has not close()d yet"),
        "FIN_WAIT_1" | "FIN_WAIT_2" | "FIN_WAIT" => {
            Some("local close in progress, waiting for the remote end")
        }
        "SYN_SENT" => Some("connecting (no response yet)"),
        "SYN_RECV" => Some("connection attempt received"),
        "LAST_ACK" => Some("closing, waiting for the final acknowledgment"),
        _ => None,
    }
}

/// Render the "no target" default view: every process in a table.
pub fn render_process_table(procs: &[Process], p: &Painter) -> String {
    let mut sorted: Vec<&Process> = procs.iter().collect();
    sorted.sort_by_key(|x| x.pid);
    let now = crate::util::now_unix();

    let mut rows: Vec<(String, String, String, String, String)> = Vec::with_capacity(sorted.len() + 1);
    rows.push((
        "PID".into(),
        "PPID".into(),
        "USER".into(),
        "AGE".into(),
        "NAME".into(),
    ));
    for pr in &sorted {
        rows.push((
            pr.pid.to_string(),
            pr.ppid.map(|x| x.to_string()).unwrap_or_else(|| "-".into()),
            pr.user.clone().unwrap_or_else(|| "-".into()),
            pr.started.map(|t| fmt_age(now - t)).unwrap_or_else(|| "-".into()),
            pr.name.clone(),
        ));
    }
    let w = [
        rows.iter().map(|r| r.0.chars().count()).max().unwrap_or(3),
        rows.iter().map(|r| r.1.chars().count()).max().unwrap_or(4),
        rows.iter().map(|r| r.2.chars().count()).max().unwrap_or(4),
        rows.iter().map(|r| r.3.chars().count()).max().unwrap_or(3),
    ];
    let mut out = String::new();
    let header = &rows[0];
    let _ = writeln!(
        out,
        "{:>w0$}  {:>w1$}  {:<w2$}  {:>w3$}  {}",
        p.bold(&header.0),
        p.bold(&header.1),
        p.bold(&header.2),
        p.bold(&header.3),
        p.bold(&header.4),
        w0 = w[0],
        w1 = w[1],
        w2 = w[2],
        w3 = w[3]
    );
    for r in rows.iter().skip(1) {
        let _ = writeln!(
            out,
            "{:>w0$}  {:>w1$}  {:<w2$}  {:>w3$}  {}",
            r.0,
            r.1,
            r.2,
            r.3,
            r.4,
            w0 = w[0],
            w1 = w[1],
            w2 = w[2],
            w3 = w[3]
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{} process(es)", sorted.len());
    out
}

/// Render the "no target" `--tree` view: the full process forest.
pub fn render_process_forest(procs: &[Process], p: &Painter) -> String {
    use std::collections::HashMap;
    let by_pid: HashMap<i32, &Process> = procs.iter().map(|x| (x.pid, x)).collect();
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    let mut roots: Vec<i32> = Vec::new();
    for x in procs {
        match x.ppid {
            Some(ppid) if by_pid.contains_key(&ppid) && ppid != x.pid => {
                children.entry(ppid).or_default().push(x.pid);
            }
            _ => roots.push(x.pid),
        }
    }
    for list in children.values_mut() {
        list.sort_unstable();
    }
    roots.sort_unstable();

    let mut out = String::new();
    let label = |pid: i32| -> String {
        match by_pid.get(&pid) {
            Some(x) => {
                let user = x.user.as_deref().unwrap_or("-");
                format!("{} (pid {}, {})", x.name, x.pid, user)
            }
            None => format!("pid {}", pid),
        }
    };
    #[allow(clippy::too_many_arguments)]
    fn walk(
        pid: i32,
        prefix: &str,
        is_root: bool,
        is_last: bool,
        children: &HashMap<i32, Vec<i32>>,
        p: &Painter,
        out: &mut String,
        label: &dyn Fn(i32) -> String,
    ) {
        let branch = if is_root {
            String::new()
        } else if is_last {
            "└─ ".to_string()
        } else {
            "├─ ".to_string()
        };
        let _ = writeln!(out, "{}{}{}", p.dim(prefix), p.bold(&branch), label(pid));
        let kids = children.get(&pid).cloned().unwrap_or_default();
        let child_prefix = if is_root {
            String::new()
        } else if is_last {
            format!("{}   ", prefix)
        } else {
            format!("{}│  ", prefix)
        };
        for (i, kid) in kids.iter().enumerate() {
            walk(
                *kid,
                &child_prefix,
                false,
                i + 1 == kids.len(),
                children,
                p,
                out,
                label,
            );
        }
    }
    for r in roots.iter() {
        walk(*r, "", true, true, &children, p, &mut out, &label);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{} process(es)", procs.len());
    out
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    Standard,
    Tree,
    Short,
    Warnings,
    EnvOnly,
    Json,
}

/// Escape one RFC-4180 CSV field: quotes double, anything containing a
/// comma, quote or newline gets wrapped in quotes.
pub fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// `--ports`: the listener table — one row per (proto, port), owners
/// comma-joined, plus the exposure SCOPE (internet / loopback / iface /
/// unknown). Empty input prints the nothing-to-see note.
pub fn render_listeners(
    listeners: &[crate::snapshot::Listener],
    p: &Painter,
) -> String {
    if listeners.is_empty() {
        return "(no listening sockets with a visible owner)\n".to_string();
    }
    let port_w = listeners.iter().map(|l| l.port.to_string().len()).max().unwrap_or(4);
    let proto_w = listeners.iter().map(|l| l.proto.len()).max().unwrap_or(5).max(5);
    let scope_w = listeners
        .iter()
        .map(|l| l.scope().len())
        .max()
        .unwrap_or(4)
        .max(5);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:>port_w$}  {:proto_w$}  {:scope_w$}  OWNER(S)",
        "PORT", "PROTO", "SCOPE"
    );
    for l in listeners {
        let scope = l.scope();
        let scope_cell = match scope {
            "internet" => p.yellow(scope),
            "loopback" => p.dim(scope),
            _ => scope.to_string(),
        };
        let _ = writeln!(
            out,
            "{:>port_w$}  {:proto_w$}  {scope_cell:scope_w$}  {}",
            p.bold(&l.port.to_string()),
            p.dim(&l.proto),
            l.who.join(", "),
        );
    }
    out
}

/// `--ports --csv`: the same rows as RFC-4180 (owners are "; "-joined so
/// the comma stays a field separator; scope rides as the last column).
pub fn render_listeners_csv(listeners: &[crate::snapshot::Listener]) -> String {
    let mut out = String::from("port,proto,owners,scope\n");
    for l in listeners {
        out.push_str(&format!(
            "{},{},{},{}\n",
            l.port,
            csv_field(&l.proto),
            csv_field(&l.who.join("; ")),
            l.scope(),
        ));
    }
    out
}

/// One `--by-name` aggregate row: every visible process sharing a
/// (name, user) identity folded into totals.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NameGroup {
    pub name: String,
    pub user: String,
    /// How many processes share this identity.
    pub count: usize,
    /// Σ of the platform-reported (lifetime-average) CPU percent.
    pub cpu_pct: f64,
    /// Σ resident memory, MiB.
    pub rss_mb: u64,
    /// Σ cumulative CPU time, milliseconds — the honest "total cost".
    pub cpu_time_ms: u64,
    /// Age in seconds of the oldest instance in the group.
    pub oldest_secs: Option<i64>,
}

/// Fold the visible table into `--by-name` groups, busiest (by total RSS)
/// first.
pub fn aggregate_by_name(procs: &[Process]) -> Vec<NameGroup> {
    let now = crate::util::now_unix();
    let mut map: std::collections::HashMap<(String, String), NameGroup> =
        std::collections::HashMap::new();
    for p in procs {
        let key = (
            p.name.clone(),
            p.user.clone().unwrap_or_else(|| "-".into()),
        );
        let g = map.entry(key).or_insert(NameGroup {
            name: p.name.clone(),
            user: p.user.clone().unwrap_or_else(|| "-".into()),
            count: 0,
            cpu_pct: 0.0,
            rss_mb: 0,
            cpu_time_ms: 0,
            oldest_secs: None,
        });
        g.count += 1;
        g.cpu_pct += p.cpu.unwrap_or(0.0);
        g.rss_mb += p.mem_kb.unwrap_or(0) / 1024;
        g.cpu_time_ms += p.cpu_time_ms.unwrap_or(0);
        if let Some(s) = p.started {
            let age = now - s;
            g.oldest_secs = Some(g.oldest_secs.map_or(age, |o: i64| o.max(age)));
        }
    }
    let mut out: Vec<NameGroup> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.rss_mb
            .cmp(&a.rss_mb)
            .then_with(|| {
                b.cpu_pct
                    .partial_cmp(&a.cpu_pct)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.user.cmp(&b.user))
    });
    out
}

/// `--by-name`: one row per (name, user) identity with folded totals.
pub fn render_by_name(groups: &[NameGroup], p: &Painter) -> String {
    if groups.is_empty() {
        return "(no processes)\n".to_string();
    }
    // column widths from the data, capped so one absurd process name (some
    // comm fields are whole command lines) doesn't stretch every row
    let name_w = groups
        .iter()
        .map(|g| g.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 48);
    let user_w = groups
        .iter()
        .map(|g| g.user.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 24);
    let n_w = groups
        .iter()
        .map(|g| g.count.to_string().len())
        .max()
        .unwrap_or(1)
        .max(1);
    let trunc = |s: &str, w: usize| -> String {
        if s.len() > w {
            let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
            t.push('…');
            t
        } else {
            s.to_string()
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<name_w$}  {:<user_w$}  {:>n_w$}  {:>7}  {:>8}  {:>9}  AGE(OLDEST)",
        "NAME", "USER", "N", "ΣCPU%", "ΣRSS MB", "ΣCPUTIME"
    );
    for g in groups {
        let _ = writeln!(
            out,
            "{:<name_w$}  {:<user_w$}  {:>n_w$}  {:>7.1}  {:>8}  {:>9}  {}",
            p.bold(&trunc(&g.name, name_w)),
            p.dim(&trunc(&g.user, user_w)),
            g.count,
            g.cpu_pct,
            g.rss_mb,
            fmt_age((g.cpu_time_ms / 1000) as i64),
            g.oldest_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// `--by-name --csv`: the same folded rows, RFC-4180.
pub fn render_by_name_csv(groups: &[NameGroup]) -> String {
    let mut out = String::from(
        "name,user,count,cpu_pct,rss_mb,cpu_time_ms,oldest_age_secs\n",
    );
    for g in groups {
        out.push_str(&format!(
            "{},{},{},{:.1},{},{},{}\n",
            csv_field(&g.name),
            csv_field(&g.user),
            g.count,
            g.cpu_pct,
            g.rss_mb,
            g.cpu_time_ms,
            g.oldest_secs
                .map(|s| s.to_string())
                .unwrap_or_default(),
        ));
    }
    out
}

/// `--by-name --markdown`: the folded rows as a paste-ready pipe table.
pub fn render_by_name_markdown(groups: &[NameGroup]) -> String {
    let mut out = String::from(
        "| NAME | USER | N | ΣCPU% | ΣRSS MB | ΣCPUTIME | AGE(OLDEST) |\n\
         |---|---|---:|---:|---:|---:|---|\n",
    );
    for g in groups {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {:.1} | {} | {} | {} |",
            g.name,
            g.user,
            g.count,
            g.cpu_pct,
            g.rss_mb,
            fmt_age((g.cpu_time_ms / 1000) as i64),
            g.oldest_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// One `--zombies` row: a dead-but-unreaped process plus its parent (the
/// process whose job it is to reap it — the fix is almost always there).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ZombieRow {
    pub pid: Pid,
    pub name: String,
    pub ppid: Option<Pid>,
    /// Parent's process name; None when the parent isn't in the table
    /// (already exited — its zombie should have been reparented and reaped,
    /// so a lingering one here is the interesting case).
    pub parent: Option<String>,
    pub age_secs: Option<i64>,
}

/// Filter the table to zombies (state Z) and resolve each one's parent
/// name. Oldest first — the three-day-old zombie is the interesting one.
pub fn collect_zombies(procs: &[Process]) -> Vec<ZombieRow> {
    let names: HashMap<Pid, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();
    let mut rows: Vec<ZombieRow> = procs
        .iter()
        .filter(|p| p.state.as_deref() == Some("Z"))
        .map(|p| ZombieRow {
            pid: p.pid,
            name: p.name.clone(),
            ppid: p.ppid,
            parent: p.ppid.and_then(|pp| names.get(&pp).cloned()),
            age_secs: p.started.map(|t| crate::util::now_unix() - t),
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.age_secs));
    rows
}

/// `--zombies` text table: PID / NAME / PARENT / AGE, oldest first.
pub fn render_zombies(rows: &[ZombieRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no zombie processes — clean\n".to_string();
    }
    let pid_w = rows.iter().map(|r| r.pid.to_string().len()).max().unwrap_or(3).max(3);
    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).clamp(4, 48);
    let parent_w = rows
        .iter()
        .map(|r| {
            r.parent
                .as_ref()
                .map(|n| n.len() + 8)
                .unwrap_or_else(|| "(gone)".len())
        })
        .max()
        .unwrap_or(6)
        .clamp(6, 48);
    let mut out = String::new();
    let pid_h = "PID";
    let name_h = "NAME";
    let parent_h = "PARENT";
    let age_h = "AGE";
    let _ = writeln!(
        out,
        "{pid_h:>pid_w$}  {name_h:<name_w$}  {parent_h:<parent_w$}  {age_h}"
    );
    for r in rows {
        let parent = match (&r.parent, r.ppid) {
            (Some(n), Some(pp)) => format!("{n} (pid {pp})"),
            (Some(n), None) => n.clone(),
            (None, Some(pp)) => format!("(pid {pp})"),
            (None, None) => "(gone)".to_string(),
        };
        let _ = writeln!(
            out,
            "{:>pid_w$}  {:<name_w$}  {}  {}",
            r.pid,
            r.name,
            p.yellow(&parent),
            r.age_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// `--zombies --csv`: age as raw seconds (scripts diff it, not read it);
/// the parent stays split into pid + name so jq can group by either.
pub fn render_zombies_csv(rows: &[ZombieRow]) -> String {
    let mut out = String::from("pid,name,parent_pid,parent,age_secs\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            r.pid,
            csv_field(&r.name),
            r.ppid.map(|p| p.to_string()).unwrap_or_default(),
            csv_field(r.parent.as_deref().unwrap_or("")),
            r.age_secs.map(|a| a.to_string()).unwrap_or_default(),
        ));
    }
    out
}

/// `--zombies --markdown`: the same rows, human-format ages.
pub fn render_zombies_markdown(rows: &[ZombieRow]) -> String {
    let mut out = String::from("| PID | NAME | PARENT | AGE |\n|---|---|---|---|\n");
    for r in rows {
        let parent = match (&r.parent, r.ppid) {
            (Some(n), Some(pp)) => format!("{n} (pid {pp})"),
            (Some(n), None) => n.clone(),
            (None, Some(pp)) => format!("(pid {pp})"),
            (None, None) => "(gone)".to_string(),
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            r.pid,
            r.name,
            parent,
            r.age_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// One `--deleted` row: an open-but-deleted file.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeletedRow {
    pub pid: Pid,
    pub name: String,
    /// Path as opened (the " (deleted)" marker stripped).
    pub path: String,
    pub size_mb: u64,
}

/// Filter the platform's deleted-file walk into rows, size desc — the
/// walk already sorts; this is the display contract (and the json shape).
pub fn collect_deleted(rows: &[crate::platform::DeletedFile]) -> Vec<DeletedRow> {
    rows.iter()
        .map(|d| DeletedRow {
            pid: d.pid,
            name: d.name.clone(),
            path: d.path.clone(),
            size_mb: d.size_mb,
        })
        .collect()
}

/// `--deleted` text table: PID / NAME / SIZE / PATH, biggest first.
pub fn render_deleted(rows: &[DeletedRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no deleted-but-held files — clean\n".to_string();
    }
    let pid_w = rows
        .iter()
        .map(|r| r.pid.to_string().len())
        .max()
        .unwrap_or(3)
        .max(3);
    let name_w = rows
        .iter()
        .map(|r| r.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 32);
    let size_w = rows
        .iter()
        .map(|r| crate::util::fmt_bytes(r.size_mb * 1024 * 1024).len())
        .max()
        .unwrap_or(5)
        .max(5);
    let total_mb: u64 = rows.iter().map(|r| r.size_mb).sum();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:>pid_w$}  {:<name_w$}  {:>size_w$}  PATH",
        "PID", "NAME", "SIZE"
    );
    for r in rows {
        let size = crate::util::fmt_bytes(r.size_mb * 1024 * 1024);
        let _ = writeln!(
            out,
            "{:>pid_w$}  {:<name_w$}  {}  {}",
            r.pid,
            r.name,
            p.yellow(&size),
            r.path
        );
    }
    let total = crate::util::fmt_bytes(total_mb * 1024 * 1024);
    let _ = writeln!(
        out,
        "{}",
        p.yellow(&format!(
            "{} file{} holding {total} — reclaimable by restarting the holder{}",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" },
            if total_mb >= 1024 { " (restart first, ask questions later)" } else { "" }
        ))
    );
    out
}

/// `--deleted --csv`.
pub fn render_deleted_csv(rows: &[DeletedRow]) -> String {
    let mut out = String::from("pid,name,size_mb,path\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{}\n",
            r.pid,
            csv_field(&r.name),
            r.size_mb,
            csv_field(&r.path),
        ));
    }
    out
}

/// `--deleted --markdown`.
pub fn render_deleted_markdown(rows: &[DeletedRow]) -> String {
    let mut out = String::from("| PID | NAME | SIZE | PATH |\n|---:|---|---:|---|\n");
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            r.pid,
            r.name,
            crate::util::fmt_bytes(r.size_mb * 1024 * 1024),
            r.path
        );
    }
    out
}

/// One `--dstate` row: a process stuck in uninterruptible wait — the
/// --alert-dstate sentinel's lister twin.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DStateRow {
    pub pid: Pid,
    pub name: String,
    pub user: Option<String>,
    /// Kernel state letter: D on Linux, U on macOS — the same
    /// uninterruptible wait under two spellings, kept verbatim so
    /// scripts can tell the platforms apart.
    pub state: String,
    pub age_secs: Option<i64>,
}

/// Filter the table to uninterruptible-wait processes (Linux state D /
/// macOS state U). Oldest first — stuck-since-yesterday is the
/// interesting one.
pub fn collect_dstates(procs: &[Process]) -> Vec<DStateRow> {
    let mut rows: Vec<DStateRow> = procs
        .iter()
        .filter(|p| matches!(p.state.as_deref(), Some("D") | Some("U")))
        .map(|p| DStateRow {
            pid: p.pid,
            name: p.name.clone(),
            user: p.user.clone(),
            state: p.state.clone().unwrap_or_default(),
            age_secs: p.started.map(|t| crate::util::now_unix() - t),
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.age_secs));
    rows
}

/// `--dstate` text table: PID / USER / NAME / ST / AGE, oldest first.
pub fn render_dstates(rows: &[DStateRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no processes stuck in uninterruptible wait — clean\n".to_string();
    }
    let pid_w = rows
        .iter()
        .map(|r| r.pid.to_string().len())
        .max()
        .unwrap_or(3)
        .max(3);
    let user_w = rows
        .iter()
        .map(|r| r.user.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(4)
        .clamp(4, 24);
    let name_w = rows
        .iter()
        .map(|r| r.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 48);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:>pid_w$}  {:<user_w$}  {:<name_w$}  {:>2}  AGE",
        "PID", "USER", "NAME", "ST"
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:>pid_w$}  {:<user_w$}  {:<name_w$}  {}  {}",
            r.pid,
            r.user.as_deref().unwrap_or("-"),
            r.name,
            p.red(&r.state),
            r.age_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// `--dstate --csv`: age as raw seconds (scripts diff it, not read it).
pub fn render_dstates_csv(rows: &[DStateRow]) -> String {
    let mut out = String::from("pid,user,name,state,age_secs\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            r.pid,
            csv_field(r.user.as_deref().unwrap_or("")),
            csv_field(&r.name),
            r.state,
            r.age_secs.map(|a| a.to_string()).unwrap_or_default(),
        ));
    }
    out
}

/// `--dstate --markdown`: the same rows, human-format ages.
pub fn render_dstates_markdown(rows: &[DStateRow]) -> String {
    let mut out = String::from("| PID | USER | NAME | ST | AGE |\n|---|---|---|---|---|\n");
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            r.pid,
            r.user.as_deref().unwrap_or("-"),
            r.name,
            r.state,
            r.age_secs.map(fmt_age).unwrap_or_default(),
        );
    }
    out
}

/// `--locks` text table: PID / OWNER / MODE / TYPE / PATH, pid then path.
pub fn render_locks_table(entries: &[crate::model::LockEntry], p: &Painter) -> String {
    if entries.is_empty() {
        return "no file locks found\n".to_string();
    }
    let mut sorted: Vec<&crate::model::LockEntry> = entries.iter().collect();
    sorted.sort_by_key(|l| (l.pid.unwrap_or(0), l.path.clone()));
    let pid_w = sorted
        .iter()
        .map(|l| l.pid.map(|p| p.to_string().len()).unwrap_or(1))
        .max()
        .unwrap_or(3)
        .max(3);
    let owner_w = sorted
        .iter()
        .map(|l| l.owner.len())
        .max()
        .unwrap_or(5)
        .clamp(5, 32);
    let mode_w = sorted.iter().map(|l| l.mode.len()).max().unwrap_or(4).max(4);
    let kind_w = sorted.iter().map(|l| l.kind.len()).max().unwrap_or(5).max(5);
    let mut out = String::new();
    let pid_h = "PID";
    let owner_h = "OWNER";
    let mode_h = "MODE";
    let kind_h = "TYPE";
    let path_h = "PATH";
    let _ = writeln!(
        out,
        "{pid_h:>pid_w$}  {owner_h:<owner_w$}  {mode_h:<mode_w$}  {kind_h:<kind_w$}  {path_h}"
    );
    for l in sorted {
        let _ = writeln!(
            out,
            "{:>pid_w$}  {:<owner_w$}  {:<mode_w$}  {:<kind_w$}  {}",
            l.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            p.dim(&l.owner),
            l.mode,
            l.kind,
            l.path,
        );
    }
    out
}

/// `--locks --csv` / `--locks --markdown`: the same (pid, path)-sorted rows
/// as the text table, machine-readable. Locks with no resolvable pid keep
/// the empty field.
fn sorted_locks(entries: &[crate::model::LockEntry]) -> Vec<&crate::model::LockEntry> {
    let mut sorted: Vec<&crate::model::LockEntry> = entries.iter().collect();
    sorted.sort_by_key(|l| (l.pid.unwrap_or(0), l.path.clone()));
    sorted
}

pub fn render_locks_csv(entries: &[crate::model::LockEntry]) -> String {
    let mut out = String::from("pid,owner,mode,type,path\n");
    for l in sorted_locks(entries) {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            l.pid.map(|p| p.to_string()).unwrap_or_default(),
            csv_field(&l.owner),
            csv_field(&l.mode),
            csv_field(&l.kind),
            csv_field(&l.path),
        ));
    }
    out
}

pub fn render_locks_markdown(entries: &[crate::model::LockEntry]) -> String {
    let mut out = String::from("| PID | OWNER | MODE | TYPE | PATH |\n|---|---|---|---|---|\n");
    for l in sorted_locks(entries) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            l.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            l.owner,
            l.mode,
            l.kind,
            l.path,
        );
    }
    out
}

/// Shared `--services` row order: running units (a main pid in hand) float
/// to the top — `| head` on a long launchd listing still shows the live
/// ones — then manager, then name, case-insensitively. Applied by the
/// dispatch so all four formats agree.
pub fn sort_services(svcs: &mut [crate::model::Service]) {
    svcs.sort_by(|a, b| {
        (a.pid.is_none(), a.manager.as_str(), a.name.to_lowercase())
            .cmp(&(b.pid.is_none(), b.manager.as_str(), b.name.to_lowercase()))
    });
}

/// Service MEM cell: cgroup memory.current ("7.0M") or "-" when the
/// platform doesn't expose it.
fn svc_mem(s: &crate::model::Service) -> String {
    s.mem_current.map(crate::util::fmt_bytes).unwrap_or_else(|| "-".into())
}

/// Service CPU-TIME cell: cumulative cgroup usage_usec ("5h 24m") or "-".
fn svc_cpu(s: &crate::model::Service) -> String {
    s.cpu_time_us
        .map(|us| crate::util::fmt_age((us / 1_000_000) as i64))
        .unwrap_or_else(|| "-".into())
}

/// One `--top --by-user` row: the user's summed metric, how many
/// processes contributed, and the single biggest contributor — the
/// "which user is eating the box" rollup of the process board.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UserBoardRow {
    /// Set on a fleet board (--remote): the host this (host, user) pair
    /// belongs to. The same user on two machines is two rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The owner, or "-" when the listing couldn't attribute one.
    pub user: String,
    /// The metric rolled up: summed over the user's measurable processes,
    /// except `age` (non-additive) which takes the oldest process.
    pub value: f64,
    /// How many processes carried a measurable value into the rollup.
    pub procs: usize,
    /// Command line of the biggest single contributor — the face of the
    /// sum ("root: 12G total, and it's the pg_basebackup").
    pub top_command: String,
}

/// Roll the `--top` board up by owner: every process the metric can
/// measure sums into its user's row (per host on a fleet), the biggest
/// single contributor names the row, rank by value desc, keep `count`.
/// Age is non-additive so it takes the max instead of a meaningless sum.
pub fn rank_by_user(
    procs: &[Process],
    metric: crate::cli::TopMetric,
    count: usize,
    fds: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
    rates: Option<&crate::history::History>,
    conns: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
) -> Vec<UserBoardRow> {
    let now = crate::util::now_unix();
    #[derive(Default)]
    struct Acc {
        value: f64,
        procs: usize,
        top_value: f64,
        top_command: String,
    }
    let mut groups: std::collections::BTreeMap<(Option<String>, String), Acc> =
        std::collections::BTreeMap::new();
    for pr in procs {
        let Some(v) = top_value(pr, metric, fds, rates, conns, now) else {
            continue;
        };
        let key = (pr.host.clone(), pr.user.clone().unwrap_or_else(|| "-".into()));
        let acc = groups.entry(key).or_insert_with(|| Acc {
            top_command: pr.command_line(),
            ..Default::default()
        });
        acc.procs += 1;
        match metric {
            // a lifetime can only max, not sum
            crate::cli::TopMetric::Age => {
                if v > acc.value {
                    acc.value = v;
                }
                if v > acc.top_value {
                    acc.top_value = v;
                    acc.top_command = pr.command_line();
                }
            }
            _ => {
                acc.value += v;
                if v > acc.top_value {
                    acc.top_value = v;
                    acc.top_command = pr.command_line();
                }
            }
        }
    }
    let mut rows: Vec<UserBoardRow> = groups
        .into_iter()
        .map(|((host, user), acc)| UserBoardRow {
            host,
            user,
            value: acc.value,
            procs: acc.procs,
            top_command: acc.top_command,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.value
            .partial_cmp(&a.value)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.user.cmp(&b.user))
    });
    rows.truncate(count.max(1));
    rows
}

/// The value cell, human-formatted exactly like the process board's.
fn user_value_cell(metric: crate::cli::TopMetric, v: f64) -> String {
    match metric {
        crate::cli::TopMetric::Cpu | crate::cli::TopMetric::Gpu => format!("{v:.1}"),
        crate::cli::TopMetric::Mem
        | crate::cli::TopMetric::Io
        | crate::cli::TopMetric::Swap
        | crate::cli::TopMetric::GpuMem => crate::util::fmt_bytes(v as u64),
        crate::cli::TopMetric::IoRate | crate::cli::TopMetric::Net => {
            format!("{}/s", crate::util::fmt_bytes(v as u64))
        }
        crate::cli::TopMetric::Age => fmt_age(v as i64),
        _ => format!("{}", v as u64),
    }
}

/// `--top --by-user` text table: USER / <metric> / PROCS / TOP PROC.
pub fn render_top_by_user(
    rows: &[UserBoardRow],
    metric: crate::cli::TopMetric,
    p: &Painter,
) -> String {
    if rows.is_empty() {
        return "no measurable processes for this metric\n".to_string();
    }
    let fleet = rows.iter().any(|r| r.host.is_some());
    let user_w = rows.iter().map(|r| r.user.len()).max().unwrap_or(4).max(4);
    let val_w = rows
        .iter()
        .map(|r| user_value_cell(metric, r.value).len())
        .max()
        .unwrap_or(metric.header().len())
        .max(metric.header().len());
    let procs_w = rows
        .iter()
        .map(|r| r.procs.to_string().len())
        .max()
        .unwrap_or(5)
        .max(5);
    let mut out = String::new();
    let mut header = String::new();
    if fleet {
        header.push_str(&format!("{:<6}  ", "HOST"));
    }
    header.push_str(&format!(
        "{:<user_w$}  {:>val_w$}  {:>procs_w$}  TOP PROC",
        "USER",
        metric.header(),
        "PROCS",
    ));
    let _ = writeln!(out, "{header}");
    for r in rows {
        let mut line = String::new();
        if fleet {
            line.push_str(&format!("{:<6}  ", r.host.clone().unwrap_or_else(|| "-".into())));
        }
        line.push_str(&format!(
            "{:<user_w$}  {:>val_w$}  {:>procs_w$}  {}",
            p.bold(&r.user),
            user_value_cell(metric, r.value),
            r.procs,
            r.top_command,
        ));
        let _ = writeln!(out, "{line}");
    }
    out
}

/// The listener detail cell: owners as "name (pid N), name (pid N)" —
/// "unclaimed" when nothing could be attributed (a port that opened
/// between process sweeps still alerts; it just can't name its owner).
pub fn listener_owner(l: &crate::snapshot::Listener) -> String {
    if l.who.is_empty() {
        "unclaimed".to_string()
    } else {
        l.who.join(", ")
    }
}

/// The `--agg` board: one row per (pid, identity) across a recording's
/// window — samples seen, CPU mean/peak/integral, RSS mean/peak. The
/// integral is the honest rank: a process that hogged 90% for five
/// minutes outranks one idling at 3% for an hour.
pub fn render_record_agg(
    rows: &[crate::RecordAgg],
    p: &Painter,
    header: Option<(&str, usize)>,
) -> String {
    let mut out = String::new();
    // the orientation line: source and sample count, digest-board style
    if let Some((source, samples)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("agg · {source} · {samples} sample(s)"))
        );
    }
    if rows.is_empty() {
        return out + "no process rows in this recording\n";
    }
    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).clamp(4, 40);
    let pid_w = rows.iter().map(|r| r.pid.to_string().len()).max().unwrap_or(3).max(3);
    let samp_w = rows.iter().map(|r| r.samples.to_string().len()).max().unwrap_or(7).max(7);
    let cpu_w = rows
        .iter()
        .map(|r| agg_cell_cpu(r).len())
        .max()
        .unwrap_or(8)
        .max(8);
    let time_w = rows
        .iter()
        .map(|r| agg_cell_time(r).len())
        .max()
        .unwrap_or(8)
        .max(8);
    let rss_w = rows
        .iter()
        .map(|r| agg_cell_rss(r).len())
        .max()
        .unwrap_or(8)
        .max(8);
    let iopk_w = rows.iter().map(|r| agg_cell_io_peak(r).len()).max().unwrap_or(7).max(7);
    let iotot_w = rows.iter().map(|r| agg_cell_io_total(r).len()).max().unwrap_or(8).max(8);
    let fd_w = rows.iter().map(|r| agg_cell_fd(r).len()).max().unwrap_or(2).max(2);
    let thr_w = rows.iter().map(|r| agg_cell_threads(r).len()).max().unwrap_or(3).max(3);
    let conn_w = rows.iter().map(|r| agg_cell_conn(r).len()).max().unwrap_or(4).max(4);
    let netpk_w = rows.iter().map(|r| agg_cell_net_peak(r).len()).max().unwrap_or(7).max(7);
    let nettot_w = rows.iter().map(|r| agg_cell_net_total(r).len()).max().unwrap_or(8).max(8);
    let _ = writeln!(
        out,
        "{:<name_w$}  {:>pid_w$}  {:>samp_w$}  {:>cpu_w$}  {:>time_w$}  {:>rss_w$}  {:>iopk_w$}  {:>iotot_w$}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>netpk_w$}  {:>nettot_w$}",
        "NAME", "PID", "SAMPLES", "CPU% AVG/PEAK", "CPU-TIME", "RSS AVG/PEAK", "IO PEAK", "IO TOTAL",
        "FD PEAK", "THR PEAK", "CONN PEAK", "NET PEAK", "NET TOTAL",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<name_w$}  {:>pid_w$}  {:>samp_w$}  {:>cpu_w$}  {:>time_w$}  {:>rss_w$}  {:>iopk_w$}  {:>iotot_w$}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>netpk_w$}  {:>nettot_w$}",
            p.bold(&r.name),
            r.pid,
            r.samples,
            agg_cell_cpu(r),
            agg_cell_time(r),
            agg_cell_rss(r),
            agg_cell_io_peak(r),
            agg_cell_io_total(r),
            agg_cell_fd(r),
            agg_cell_threads(r),
            agg_cell_conn(r),
            agg_cell_net_peak(r),
            agg_cell_net_total(r),
        );
    }
    out
}

/// Peak instantaneous throughput ("12.5M/s"), "-" when the recording
/// carried no io rates (files before the io columns).
fn agg_cell_io_peak(r: &crate::RecordAgg) -> String {
    r.io_peak_bps
        .map(|v| format!("{}/s", crate::util::fmt_bytes(v as u64)))
        .unwrap_or_else(|| "-".into())
}

/// Integrated bytes moved over the window ("4.2G").
fn agg_cell_io_total(r: &crate::RecordAgg) -> String {
    r.io_total_bytes
        .map(|v| crate::util::fmt_bytes(v as u64))
        .unwrap_or_else(|| "-".into())
}

/// Peak open fds ("850"), "-" when the recording carried no counts
/// (recorded without --record-fds).
fn agg_cell_fd(r: &crate::RecordAgg) -> String {
    r.fd_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

/// Peak thread count.
fn agg_cell_threads(r: &crate::RecordAgg) -> String {
    r.threads_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

/// Peak established connections.
fn agg_cell_conn(r: &crate::RecordAgg) -> String {
    r.conn_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

/// Peak TCP rate ("3.2M/s").
fn agg_cell_net_peak(r: &crate::RecordAgg) -> String {
    r.net_peak_bps
        .map(|v| format!("{}/s", crate::util::fmt_bytes(v as u64)))
        .unwrap_or_else(|| "-".into())
}

/// Integrated bytes over the NIC ("4.2G").
fn agg_cell_net_total(r: &crate::RecordAgg) -> String {
    r.net_total_bytes
        .map(|v| crate::util::fmt_bytes(v as u64))
        .unwrap_or_else(|| "-".into())
}

/// "12.4 / 45.0" — the mean and the burst side by side; "-" when the
/// recording never carried a reading.
fn agg_cell_cpu(r: &crate::RecordAgg) -> String {
    match (r.cpu_avg, r.cpu_peak) {
        (Some(a), Some(pk)) => format!("{a:.1} / {pk:.1}"),
        (a, pk) => format!(
            "{} / {}",
            a.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()),
            pk.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into())
        ),
    }
}

/// Integrated CPU-seconds, human-scaled ("42s", "5.2m", "1.3h").
fn agg_cell_time(r: &crate::RecordAgg) -> String {
    match r.cpu_seconds {
        None => "-".into(),
        Some(s) if s < 60.0 => format!("{s:.0}s"),
        Some(s) if s < 3600.0 => format!("{:.1}m", s / 60.0),
        Some(s) => format!("{:.1}h", s / 3600.0),
    }
}

/// "12.3M / 45.6M" — the footprint's average and peak.
fn agg_cell_rss(r: &crate::RecordAgg) -> String {
    match (r.rss_avg_mb, r.rss_peak_mb) {
        (Some(a), Some(pk)) => format!("{a:.1} / {pk:.1}M"),
        _ => "-".into(),
    }
}

/// The `--agg --by-user` board: one row per owner across the window.
/// RSS sums the user's processes per tick (simultaneous footprint, not
/// a sum of peaks); CPU-TIME is the integral every member identity owes.
pub fn render_user_agg(
    rows: &[crate::UserAgg],
    p: &Painter,
    header: Option<(&str, usize)>,
) -> String {
    let mut out = String::new();
    if let Some((source, samples)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("agg by user · {source} · {samples} sample(s)"))
        );
    }
    if rows.is_empty() {
        return out + "no process rows in this recording\n";
    }
    let user_w = rows
        .iter()
        .map(|r| r.user.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 24);
    let samp_w = rows
        .iter()
        .map(|r| r.samples.to_string().len())
        .max()
        .unwrap_or(7)
        .max(7);
    let cpu_w = rows.iter().map(|r| agg_cell_cpu_u(r).len()).max().unwrap_or(8).max(8);
    let time_w = rows.iter().map(|r| agg_cell_time_u(r).len()).max().unwrap_or(8).max(8);
    let rss_w = rows.iter().map(|r| agg_cell_rss_u(r).len()).max().unwrap_or(8).max(8);
    let iopk_w = rows.iter().map(|r| agg_cell_io_peak_u(r).len()).max().unwrap_or(7).max(7);
    let iotot_w = rows.iter().map(|r| agg_cell_io_total_u(r).len()).max().unwrap_or(8).max(8);
    let fd_w = rows.iter().map(|r| agg_cell_fd_u(r).len()).max().unwrap_or(2).max(2);
    let thr_w = rows.iter().map(|r| agg_cell_threads_u(r).len()).max().unwrap_or(3).max(3);
    let conn_w = rows.iter().map(|r| agg_cell_conn_u(r).len()).max().unwrap_or(4).max(4);
    let nettot_w = rows.iter().map(|r| agg_cell_net_total_u(r).len()).max().unwrap_or(8).max(8);
    let _ = writeln!(
        out,
        "{:<user_w$}  {:>samp_w$}  {:>cpu_w$}  {:>time_w$}  {:>rss_w$}  {:>iopk_w$}  {:>iotot_w$}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>nettot_w$}",
        "USER", "TICKS", "CPU% AVG/PEAK", "CPU-TIME", "RSS AVG/PEAK", "IO PEAK", "IO TOTAL",
        "FD PEAK", "THR PEAK", "CONN PEAK", "NET TOTAL",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<user_w$}  {:>samp_w$}  {:>cpu_w$}  {:>time_w$}  {:>rss_w$}  {:>iopk_w$}  {:>iotot_w$}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>nettot_w$}",
            p.bold(&r.user),
            r.samples,
            agg_cell_cpu_u(r),
            agg_cell_time_u(r),
            agg_cell_rss_u(r),
            agg_cell_io_peak_u(r),
            agg_cell_io_total_u(r),
            agg_cell_fd_u(r),
            agg_cell_threads_u(r),
            agg_cell_conn_u(r),
            agg_cell_net_total_u(r),
        );
    }
    out
}

fn agg_cell_fd_u(r: &crate::UserAgg) -> String {
    r.fd_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

fn agg_cell_threads_u(r: &crate::UserAgg) -> String {
    r.threads_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

fn agg_cell_conn_u(r: &crate::UserAgg) -> String {
    r.conn_peak.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())
}

fn agg_cell_net_total_u(r: &crate::UserAgg) -> String {
    r.net_total_bytes
        .map(|v| crate::util::fmt_bytes(v as u64))
        .unwrap_or_else(|| "-".into())
}

fn agg_cell_io_peak_u(r: &crate::UserAgg) -> String {
    r.io_peak_bps
        .map(|v| format!("{}/s", crate::util::fmt_bytes(v as u64)))
        .unwrap_or_else(|| "-".into())
}

fn agg_cell_io_total_u(r: &crate::UserAgg) -> String {
    r.io_total_bytes
        .map(|v| crate::util::fmt_bytes(v as u64))
        .unwrap_or_else(|| "-".into())
}

fn agg_cell_cpu_u(r: &crate::UserAgg) -> String {
    match (r.cpu_avg, r.cpu_peak) {
        (Some(a), Some(pk)) => format!("{a:.1} / {pk:.1}"),
        _ => "- / -".into(),
    }
}

fn agg_cell_time_u(r: &crate::UserAgg) -> String {
    match r.cpu_seconds {
        None => "-".into(),
        Some(s) if s < 60.0 => format!("{s:.0}s"),
        Some(s) if s < 3600.0 => format!("{:.1}m", s / 60.0),
        Some(s) => format!("{:.1}h", s / 3600.0),
    }
}

fn agg_cell_rss_u(r: &crate::UserAgg) -> String {
    match (r.rss_avg_mb, r.rss_peak_mb) {
        (Some(a), Some(pk)) => format!("{a:.1} / {pk:.1}M"),
        _ => "-".into(),
    }
}

/// `--agg --by-user --csv`: raw numbers per user.
pub fn render_user_agg_csv(rows: &[crate::UserAgg]) -> String {
    let mut out = String::from(
        "user,ticks,cpu_avg_pct,cpu_peak_pct,cpu_seconds,rss_avg_mb,rss_peak_mb,io_peak_bps,io_total_bytes,fd_peak,threads_peak,conn_peak,net_total_bytes\n",
    );
    for r in rows {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
        let u = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_default();
        let t = |v: Option<u32>| v.map(|x| x.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(&r.user),
            r.samples,
            f(r.cpu_avg),
            f(r.cpu_peak),
            f(r.cpu_seconds),
            f(r.rss_avg_mb),
            f(r.rss_peak_mb),
            f(r.io_peak_bps),
            f(r.io_total_bytes),
            u(r.fd_peak),
            t(r.threads_peak),
            u(r.conn_peak),
            f(r.net_total_bytes),
        ));
    }
    out
}

/// `--agg --by-user --markdown`.
pub fn render_user_agg_markdown(rows: &[crate::UserAgg]) -> String {
    let mut out = String::from(
        "| USER | TICKS | CPU% AVG/PEAK | CPU-TIME | RSS AVG/PEAK | IO PEAK | IO TOTAL | FD PEAK | THR PEAK | CONN PEAK | NET TOTAL |\n|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.user.replace('|', "\\|"),
            r.samples,
            agg_cell_cpu_u(r),
            agg_cell_time_u(r),
            agg_cell_rss_u(r),
            agg_cell_io_peak_u(r),
            agg_cell_io_total_u(r),
            agg_cell_fd_u(r),
            agg_cell_threads_u(r),
            agg_cell_conn_u(r),
            agg_cell_net_total_u(r),
        );
    }
    out
}

/// The `--agg --check` report: every excursion the sentinel replay
/// found, chronological. Episodes that never filled the arming window
/// say so — a spike the live watchdog would have slept through is still
/// worth seeing, but it must not read like an alert.
pub fn render_replay_check(
    episodes: &[crate::ReplayEpisode],
    p: &Painter,
    header: Option<(&str, usize)>,
) -> String {
    let mut out = String::new();
    // the orientation line: source, ticks walked, excursions found — the
    // same shape every --agg board leads with
    if let Some((source, ticks)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!(
                "sentinel replay · {source} · {ticks} ticks · {} excursion(s)",
                episodes.len()
            ))
        );
    }
    if episodes.is_empty() {
        return out + "clean — no sentinel crossed its line in this recording\n";
    }
    for e in episodes {
        // units follow the sentinel: eta reads in hours, net's and the
        // per-process io peaks are stored MB/s, mem a percent, the
        // process cpu peak a percent, process memory megabytes, the
        // the leak peaks are the window's growth (MB for rss, plain
        // counts for the fd/thread siblings), the rest plain counts
        let value = if e.sentinel == "mem-eta" {
            format!("{:.1}h", e.peak)
        } else if e.sentinel == "net" || e.sentinel == "process io" || e.sentinel == "process net" {
            format!("{:.1}MB/s", e.peak)
        } else if e.sentinel == "mem-pct" || e.sentinel == "process cpu" {
            format!("{:.1}%", e.peak)
        } else if e.sentinel == "process memory" {
            format!("{:.0}MB", e.peak)
        } else if e.sentinel == "process leak" {
            format!("+{:.1}MB", e.peak)
        } else if e.sentinel == "process fd leak" || e.sentinel == "process thread leak" {
            format!("+{:.0}", e.peak)
        } else if e.sentinel == "process deviation" {
            format!("{:.1}×", e.peak)
        } else {
            format!("{:.0}", e.peak)
        };
        let span = format!(
            "{} → {} ({} ticks)",
            fmt_time(e.start),
            fmt_time(e.end),
            e.ticks,
        );
        let fate = match e.fire {
            Some(fire) => format!("watchdog fires {}", fmt_time(fire)),
            None => format!(
                "never fired (under the {}-sample arming window)",
                crate::history::ALERT_CYCLES
            ),
        };
        let who = e
            .identity
            .as_deref()
            .map(|i| format!(" · {i}"))
            .unwrap_or_default();
        let line = format!("⚠ {}{who} — over {span} · {fate} — peak {value}", e.sentinel);
        let _ = writeln!(out, "{}", p.red(&line));
    }
    out
}

/// The `--agg --sys` board: one row per metric, mean/peak/integral —
/// "what did this machine's hour look like" in one screen.
/// The `--agg --schema` board's payload: what a recording carries and
/// what it can judge, computed by the caller from the parsed samples.
pub struct SchemaBoard {
    pub source: String,
    pub window_from: i64,
    pub window_to: i64,
    pub process_samples: usize,
    pub machine_samples: usize,
    pub identities: usize,
    pub tick_secs: f64,
    pub columns: Vec<(String, usize)>,
    pub judgeable: Vec<&'static str>,
    pub missing: Vec<String>,
}

/// The recording's self-description board — the one you read before
/// asking a recording anything else: what landed in the file, which
/// sentinels the columns can judge, which are missing and how to record
/// them next time.
pub fn render_schema_board(b: &SchemaBoard, p: &Painter) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        p.dim(&format!(
            "recording schema · {} · {} process sample(s) · {} machine sample(s)",
            b.source, b.process_samples, b.machine_samples
        ))
    );
    let _ = writeln!(
        out,
        "window {} → {} · tick ≈{:.0}s · {} identity(ies)",
        fmt_time(b.window_from),
        fmt_time(b.window_to),
        b.tick_secs,
        b.identities,
    );
    let _ = writeln!(out, "{}", p.dim("COLUMNS"));
    for (name, count) in &b.columns {
        let note = if *count == 0 { "  (none)" } else { "" };
        let _ = writeln!(out, "  {:<12} {:>6}{}", p.bold(name), count, note);
    }
    let _ = writeln!(out, "{}", p.dim("REPLAYABLE HERE"));
    let _ = writeln!(out, "  {}", b.judgeable.join("  "));
    if !b.missing.is_empty() {
        let _ = writeln!(out, "{}", p.dim("MISSING — WHAT TO RECORD NEXT TIME"));
        for m in &b.missing {
            let _ = writeln!(out, "  {m}");
        }
    }
    out
}

pub fn render_machine_window(
    w: &crate::MachineWindow,
    p: &Painter,
    source: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "machine window{} · {} ticks{}{}",
        source.map(|s| format!(" · {s}")).unwrap_or_default(),
        w.ticks,
        w.from.map(|f| format!(" · from {}", fmt_time(f))).unwrap_or_default(),
        w.to.map(|t| format!(" · to {}", fmt_time(t))).unwrap_or_default(),
    );
    let pair = |a: Option<f64>, unit: &str, digits: usize| match a {
        Some(v) => format!("{v:.digits$}{unit}"),
        None => "-".into(),
    };
    let mut row = |p: &Painter, name: &str, avg: String, peak: String, extra: &str| {
        let _ = writeln!(
            out,
            "{}  {:>9}  {:>9}  {}",
            p.bold(name),
            avg,
            peak,
            extra
        );
    };
    row(
        p,
        "cpu%",
        pair(w.cpu_avg, "", 1),
        pair(w.cpu_peak, "", 1),
        "",
    );
    row(
        p,
        "mem%",
        pair(w.mem_pct_avg, "", 1),
        pair(w.mem_pct_peak, "", 1),
        "",
    );
    row(
        p,
        "load1",
        pair(w.load1_avg, "", 2),
        pair(w.load1_peak, "", 2),
        "",
    );
    row(
        p,
        "net",
        pair(w.net_avg_bps.map(|b| b / 1_048_576.0), "MB/s", 1),
        pair(w.net_peak_bps.map(|b| b / 1_048_576.0), "MB/s", 1),
        &w.net_total_bytes
            .map(|b| format!("{} moved", crate::util::fmt_bytes(b as u64)))
            .unwrap_or_default(),
    );
    row(
        p,
        "procs",
        pair(w.procs_avg, "", 0),
        pair(w.procs_peak, "", 0),
        "",
    );
    row(
        p,
        "zombies",
        "-".into(),
        w.zombies_peak.to_string(),
        &format!("{} tick(s) nonzero", w.zombies_ticks),
    );
    row(
        p,
        "dstates",
        "-".into(),
        w.dstates_peak.to_string(),
        &format!("{} tick(s) nonzero", w.dstates_ticks),
    );
    row(
        p,
        "failed-units",
        "-".into(),
        w.failed_peak.to_string(),
        "peak",
    );
    let eta = w
        .mem_eta_worst_hours
        .map(|h| format!("{h:.1}h"))
        .unwrap_or_else(|| "no trend in recording".into());
    row(p, "mem-eta", "-".into(), eta, "worst");
    out
}

/// `--agg --sys --csv`: the flat machine profile, one row.
pub fn render_machine_window_csv(w: &crate::MachineWindow) -> String {
    let f = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
    format!(
        "ticks,from,to,cpu_avg,cpu_peak,mem_pct_avg,mem_pct_peak,load1_avg,load1_peak,\
         net_avg_bps,net_peak_bps,net_total_bytes,procs_avg,procs_peak,zombies_peak,zombies_ticks,\
         dstates_peak,dstates_ticks,failed_peak,mem_eta_worst_hours\n{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
        w.ticks,
        w.from.map(|v| v.to_string()).unwrap_or_default(),
        w.to.map(|v| v.to_string()).unwrap_or_default(),
        f(w.cpu_avg),
        f(w.cpu_peak),
        f(w.mem_pct_avg),
        f(w.mem_pct_peak),
        f(w.load1_avg),
        f(w.load1_peak),
        f(w.net_avg_bps),
        f(w.net_peak_bps),
        f(w.net_total_bytes),
        f(w.procs_avg),
        f(w.procs_peak),
        w.zombies_peak,
        w.zombies_ticks,
        w.dstates_peak,
        w.dstates_ticks,
        w.failed_peak,
        f(w.mem_eta_worst_hours),
    )
}

/// `--agg --sys --markdown`.
pub fn render_machine_window_markdown(w: &crate::MachineWindow) -> String {
    let mut out = String::from(
        "| METRIC | AVG | PEAK | NOTE |\n|---|---|---|---|\n",
    );
    let cell = |v: Option<f64>, unit: &str| {
        v.map(|x| format!("{x:.1}{unit}"))
            .unwrap_or_else(|| "-".into())
    };
    let _ = writeln!(
        out,
        "| cpu% | {} | {} | |",
        cell(w.cpu_avg, ""),
        cell(w.cpu_peak, "")
    );
    let _ = writeln!(
        out,
        "| mem% | {} | {} | |",
        cell(w.mem_pct_avg, ""),
        cell(w.mem_pct_peak, "")
    );
    let _ = writeln!(
        out,
        "| load1 | {} | {} | |",
        cell(w.load1_avg, ""),
        cell(w.load1_peak, "")
    );
    let _ = writeln!(
        out,
        "| net | {} | {} | {} |",
        cell(w.net_avg_bps.map(|b| b / 1_048_576.0), "MB/s"),
        cell(w.net_peak_bps.map(|b| b / 1_048_576.0), "MB/s"),
        w.net_total_bytes
            .map(|b| format!("{} moved", crate::util::fmt_bytes(b as u64)))
            .unwrap_or_default(),
    );
    let _ = writeln!(
        out,
        "| procs | {} | {} | |",
        cell(w.procs_avg, ""),
        cell(w.procs_peak, "")
    );
    let _ = writeln!(out, "| zombies | - | {} | {} tick(s) nonzero |", w.zombies_peak, w.zombies_ticks);
    let _ = writeln!(out, "| dstates | - | {} | {} tick(s) nonzero |", w.dstates_peak, w.dstates_ticks);
    let _ = writeln!(out, "| failed-units | - | {} | peak |", w.failed_peak);
    let _ = writeln!(
        out,
        "| mem-eta | - | {} | worst |",
        w.mem_eta_worst_hours
            .map(|h| format!("{h:.1}h"))
            .unwrap_or_else(|| "no trend".into())
    );
    out
}

/// The `--agg --sys --compare` board: two machine windows face to face,
/// one row per metric in fixed profile order — "is this week's machine
/// running hotter than last week's", answered without eyeballing two
/// profiles side by side.
pub fn render_machine_compare(
    rows: &[crate::MachineDiffRow],
    p: &Painter,
    header: Option<(&str, &str)>,
) -> String {
    let mut out = String::new();
    // the orientation line: both windows, family style
    if let Some((this, base)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("machine compare · {this} vs {base}"))
        );
    }
    if rows.is_empty() {
        return out + "nothing to compare — one of the recordings had no _system rows\n";
    }
    let metric_w = rows
        .iter()
        .map(|r| r.metric.len())
        .max()
        .unwrap_or(6)
        .clamp(6, 24);
    let cell = |v: Option<f64>, digits: usize| {
        v.map(|x| format!("{x:.digits$}"))
            .unwrap_or_else(|| "-".into())
    };
    let delta_cell = |d: Option<f64>, digits: usize| {
        d.map(|x| format!("{x:+.digits$}"))
            .unwrap_or_else(|| "-".into())
    };
    let _ = writeln!(
        out,
        "{:<metric_w$}  {:>10}  {:>10}  {:>9}",
        "METRIC", "BASE", "THIS", "Δ"
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<metric_w$}  {:>10}  {:>10}  {:>9}",
            p.bold(r.metric),
            cell(r.base, r.digits),
            cell(r.this, r.digits),
            delta_cell(r.delta, r.digits),
        );
    }
    out
}

/// `--agg --sys --compare --csv`: raw numbers, consumers diff their own
/// way. Empty cells where a window never carried the reading.
pub fn render_machine_compare_csv(rows: &[crate::MachineDiffRow]) -> String {
    let mut out = String::from("metric,base,this,delta\n");
    for r in rows {
        let num = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{}\n",
            csv_field(r.metric),
            num(r.base),
            num(r.this),
            num(r.delta),
        ));
    }
    out
}

/// `--agg --sys --compare --markdown`.
pub fn render_machine_compare_markdown(rows: &[crate::MachineDiffRow]) -> String {
    let mut out = String::from("| METRIC | BASE | THIS | Δ |\n|---|---|---|---|\n");
    for r in rows {
        let digits = r.digits;
        let cell = |v: Option<f64>| {
            v.map(|x| format!("{x:.digits$}"))
                .unwrap_or_else(|| "-".into())
        };
        let delta = r
            .delta
            .map(|x| format!("{x:+.digits$}"))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            r.metric,
            cell(r.base),
            cell(r.this),
            delta,
        );
    }
    out
}

/// A compare cell: "base → this" with "-" standing in for a side the
/// identity doesn't exist on.
fn diff_cell(pair: (Option<f64>, Option<f64>), fmt: &dyn Fn(f64) -> String) -> String {
    let side = |v: Option<f64>| v.map(fmt).unwrap_or_else(|| "-".into());
    format!("{} → {}", side(pair.0), side(pair.1))
}

fn diff_cell_cpu(pair: (Option<f64>, Option<f64>)) -> String {
    diff_cell(pair, &|s| {
        if s < 60.0 {
            format!("{s:.0}s")
        } else if s < 3600.0 {
            format!("{:.1}m", s / 60.0)
        } else {
            format!("{:.1}h", s / 3600.0)
        }
    })
}

fn diff_cell_mb(pair: (Option<f64>, Option<f64>)) -> String {
    diff_cell(pair, &|mb| format!("{mb:.0}M"))
}

fn diff_cell_io(pair: (Option<f64>, Option<f64>)) -> String {
    diff_cell(pair, &|b| crate::util::fmt_bytes(b as u64))
}

/// Peak-count face-off ("400 → 900"), "-" when neither side carried the
/// column.
fn diff_cell_peak(pair: (Option<u64>, Option<u64>)) -> String {
    let side = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
    format!("{} → {}", side(pair.0), side(pair.1))
}

/// Thread-count face-off.
fn diff_cell_threads(pair: (Option<u32>, Option<u32>)) -> String {
    let side = |v: Option<u32>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
    format!("{} → {}", side(pair.0), side(pair.1))
}

/// NIC-bytes face-off, human-scaled like the disk total.
fn diff_cell_net(pair: (Option<f64>, Option<f64>)) -> String {
    let side =
        |v: Option<f64>| v.map(|x| crate::util::fmt_bytes(x as u64)).unwrap_or_else(|| "-".into());
    format!("{} → {}", side(pair.0), side(pair.1))
}

/// The `--agg --compare` board: two windows side by side, |Δ|-ranked,
/// NEW and GONE named instead of implied by dashes.
pub fn render_compare(
    rows: &[crate::DiffRow],
    p: &Painter,
    header: Option<(&str, &str, &str, bool)>,
) -> String {
    let mut out = String::new();
    // the orientation line: both windows, the ranking metric, the fold
    // shape — a compare board without its two sources is unjudgeable
    if let Some((this, base, metric, by_user)) = header {
        let shape = if by_user { "compare by user" } else { "compare" };
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("{shape} · {this} vs {base} · ranked by {metric}"))
        );
    }
    if rows.is_empty() {
        return out + "nothing to compare — one of the recordings had no process rows\n";
    }
    let key_w = rows
        .iter()
        .map(|r| r.key.len() + if r.status.is_empty() { 0 } else { 6 })
        .max()
        .unwrap_or(4)
        .clamp(4, 40);
    let fd_w = rows.iter().map(|r| diff_cell_peak(r.fd_peak).len()).max().unwrap_or(8).max(8);
    let thr_w = rows.iter().map(|r| diff_cell_threads(r.threads_peak).len()).max().unwrap_or(9).max(9);
    let conn_w = rows.iter().map(|r| diff_cell_peak(r.conn_peak).len()).max().unwrap_or(10).max(10);
    let net_w = rows.iter().map(|r| diff_cell_net(r.net_total_bytes).len()).max().unwrap_or(9).max(9);
    let _ = writeln!(
        out,
        "{:<key_w$}  {:>5}  {:>15}  {:>13}  {:>13}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>net_w$}",
        "NAME", "TICKS", "CPU-TIME", "RSS PEAK", "IO TOTAL", "FD PEAK", "THR PEAK", "CONN PEAK", "NET TOTAL",
    );
    for r in rows {
        let label = if r.status.is_empty() {
            p.bold(&r.key).to_string()
        } else {
            let tag = if r.status == "new" {
                p.green(&format!("[{}]", r.status.to_uppercase()))
            } else {
                p.red(&format!("[{}]", r.status.to_uppercase()))
            };
            format!("{} {}", r.key, tag)
        };
        let _ = writeln!(
            out,
            "{:<key_w$}  {:>5}  {:>15}  {:>13}  {:>13}  {:>fd_w$}  {:>thr_w$}  {:>conn_w$}  {:>net_w$}",
            label,
            r.ticks,
            diff_cell_cpu(r.cpu_seconds),
            diff_cell_mb(r.rss_peak_mb),
            diff_cell_io(r.io_total_bytes),
            diff_cell_peak(r.fd_peak),
            diff_cell_threads(r.threads_peak),
            diff_cell_peak(r.conn_peak),
            diff_cell_net(r.net_total_bytes),
        );
    }
    out
}

/// `--agg --compare --csv`: both sides flat, consumers diff their own way.
pub fn render_compare_csv(rows: &[crate::DiffRow]) -> String {
    let mut out = String::from(
        "key,status,ticks,cpu_seconds_base,cpu_seconds,rss_peak_mb_base,rss_peak_mb,io_total_bytes_base,io_total_bytes,fd_peak_base,fd_peak,threads_peak_base,threads_peak,conn_peak_base,conn_peak,net_total_bytes_base,net_total_bytes\n",
    );
    for r in rows {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
        let u = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_default();
        let t = |v: Option<u32>| v.map(|x| x.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(&r.key),
            r.status,
            r.ticks,
            f(r.cpu_seconds.0),
            f(r.cpu_seconds.1),
            f(r.rss_peak_mb.0),
            f(r.rss_peak_mb.1),
            f(r.io_total_bytes.0),
            f(r.io_total_bytes.1),
            u(r.fd_peak.0),
            u(r.fd_peak.1),
            t(r.threads_peak.0),
            t(r.threads_peak.1),
            u(r.conn_peak.0),
            u(r.conn_peak.1),
            f(r.net_total_bytes.0),
            f(r.net_total_bytes.1),
        ));
    }
    out
}

/// `--agg --compare --markdown`.
pub fn render_compare_markdown(rows: &[crate::DiffRow]) -> String {
    let mut out = String::from(
        "| NAME | STATUS | TICKS | CPU-TIME | RSS PEAK | IO TOTAL | FD PEAK | THR PEAK | CONN PEAK | NET TOTAL |\n|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.key.replace('|', "\\|"),
            if r.status.is_empty() { "-" } else { r.status },
            r.ticks,
            diff_cell_cpu(r.cpu_seconds),
            diff_cell_mb(r.rss_peak_mb),
            diff_cell_io(r.io_total_bytes),
            diff_cell_peak(r.fd_peak),
            diff_cell_threads(r.threads_peak),
            diff_cell_peak(r.conn_peak),
            diff_cell_net(r.net_total_bytes),
        );
    }
    out
}

/// One `--services --conns` row: a unit's connections folded, with the
/// peers that dominate its traffic.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceConnRow {
    /// The owning unit, or "-" for sockets nothing claimed (kernel
    /// sockets, processes that died between sweeps).
    pub unit: String,
    pub conns: usize,
    /// Top peers by connection count: "addr:port ×N", busiest first.
    pub peers: Vec<(String, usize)>,
}

/// Fold the connection table by owning unit — the pid→unit map comes
/// from the platform (a cgroup walk), the sockets from the usual sweep.
/// LISTEN sockets are `--ports`' turf; everything else counts.
pub fn service_conn_rows(
    sockets: &[crate::model::Socket],
    pid_units: &std::collections::HashMap<crate::model::Pid, String>,
) -> Vec<ServiceConnRow> {
    #[derive(Default)]
    struct Acc {
        conns: usize,
        peers: std::collections::BTreeMap<String, usize>,
    }
    let mut groups: std::collections::BTreeMap<String, Acc> =
        std::collections::BTreeMap::new();
    for s in sockets {
        if s.state == "LISTEN" {
            continue;
        }
        let unit = s
            .pid
            .and_then(|p| pid_units.get(&p))
            .cloned()
            .unwrap_or_else(|| "-".into());
        let acc = groups.entry(unit).or_default();
        acc.conns += 1;
        if let (Some(addr), Some(port)) = (&s.peer_addr, s.peer_port) {
            *acc.peers.entry(format!("{addr}:{port}")).or_default() += 1;
        }
    }
    let mut rows: Vec<ServiceConnRow> = groups
        .into_iter()
        .map(|(unit, acc)| {
            let mut peers: Vec<(String, usize)> = acc.peers.into_iter().collect();
            peers.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            peers.truncate(3);
            ServiceConnRow {
                unit,
                conns: acc.conns,
                peers,
            }
        })
        .collect();
    // busiest unit first, unclaimed last (it's the leftover, not a peer)
    rows.sort_by(|a, b| {
        let ka = (a.unit == "-", std::cmp::Reverse(a.conns), a.unit.clone());
        let kb = (b.unit == "-", std::cmp::Reverse(b.conns), b.unit.clone());
        ka.cmp(&kb)
    });
    rows
}

/// The `--services --conns` board: which unit talks to whom.
pub fn render_service_conns(rows: &[ServiceConnRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no connections outside LISTEN on this machine\n".to_string();
    }
    let unit_w = rows.iter().map(|r| r.unit.len()).max().unwrap_or(4).clamp(4, 40);
    let conns_w = rows.iter().map(|r| r.conns.to_string().len()).max().unwrap_or(5).max(5);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<unit_w$}  {:>conns_w$}  TOP PEERS",
        "UNIT", "CONNS"
    );
    for r in rows {
        let peers = if r.peers.is_empty() {
            "-".to_string()
        } else {
            r.peers
                .iter()
                .map(|(peer, n)| format!("{peer} ×{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "{:<unit_w$}  {:>conns_w$}  {}",
            p.bold(&r.unit),
            r.conns,
            peers,
        );
    }
    out
}

/// `--services --conns --csv`: peers flattened into one cell.
pub fn render_service_conns_csv(rows: &[ServiceConnRow]) -> String {
    let mut out = String::from("unit,conns,peers\n");
    for r in rows {
        let peers = r
            .peers
            .iter()
            .map(|(peer, n)| format!("{peer} x{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "{},{},{}\n",
            csv_field(&r.unit),
            r.conns,
            csv_field(&peers),
        ));
    }
    out
}

/// `--services --conns --markdown`.
pub fn render_service_conns_markdown(rows: &[ServiceConnRow]) -> String {
    let mut out = String::from("| UNIT | CONNS | TOP PEERS |\n|---|---|---|\n");
    for r in rows {
        let peers = r
            .peers
            .iter()
            .map(|(peer, n)| format!("{peer} ×{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            r.unit.replace('|', "\\|"),
            r.conns,
            peers,
        );
    }
    out
}

/// The `--events-digest` board: which sentinel is screaming, which is
/// asleep — fires, recovery rate, MTTR, last seen.
pub fn render_events_digest(
    rows: &[crate::DigestRow],
    p: &Painter,
    header: Option<(&str, usize, i64, i64)>,
) -> String {
    let mut out = String::new();
    // the orientation line first: sources, alert-event count, window —
    // the same shape the --agg and --sys boards lead with
    if let Some((source, ticks, from, to)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!(
                "events digest · {source} · {ticks} alert event(s) · window {} → {}",
                if from > 0 { fmt_time(from) } else { "?".to_string() },
                if to > 0 { fmt_time(to) } else { "?".to_string() }
            ))
        );
    }
    if rows.is_empty() {
        if header.is_none() {
            return "no alert events in this log — either a quiet watch or no watch at all\n".to_string();
        }
        let _ = writeln!(
            out,
            "{}",
            p.dim("no alert events in the requested window")
        );
        return out;
    }
    let fleet = rows.iter().any(|r| !r.host.is_empty());
    let sig_w = rows
        .iter()
        .map(|r| r.signature.len())
        .max()
        .unwrap_or(8)
        .clamp(8, 28);
    // the digest HOST cell strips scheme/token to bare host:port — the
    // fleet boards' convention; csv/json keep the raw value
    let host_disp = |r: &crate::DigestRow| crate::util::display_host(&r.host);
    let host_w = if fleet {
        rows.iter()
            .map(|r| host_disp(r).len())
            .max()
            .unwrap_or(4)
            .clamp(4, 24)
    } else {
        0
    };
    let mut head = String::new();
    if fleet {
        head.push_str(&format!("{:<host_w$}  ", "HOST"));
    }
    head.push_str(&format!(
        "{:<sig_w$}  {:>5}  {:>8}  {:>7}  {:>9}  {}",
        "SENTINEL", "FIRES", "RECOVERS", "OPEN", "MTTR", "LAST FIRE"
    ));
    let _ = writeln!(out, "{}", p.dim(&head));
    for r in rows {
        let mttr = r
            .mttr_secs
            .map(|s| crate::util::fmt_age(s as i64))
            .unwrap_or_else(|| "-".into());
        let last = r.last_fired_at.map(fmt_time).unwrap_or_else(|| "-".into());
        let mut line = String::new();
        if fleet {
            line.push_str(&format!("{:<host_w$}  ", host_disp(r)));
        }
        line.push_str(&format!(
            "{:<sig_w$}  {:>5}  {:>8}  {:>7}  {:>9}  {}",
            p.bold(&r.signature),
            r.fires,
            r.recovers,
            r.open,
            mttr,
            last,
        ));
        let _ = writeln!(out, "{}", line);
    }
    out
}

/// `--events-digest --csv`: raw tallies.
pub fn render_events_digest_csv(rows: &[crate::DigestRow]) -> String {
    let mut out = String::from(
        "host,signature,fires,recovers,open,mttr_secs,last_fired_at,last_detail\n",
    );
    for r in rows {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.0}")).unwrap_or_default();
        let a = |v: Option<i64>| v.map(|x| x.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            csv_field(&r.host),
            csv_field(&r.signature),
            r.fires,
            r.recovers,
            r.open,
            f(r.mttr_secs),
            a(r.last_fired_at),
            csv_field(r.last_detail.as_deref().unwrap_or_default()),
        ));
    }
    out
}

/// `--events-digest --markdown`.
pub fn render_events_digest_markdown(rows: &[crate::DigestRow]) -> String {
    let fleet = rows.iter().any(|r| !r.host.is_empty());
    let mut out = String::from(if fleet {
        "| HOST | SENTINEL | FIRES | RECOVERS | OPEN | MTTR | LAST FIRE |\n|---|---|---|---|---|---|---|\n"
    } else {
        "| SENTINEL | FIRES | RECOVERS | OPEN | MTTR | LAST FIRE |\n|---|---|---|---|---|---|\n"
    });
    for r in rows {
        let mttr = r
            .mttr_secs
            .map(|s| crate::util::fmt_age(s as i64))
            .unwrap_or_else(|| "-".into());
        let last = r.last_fired_at.map(fmt_time).unwrap_or_else(|| "-".into());
        if fleet {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                crate::util::display_host(&r.host),
                r.signature,
                r.fires,
                r.recovers,
                r.open,
                mttr,
                last
            );
        } else {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                r.signature, r.fires, r.recovers, r.open, mttr, last
            );
        }
    }
    out
}

/// The `--events-digest --compare` board: two windows of alert activity
/// face to face, one row per (host, sentinel), ranked by how much the
/// fire count moved — "which sentinel got louder this week", answered
/// without two tallies held side by side.
pub fn render_digest_compare(
    rows: &[crate::DigestDiffRow],
    p: &Painter,
    header: Option<(&str, &str)>,
) -> String {
    let mut out = String::new();
    // the orientation line: both windows, family style
    if let Some((this, base)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("digest compare · {this} vs {base}"))
        );
    }
    if rows.is_empty() {
        return out + "no alert events in either window — either two quiet watches or no watches at all\n";
    }
    let fleet = rows.iter().any(|r| !r.host.is_empty());
    let sig_w = rows
        .iter()
        .map(|r| r.signature.len())
        .max()
        .unwrap_or(8)
        .clamp(8, 28);
    let host_disp = |r: &crate::DigestDiffRow| crate::util::display_host(&r.host);
    let host_w = if fleet {
        rows.iter()
            .map(|r| host_disp(r).len())
            .max()
            .unwrap_or(4)
            .clamp(4, 24)
    } else {
        0
    };
    let fires_cell = |b: usize, t: usize| format!("{b} → {t}");
    let fires_w = rows
        .iter()
        .map(|r| fires_cell(r.fires_base, r.fires_this).len())
        .max()
        .unwrap_or(5)
        .max(5);
    let mttr_cell = |r: &crate::DigestDiffRow| {
        let side = |v: Option<f64>| {
            v.map(|s| crate::util::fmt_age(s as i64))
                .unwrap_or_else(|| "-".into())
        };
        format!("{} → {}", side(r.mttr_base), side(r.mttr_this))
    };
    let mttr_w = rows
        .iter()
        .map(mttr_cell)
        .map(|c| c.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let mut head = String::new();
    if fleet {
        head.push_str(&format!("{:<host_w$}  ", "HOST"));
    }
    head.push_str(&format!(
        "{:<sig_w$}  {:>fires_w$}  {:>5}  {:>mttr_w$}",
        "SENTINEL", "FIRES", "Δ", "MTTR"
    ));
    let _ = writeln!(out, "{}", p.dim(&head));
    for r in rows {
        let mut line = String::new();
        if fleet {
            line.push_str(&format!("{:<host_w$}  ", host_disp(r)));
        }
        line.push_str(&format!(
            "{:<sig_w$}  {:>fires_w$}  {:>+5}  {:>mttr_w$}",
            p.bold(&r.signature),
            fires_cell(r.fires_base, r.fires_this),
            r.fires_delta,
            mttr_cell(r),
        ));
        let _ = writeln!(out, "{}", line);
    }
    out
}

/// `--events-digest --compare --csv`: raw numbers, empty MTTR cells
/// where a window never paired a recovery.
pub fn render_digest_compare_csv(rows: &[crate::DigestDiffRow]) -> String {
    let mut out = String::from("host,signature,fires_base,fires_this,fires_delta,mttr_base_secs,mttr_this_secs\n");
    for r in rows {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.0}")).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_field(&r.host),
            csv_field(&r.signature),
            r.fires_base,
            r.fires_this,
            r.fires_delta,
            f(r.mttr_base),
            f(r.mttr_this),
        ));
    }
    out
}

/// The `--events-digest --by-day` board: alerts bucketed per UTC day,
/// quiet days between the first and the last filled with zeros — "which
/// day this week was the noisy one", answered as a histogram instead of
/// a tally that hides the shape of the week.
pub fn render_events_by_day(
    rows: &[crate::DayRow],
    p: &Painter,
    header: Option<(&str, usize)>,
) -> String {
    let mut out = String::new();
    // the orientation line: source and alert-event count, family style
    if let Some((source, ticks)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("events by day · {source} · {ticks} alert event(s)"))
        );
    }
    if rows.is_empty() {
        return out
            + "no alert events in this log — either a quiet watch or no watch at all\n";
    }
    let peak = rows.iter().map(|r| r.fires).max().unwrap_or(1).max(1);
    let bar_w = 20;
    let _ = writeln!(out, "{}", p.dim(&format!("{:<12}  {:>5}  {}", "DAY", "FIRES", "…")));
    for r in rows {
        // the bar scales to the loudest day; a zero-fire day renders as
        // a bare "·" so the quiet days stay visible
        let filled = (r.fires as f64 / peak as f64 * bar_w as f64).round() as usize;
        let bar = if r.fires == 0 {
            "·".to_string()
        } else {
            "█".repeat(filled.max(1))
        };
        let _ = writeln!(
            out,
            "{:<12}  {:>5}  {}",
            p.bold(&r.day),
            r.fires,
            p.cyan(&bar),
        );
    }
    out
}

/// `--events-digest --by-day --csv`.
pub fn render_events_by_day_csv(rows: &[crate::DayRow]) -> String {
    let mut out = String::from("day,fires,recovers\n");
    for r in rows {
        out.push_str(&format!("{},{},{}\n", r.day, r.fires, r.recovers));
    }
    out
}

/// `--events-digest --by-day --markdown`.
pub fn render_events_by_day_markdown(rows: &[crate::DayRow]) -> String {
    let mut out = String::from("| DAY | FIRES | RECOVERS |\n|---|---|---|\n");
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            r.day, r.fires, r.recovers
        );
    }
    out
}

/// The `--events-digest --by-hour` board: alerts aggregated per
/// hour-of-day across the window, all 24 rows present — "do the alerts
/// cluster at 3am", the cron/backup-window correlation, answered as a
/// histogram instead of a tally that hides the shape of the day.
pub fn render_events_by_hour(
    rows: &[crate::HourRow],
    p: &Painter,
    header: Option<(&str, usize)>,
) -> String {
    let mut out = String::new();
    if let Some((source, ticks)) = header {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!("events by hour · {source} · {ticks} alert event(s)"))
        );
    }
    if rows.is_empty() {
        return out
            + "no alert events in this log — either a quiet watch or no watch at all\n";
    }
    let peak = rows.iter().map(|r| r.fires).max().unwrap_or(1).max(1);
    let bar_w = 20;
    let _ = writeln!(out, "{}", p.dim(&format!("{:<7}  {:>5}  {}", "HOUR", "FIRES", "…")));
    for r in rows {
        let filled = (r.fires as f64 / peak as f64 * bar_w as f64).round() as usize;
        let bar = if r.fires == 0 {
            "·".to_string()
        } else {
            "█".repeat(filled.max(1))
        };
        let _ = writeln!(
            out,
            "{:<7}  {:>5}  {}",
            p.bold(&r.hour),
            r.fires,
            p.cyan(&bar),
        );
    }
    out
}

/// `--events-digest --by-hour --csv`.
pub fn render_events_by_hour_csv(rows: &[crate::HourRow]) -> String {
    let mut out = String::from("hour,fires,recovers\n");
    for r in rows {
        out.push_str(&format!("{},{},{}\n", r.hour, r.fires, r.recovers));
    }
    out
}

/// `--events-digest --by-hour --markdown`.
pub fn render_events_by_hour_markdown(rows: &[crate::HourRow]) -> String {
    let mut out = String::from("| HOUR | FIRES | RECOVERS |\n|---|---|---|\n");
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            r.hour, r.fires, r.recovers
        );
    }
    out
}

/// `--events-digest --compare --markdown`.
pub fn render_digest_compare_markdown(rows: &[crate::DigestDiffRow]) -> String {
    let fleet = rows.iter().any(|r| !r.host.is_empty());
    let mut out = String::from(if fleet {
        "| HOST | SENTINEL | FIRES | Δ | MTTR |\n|---|---|---|---|---|\n"
    } else {
        "| SENTINEL | FIRES | Δ | MTTR |\n|---|---|---|---|\n"
    });
    for r in rows {
        let side = |v: Option<f64>| {
            v.map(|s| crate::util::fmt_age(s as i64))
                .unwrap_or_else(|| "-".into())
        };
        if fleet {
            let _ = writeln!(
                out,
                "| {} | {} | {} → {} | {:+} | {} → {} |",
                crate::util::display_host(&r.host).replace('|', "\\|"),
                r.signature,
                r.fires_base,
                r.fires_this,
                r.fires_delta,
                side(r.mttr_base),
                side(r.mttr_this),
            );
        } else {
            let _ = writeln!(
                out,
                "| {} | {} → {} | {:+} | {} → {} |",
                r.signature,
                r.fires_base,
                r.fires_this,
                r.fires_delta,
                side(r.mttr_base),
                side(r.mttr_this),
            );
        }
    }
    out
}

/// `--agg --check --csv`: one row per episode, raw stamps. The identity
/// column trails (empty on the machine sentinels) — columns only ever
/// append at the tail.
pub fn render_replay_check_csv(episodes: &[crate::ReplayEpisode]) -> String {
    let mut out = String::from("sentinel,start,fire,end,ticks,peak,identity\n");
    for e in episodes {
        let fire = e.fire.map(|f| f.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{:.2},{}\n",
            csv_field(&e.sentinel),
            e.start,
            fire,
            e.end,
            e.ticks,
            e.peak,
            csv_field(e.identity.as_deref().unwrap_or("")),
        ));
    }
    out
}

/// `--agg --check --markdown`.
pub fn render_replay_check_markdown(episodes: &[crate::ReplayEpisode]) -> String {
    let mut out = String::from(
        "| SENTINEL | START | FIRED | END | TICKS | PEAK | IDENTITY |\n|---|---|---|---|---|---|---|\n",
    );
    for e in episodes {
        let fire = e.fire.map(fmt_time).unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {:.2} | {} |",
            e.sentinel,
            fmt_time(e.start),
            fire,
            fmt_time(e.end),
            e.ticks,
            e.peak,
            e.identity.as_deref().unwrap_or("-"),
        );
    }
    out
}

/// `--agg --csv`: raw numbers, machine consumers sort their own way.
pub fn render_record_agg_csv(rows: &[crate::RecordAgg]) -> String {
    let mut out = String::from(
        "name,pid,samples,cpu_avg_pct,cpu_peak_pct,cpu_seconds,rss_avg_mb,rss_peak_mb,io_peak_bps,io_total_bytes,fd_peak,threads_peak,conn_peak,net_peak_bps,net_total_bytes\n",
    );
    for r in rows {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
        let u = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_default();
        let t = |v: Option<u32>| v.map(|x| x.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(&r.name),
            r.pid,
            r.samples,
            f(r.cpu_avg),
            f(r.cpu_peak),
            f(r.cpu_seconds),
            f(r.rss_avg_mb),
            f(r.rss_peak_mb),
            f(r.io_peak_bps),
            f(r.io_total_bytes),
            u(r.fd_peak),
            t(r.threads_peak),
            u(r.conn_peak),
            f(r.net_peak_bps),
            f(r.net_total_bytes),
        ));
    }
    out
}

/// `--agg --markdown`: the same rows pasted into docs and issues.
pub fn render_record_agg_markdown(rows: &[crate::RecordAgg]) -> String {
    let mut out = String::from(
        "| NAME | PID | SAMPLES | CPU% AVG/PEAK | CPU-TIME | RSS AVG/PEAK | IO PEAK | IO TOTAL | FD PEAK | THR PEAK | CONN PEAK | NET PEAK | NET TOTAL |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name.replace('|', "\\|"),
            r.pid,
            r.samples,
            agg_cell_cpu(r),
            agg_cell_time(r),
            agg_cell_rss(r),
            agg_cell_io_peak(r),
            agg_cell_io_total(r),
            agg_cell_fd(r),
            agg_cell_threads(r),
            agg_cell_conn(r),
            agg_cell_net_peak(r),
            agg_cell_net_total(r),
        );
    }
    out
}

/// `--top --by-user --csv`: raw values, machine consumers sort their own way.
pub fn render_top_by_user_csv(rows: &[UserBoardRow]) -> String {
    let mut out = String::from("host,user,value,procs,top_command\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_field(r.host.as_deref().unwrap_or_default()),
            csv_field(&r.user),
            r.value,
            r.procs,
            csv_field(&r.top_command),
        ));
    }
    out
}

/// `--top --by-user --markdown`: the same rows pasted into docs and issues.
pub fn render_top_by_user_markdown(
    rows: &[UserBoardRow],
    metric: crate::cli::TopMetric,
) -> String {
    let fleet = rows.iter().any(|r| r.host.is_some());
    let mut out = String::from(if fleet {
        "| HOST | USER | VALUE | PROCS | TOP PROC |\n|---|---|---|---|---|\n"
    } else {
        "| USER | VALUE | PROCS | TOP PROC |\n|---|---|---|---|\n"
    });
    for r in rows {
        let host_cell = if fleet {
            format!("{} | ", r.host.clone().unwrap_or_else(|| "-".into()))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "| {host_cell}{} | {} | {} | {} |",
            r.user,
            user_value_cell(metric, r.value),
            r.procs,
            r.top_command.replace('|', "\\|"),
        );
    }
    out
}

/// `--services` text table: MANAGER / NAME / STATE / PID / MEM / CPU-TIME /
/// DESCRIPTION. MEM and CPU-TIME come from the service's cgroup (Linux
/// systemd) and stay "-" elsewhere — they're the "which unit is eating the
/// box" column the process table gets for free.
pub fn render_services(svcs: &[crate::model::Service], p: &Painter) -> String {
    if svcs.is_empty() {
        return "no services reported (is a service manager running?)\n".to_string();
    }
    // a fleet board (--remote over several peers) opens with a HOST
    // column — the same unit on two machines is two rows and needs
    // saying which machine owns each
    let fleet = svcs.iter().any(|s| s.host.is_some());
    let mgr_w = svcs.iter().map(|s| s.manager.len()).max().unwrap_or(7).max(7);
    // the CONNS column appears when the fleet merge carried counts —
    // local tables leave them None and the column hides
    let has_conns = svcs.iter().any(|s| s.conns.is_some());
    let conns_w = svcs
        .iter()
        .map(|s| s.conns.map(|n| n.to_string().len()).unwrap_or(1))
        .max()
        .unwrap_or(5)
        .max(5);
    let name_w = svcs
        .iter()
        .map(|s| s.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 48);
    let state_w = svcs.iter().map(|s| s.state.len()).max().unwrap_or(5).max(5);
    let pid_w = svcs
        .iter()
        .map(|s| s.pid.map(|p| p.to_string().len()).unwrap_or(1))
        .max()
        .unwrap_or(3)
        .max(3);
    let mem_w = svcs.iter().map(|s| svc_mem(s).len()).max().unwrap_or(3).max(3);
    let cpu_w = svcs.iter().map(|s| svc_cpu(s).len()).max().unwrap_or(8).max(8);
    let host_w = svcs
        .iter()
        .map(|s| s.host.as_deref().map(str::len).unwrap_or(1))
        .max()
        .unwrap_or(4)
        .max(4);
    let mut out = String::new();
    let mgr_h = "MANAGER";
    let name_h = "NAME";
    let state_h = "STATE";
    let pid_h = "PID";
    let mem_h = "MEM";
    let cpu_h = "CPU-TIME";
    let desc_h = "DESCRIPTION";
    let host_prefix = if fleet {
        format!("{:<host_w$}  ", "HOST")
    } else {
        String::new()
    };
    let conns_head = if has_conns {
        format!("{:>conns_w$}  ", "CONNS")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{host_prefix}{mgr_h:<mgr_w$}  {name_h:<name_w$}  {state_h:<state_w$}  {pid_h:>pid_w$}  {conns_head}{mem_h:>mem_w$}  {cpu_h:>cpu_w$}  {desc_h}"
    );
    for s in svcs {
        let host_cell = if fleet {
            format!("{:<host_w$}  ", s.host.clone().unwrap_or_else(|| "-".into()))
        } else {
            String::new()
        };
        let conns_cell = if has_conns {
            format!(
                "{:>conns_w$}  ",
                s.conns.map(|n| n.to_string()).unwrap_or_else(|| "-".into())
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{host_cell}{:<mgr_w$}  {:<name_w$}  {:<state_w$}  {:>pid_w$}  {conns_cell}{:>mem_w$}  {:>cpu_w$}  {}",
            s.manager,
            s.name,
            p.dim(&s.state),
            s.pid.map(|pid| pid.to_string()).unwrap_or_else(|| "-".into()),
            svc_mem(s),
            svc_cpu(s),
            s.desc,
        );
    }
    out
}

/// `--services --csv`: one row per unit (empty pid = not running; empty
/// mem/cpu = the platform doesn't expose the cgroup counters).
pub fn render_services_csv(svcs: &[crate::model::Service]) -> String {
    let fleet = svcs.iter().any(|s| s.host.is_some());
    let has_conns = svcs.iter().any(|s| s.conns.is_some());
    let host_head = if fleet { "host," } else { "" };
    let conns_head = if has_conns { "conns," } else { "" };
    let mut out = format!(
        "{host_head}manager,name,state,pid,{conns_head}mem_bytes,cpu_time_us,desc\n"
    );
    for s in svcs {
        if fleet {
            out.push_str(&format!("{},", csv_field(s.host.as_deref().unwrap_or_default())));
        }
        if has_conns {
            out.push_str(&format!(
                "{},",
                s.conns.map(|n| n.to_string()).unwrap_or_default()
            ));
        }
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_field(&s.manager),
            csv_field(&s.name),
            csv_field(&s.state),
            s.pid.map(|p| p.to_string()).unwrap_or_default(),
            s.mem_current.map(|v| v.to_string()).unwrap_or_default(),
            s.cpu_time_us.map(|v| v.to_string()).unwrap_or_default(),
            csv_field(&s.desc),
        ));
    }
    out
}

/// `--services --markdown`: the same rows pasted into docs and issues.
pub fn render_services_markdown(svcs: &[crate::model::Service]) -> String {
    let fleet = svcs.iter().any(|s| s.host.is_some());
    let has_conns = svcs.iter().any(|s| s.conns.is_some());
    let host_head = if fleet { " HOST |" } else { "" };
    let conns_head = if has_conns { " CONNS |" } else { "" };
    let host_row = if fleet { "---|" } else { "" };
    let conns_row = if has_conns { "---|" } else { "" };
    let mut out = format!(
        "|{host_head} MANAGER | NAME | STATE | PID |{conns_head} MEM | CPU-TIME | DESCRIPTION |\n|{host_row}---|---|---|---|{conns_row}---|---|---|\n"
    );
    for s in svcs {
        let host_cell = if fleet {
            format!(" {} |", s.host.clone().unwrap_or_else(|| "-".into()))
        } else {
            String::new()
        };
        let conns_cell = if has_conns {
            format!(" {} |", s.conns.map(|n| n.to_string()).unwrap_or_else(|| "-".into()))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "|{host_cell} {} | {} | {} | {} |{conns_cell} {} | {} | {} |",
            s.manager,
            s.name,
            s.state,
            s.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            svc_mem(s),
            svc_cpu(s),
            s.desc,
        );
    }
    out
}

/// One `--conns` row: a socket in any state except LISTEN (listening is
/// `--ports`' turf), with its owning process — and, when the peer is on
/// this host, the process on the other end.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnRow {
    pub proto: String, // tcp / tcp6 / udp / udp6
    pub local: String, // "addr:port"
    /// "addr:port", or "" for unconnected UDP sockets.
    pub peer: String,
    pub state: String,
    pub pid: Option<Pid>,
    /// Owner display line "name (pid N)"; empty when nobody owns it.
    pub owner: String,
    /// Set only for loopback peers: the local process on the other end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_pid: Option<Pid>,
    #[serde(skip_serializing_if = "std::string::String::is_empty")]
    pub peer_owner: String,
}

fn loopback_addr(a: &str) -> bool {
    let bare = a.trim_start_matches('[').trim_end_matches(']');
    bare == "::1" || bare.starts_with("127.")
}

fn owned(pid: Option<Pid>, names: &HashMap<Pid, String>) -> String {
    match pid {
        Some(p) => match names.get(&p) {
            Some(n) => format!("{n} (pid {p})"),
            None => format!("(pid {p})"),
        },
        None => String::new(),
    }
}

/// Fold a socket sweep into `--conns` rows: drop LISTEN, resolve each
/// socket's owner against the process table, and attribute loopback peers
/// by looking up which local socket holds the peer's port. Rows sort
/// ownerless-last so the attributable connections read first.
pub fn collect_conns(sockets: &[crate::model::Socket], procs: &[Process]) -> Vec<ConnRow> {
    let names: HashMap<Pid, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();
    let mut by_port: HashMap<u16, Vec<&crate::model::Socket>> = HashMap::new();
    for s in sockets {
        by_port.entry(s.local_port).or_default().push(s);
    }
    let mut rows: Vec<ConnRow> = sockets
        .iter()
        .filter(|s| !s.state.eq_ignore_ascii_case("LISTEN"))
        .map(|s| {
            let peer = match (&s.peer_addr, s.peer_port) {
                (Some(a), Some(p)) => format!("{}:{}", a, p),
                _ => String::new(),
            };
            // loopback attribution: prefer the established socket on that
            // port owned by someone else, else any other owned socket
            let mut peer_attr: Option<(Pid, String)> = None;
            let mut fallback: Option<(Pid, String)> = None;
            if let (Some(a), Some(p)) = (&s.peer_addr, s.peer_port) {
                if loopback_addr(a) {
                    for c in by_port.get(&p).into_iter().flatten() {
                        if c.pid.is_none() || c.pid == s.pid {
                            continue;
                        }
                        let who = (c.pid.unwrap(), owned(c.pid, &names));
                        if c.state.eq_ignore_ascii_case("ESTABLISHED") {
                            peer_attr = Some(who);
                            break;
                        }
                        if fallback.is_none() {
                            fallback = Some(who);
                        }
                    }
                }
            }
            let peer_attr = peer_attr.or(fallback);
            ConnRow {
                proto: s.proto.clone(),
                local: format!("{}:{}", s.local_addr, s.local_port),
                peer,
                state: s.state.clone(),
                pid: s.pid,
                owner: owned(s.pid, &names),
                peer_pid: peer_attr.as_ref().map(|(p, _)| *p),
                peer_owner: peer_attr.map(|(_, o)| o).unwrap_or_default(),
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        a.owner.is_empty()
            .cmp(&b.owner.is_empty())
            .then_with(|| a.owner.cmp(&b.owner))
            .then_with(|| a.proto.cmp(&b.proto))
            .then_with(|| a.local.cmp(&b.local))
    });
    rows
}

/// `--conns` text table: PROTO / LOCAL / PEER / STATE / OWNER; loopback
/// peers get "↔ other end" appended to the owner cell.
pub fn render_conns(rows: &[ConnRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no connections (nothing outside LISTEN)\n".to_string();
    }
    let proto_w = rows.iter().map(|r| r.proto.len()).max().unwrap_or(5).max(5);
    let local_w = rows.iter().map(|r| r.local.len()).max().unwrap_or(5).clamp(5, 44);
    let peer_w = rows.iter().map(|r| r.peer.len().max(4)).max().unwrap_or(4).clamp(4, 44);
    let state_w = rows.iter().map(|r| r.state.len()).max().unwrap_or(5).max(5);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<proto_w$}  {:<local_w$}  {:<peer_w$}  {:<state_w$}  OWNER",
        "PROTO", "LOCAL", "PEER", "STATE"
    );
    for r in rows {
        let mut owner = if r.owner.is_empty() {
            "-".to_string()
        } else {
            r.owner.clone()
        };
        if !r.peer_owner.is_empty() {
            owner.push_str(&format!(" ↔ {}", r.peer_owner));
        }
        let _ = writeln!(
            out,
            "{:<proto_w$}  {:<local_w$}  {:<peer_w$}  {:<state_w$}  {}",
            p.dim(&r.proto),
            r.local,
            r.peer,
            p.dim(&r.state),
            owner,
        );
    }
    out
}

/// `--conns --csv`: peer attribution as its own columns.
pub fn render_conns_csv(rows: &[ConnRow]) -> String {
    let mut out = String::from("proto,local,peer,state,pid,owner,peer_pid,peer_owner\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            csv_field(&r.proto),
            csv_field(&r.local),
            csv_field(&r.peer),
            csv_field(&r.state),
            r.pid.map(|p| p.to_string()).unwrap_or_default(),
            csv_field(&r.owner),
            r.peer_pid.map(|p| p.to_string()).unwrap_or_default(),
            csv_field(&r.peer_owner),
        ));
    }
    out
}

/// `--conns --markdown`: the same rows pasted into docs and issues.
pub fn render_conns_markdown(rows: &[ConnRow]) -> String {
    let mut out = String::from(
        "| PROTO | LOCAL | PEER | STATE | PID | OWNER | PEER OWNER |\n\
         |---|---|---|---|---|---|---|\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} |",
            r.proto,
            r.local,
            r.peer,
            r.state,
            r.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            if r.owner.is_empty() { "-" } else { &r.owner },
            r.peer_owner,
        );
    }
    out
}

/// `--conns --by-peer` row: one remote address, with the connection count,
/// the established subset, the remaining states and the local owners that
/// reach it — "who is this machine talking to".
#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerRow {
    /// Remote address without the port ("1.2.3.4"); "(no peer)" groups
    /// unconnected UDP sockets.
    pub peer: String,
    pub conns: usize,
    pub established: usize,
    /// Every state → count, ESTABLISHED included (JSON keeps the full map).
    pub states: std::collections::BTreeMap<String, usize>,
    /// Distinct local owner lines ("name (pid N)"); empty when all unowned.
    pub owners: Vec<String>,
}

/// Fold `--conns` rows into per-peer aggregates, busiest first. The peer is
/// the address only — the aggregate answers "which hosts", the per-port
/// detail stays in the plain table.
pub fn collect_conns_by_peer(rows: &[ConnRow]) -> Vec<PeerRow> {
    let mut order: Vec<String> = Vec::new();
    let mut by_peer: HashMap<String, PeerRow> = HashMap::new();
    for r in rows {
        let peer = if r.peer.is_empty() {
            "(no peer)".to_string()
        } else {
            // rsplit survives both "1.2.3.4:443" and "[::1]:443"
            r.peer
                .rsplit_once(':')
                .map(|(a, _)| a.to_string())
                .unwrap_or_else(|| r.peer.clone())
        };
        let e = by_peer.entry(peer.clone()).or_insert_with(|| {
            order.push(peer.clone());
            PeerRow {
                peer: peer.clone(),
                conns: 0,
                established: 0,
                states: Default::default(),
                owners: Vec::new(),
            }
        });
        e.conns += 1;
        *e.states.entry(r.state.clone()).or_default() += 1;
        if r.state.eq_ignore_ascii_case("ESTABLISHED") {
            e.established += 1;
        }
        if !r.owner.is_empty() && !e.owners.contains(&r.owner) {
            e.owners.push(r.owner.clone());
        }
    }
    let mut out: Vec<PeerRow> = order
        .into_iter()
        .map(|p| by_peer.remove(&p).unwrap())
        .collect();
    out.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.peer.cmp(&b.peer)));
    out
}

/// States other than ESTABLISHED, compact: "TIME_WAIT 2 · CLOSE_WAIT 1".
fn non_est_states(states: &std::collections::BTreeMap<String, usize>) -> String {
    let rest: Vec<String> = states
        .iter()
        .filter(|(s, _)| !s.eq_ignore_ascii_case("ESTABLISHED"))
        .map(|(s, n)| format!("{s} {n}"))
        .collect();
    rest.join(" · ")
}

/// `--conns --by-peer` text table: PEER / CONNS / EST / STATES / OWNERS.
pub fn render_conns_by_peer(rows: &[PeerRow], p: &Painter) -> String {
    if rows.is_empty() {
        return "no connections (nothing outside LISTEN)\n".to_string();
    }
    let peer_w = rows
        .iter()
        .map(|r| r.peer.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 44);
    let states_w = rows
        .iter()
        .map(|r| non_est_states(&r.states).len())
        .max()
        .unwrap_or(6)
        .clamp(6, 40);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<peer_w$}  {:>5}  {:>3}  {:<states_w$}  OWNERS",
        "PEER", "CONNS", "EST", ""
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<peer_w$}  {:>5}  {:>3}  {:<states_w$}  {}",
            r.peer,
            r.conns,
            r.established,
            p.dim(&non_est_states(&r.states)),
            if r.owners.is_empty() {
                "-".to_string()
            } else {
                r.owners.join(", ")
            },
        );
    }
    out
}

/// `--conns --by-peer --csv`: states packed as "STATE:n;STATE:n".
pub fn render_conns_by_peer_csv(rows: &[PeerRow]) -> String {
    let mut out = String::from("peer,conns,established,states,owners\n");
    for r in rows {
        let states = r
            .states
            .iter()
            .map(|(s, n)| format!("{s}:{n}"))
            .collect::<Vec<_>>()
            .join(";");
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_field(&r.peer),
            r.conns,
            r.established,
            csv_field(&states),
            csv_field(&r.owners.join(";")),
        ));
    }
    out
}

/// `--conns --by-peer --markdown`.
pub fn render_conns_by_peer_markdown(rows: &[PeerRow]) -> String {
    let mut out = String::from(
        "| PEER | CONNS | EST | STATES | OWNERS |\n\
         |---|---|---|---|---|\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            r.peer,
            r.conns,
            r.established,
            non_est_states(&r.states),
            if r.owners.is_empty() {
                "-".to_string()
            } else {
                r.owners.join(", ")
            },
        );
    }
    out
}

/// Escape for HTML text content and double-quoted attributes.
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The normalized row behind the csv / markdown / html listing outputs —
/// one flat view of a process so the three formats can't drift apart.
pub struct ListingRow {
    pub pid: i32,
    pub ppid: Option<i32>,
    pub user: String,
    pub cpu: Option<f64>,
    pub rss_mb: Option<u64>,
    pub state: String,
    pub age: String,
    pub name: String,
    pub command: String,
}

fn listing_row(p: &Process, now: i64) -> ListingRow {
    ListingRow {
        pid: p.pid,
        ppid: p.ppid,
        user: p.user.clone().unwrap_or_else(|| "-".into()),
        cpu: p.cpu,
        rss_mb: p.mem_kb.map(|kb| kb / 1024),
        state: p.state.clone().unwrap_or_default(),
        age: p.started.map(|t| fmt_age(now - t)).unwrap_or_default(),
        name: p.name.clone(),
        command: p.command_line(),
    }
}

/// `--csv` on the listing / --top: one header row, one row per process.
pub fn render_csv(procs: &[Process]) -> String {
    let now = crate::util::now_unix();
    // fleet rows carry their owning host in-line — the section dividers a
    // multi-host --remote prints never reached scripts, and jq/awk want
    // the column, not the banner
    let fleet = procs.iter().any(|p| p.host.is_some());
    let mut out = String::from(if fleet {
        "host,pid,ppid,user,cpu_pct,rss_mb,state,age,name,command\n"
    } else {
        "pid,ppid,user,cpu_pct,rss_mb,state,age,name,command\n"
    });
    for p in procs {
        let r = listing_row(p, now);
        if fleet {
            out.push_str(&format!("{},", csv_field(p.host.as_deref().unwrap_or(""))));
        }
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            r.pid,
            r.ppid.map(|x| x.to_string()).unwrap_or_default(),
            csv_field(&r.user),
            r.cpu.map(|c| format!("{c:.1}")).unwrap_or_default(),
            r.rss_mb.map(|m| m.to_string()).unwrap_or_default(),
            csv_field(&r.state),
            csv_field(&r.age),
            csv_field(&r.name),
            csv_field(&r.command),
        ));
    }
    out
}

/// `--markdown` on the listing / --top: a GitHub-flavored table. Pipe
/// characters in commands are escaped so the row structure survives
/// pasting into an issue.
pub fn render_markdown(procs: &[Process]) -> String {
    let now = crate::util::now_unix();
    // fleet rows open with HOST, mirroring the CSV twin
    let fleet = procs.iter().any(|p| p.host.is_some());
    let mut out = String::from(if fleet {
        "| HOST | PID | PPID | USER | CPU% | RSS MB | STATE | AGE | NAME | COMMAND |\n"
    } else {
        "| PID | PPID | USER | CPU% | RSS MB | STATE | AGE | NAME | COMMAND |\n"
    });
    out.push_str(if fleet {
        "|---|---:|---:|---|---:|---:|---|---|---|---|\n"
    } else {
        "|---:|---:|---|---:|---:|---|---|---|---|\n"
    });
    for p in procs {
        let r = listing_row(p, now);
        let dash = "-".to_string();
        let host_cell = if fleet {
            format!(
                "| {} ",
                p.host.as_deref().unwrap_or("").replace('|', "\\|")
            )
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{}| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            host_cell,
            r.pid,
            r.ppid.map(|x| x.to_string()).unwrap_or_else(|| dash.clone()),
            r.user,
            r.cpu.map(|c| format!("{c:.1}")).unwrap_or_else(|| dash.clone()),
            r.rss_mb.map(|m| m.to_string()).unwrap_or_else(|| dash.clone()),
            if r.state.is_empty() { dash.clone() } else { r.state.clone() },
            if r.age.is_empty() { dash.clone() } else { r.age },
            r.name,
            r.command.replace('|', "\\|"),
        ));
    }
    out
}

/// `--top METRIC`: the highest-ranked processes by one metric, value first.
/// Processes the metric can't measure (foreign-user fd counts, no io
/// counters off Linux) drop out rather than rank as zero. `rates` carries
/// the sampler's per-pid I/O rates (bytes/s) for `--top io-rate`.
/// The measurable value of one process for one --top metric — the
/// ranking vocabulary shared by the process board, the --by-user rollup
/// and the fleet variants. `None` when the metric can't measure the
/// process (no io counters off Linux, foreign-user fd counts) — it drops
/// out rather than ranking as zero.
pub fn top_value(
    pr: &Process,
    metric: crate::cli::TopMetric,
    fds: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
    rates: Option<&crate::history::History>,
    conns: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
    now: i64,
) -> Option<f64> {
    match metric {
        crate::cli::TopMetric::Cpu => pr.cpu,
        // KB in the table, bytes on the board — the cell renders through
        // fmt_bytes, so the value arrives pre-scaled (a KB value fed
        // straight in used to read 1024× small)
        crate::cli::TopMetric::Mem => pr.mem_kb.map(|kb| kb as f64 * 1024.0),
        crate::cli::TopMetric::Fd => fds.and_then(|m| m.get(&pr.pid)).map(|&n| n as f64),
        crate::cli::TopMetric::Io => {
            let r = pr.io_read_bytes.unwrap_or(0);
            let w = pr.io_write_bytes.unwrap_or(0);
            (pr.io_read_bytes.is_some() || pr.io_write_bytes.is_some()).then_some((r + w) as f64)
        }
        crate::cli::TopMetric::IoRate => rates
            .and_then(|h| h.io_rate_of(pr.pid))
            .map(|(r, w)| r + w),
        // age in seconds — desc order puts the oldest first
        crate::cli::TopMetric::Age => pr.started.map(|t| (now.saturating_sub(t)) as f64),
        crate::cli::TopMetric::Gpu => pr.gpu_sm_pct.map(|v| v as f64),
        crate::cli::TopMetric::Threads => pr.threads.map(|n| n as f64),
        crate::cli::TopMetric::Conn => conns.and_then(|m| m.get(&pr.pid)).map(|&n| n as f64),
        crate::cli::TopMetric::Net => rates.and_then(|h| h.net_rate_of(pr.pid)),
        crate::cli::TopMetric::GpuMem => pr.gpu_mem_mb.map(|mb| mb as f64),
        crate::cli::TopMetric::Swap => pr.swap_kb.map(|kb| kb as f64 * 1024.0),
    }
}

pub fn render_top(
    procs: &[Process],
    metric: crate::cli::TopMetric,
    count: usize,
    fds: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
    rates: Option<&crate::history::History>,
    conns: Option<&std::collections::HashMap<crate::model::Pid, u64>>,
    p: &Painter,
) -> String {
    let now = crate::util::now_unix();
    let mut ranked: Vec<(f64, &Process)> = procs
        .iter()
        .filter_map(|pr| top_value(pr, metric, fds, rates, conns, now).map(|v| (v, pr)))
        .collect();
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            // cross-host ties read host-then-pid, not hash order
            .then_with(|| a.1.host.cmp(&b.1.host))
            .then_with(|| a.1.pid.cmp(&b.1.pid))
    });
    ranked.truncate(count);

    // a fleet board (--remote over several peers) opens with a HOST
    // column — the same process on two machines is two rows and needs
    // saying which machine owns each
    let fleet = procs.iter().any(|pr| pr.host.is_some());
    // age ranking already shows the age — swap the trailing AGE column for
    // the process state so the table doesn't repeat itself
    let age_col = if metric == crate::cli::TopMetric::Age { "STATE" } else { "AGE" };
    let mut header: Vec<String> = Vec::new();
    if fleet {
        header.push("HOST".into());
    }
    header.extend([
        "PID".into(),
        "USER".into(),
        metric.header().into(),
        age_col.into(),
        "COMMAND".into(),
    ]);
    let mut rows: Vec<Vec<String>> = vec![header];
    for (v, pr) in &ranked {
        let val = match metric {
            crate::cli::TopMetric::Cpu => format!("{v:.1}"),
            crate::cli::TopMetric::Mem => crate::util::fmt_bytes(*v as u64),
            crate::cli::TopMetric::Fd => format!("{}", *v as u64),
            crate::cli::TopMetric::Io => crate::util::fmt_bytes(*v as u64),
            crate::cli::TopMetric::IoRate | crate::cli::TopMetric::Net => {
                format!("{}/s", crate::util::fmt_bytes(*v as u64))
            }
            crate::cli::TopMetric::Age => fmt_age(*v as i64),
            crate::cli::TopMetric::Gpu => format!("{v:.1}"),
            crate::cli::TopMetric::Threads | crate::cli::TopMetric::Conn => {
                format!("{}", *v as u64)
            }
            crate::cli::TopMetric::GpuMem => {
                format!("{}M", *v as u64)
            }
            crate::cli::TopMetric::Swap => {
                crate::util::fmt_bytes(*v as u64)
            }
        };
        let extra = if metric == crate::cli::TopMetric::Age {
            pr.state.clone().unwrap_or_else(|| "-".into())
        } else {
            pr.started.map(|t| fmt_age(now - t)).unwrap_or_else(|| "-".into())
        };
        let mut row: Vec<String> = Vec::new();
        if fleet {
            row.push(pr.host.clone().unwrap_or_else(|| "-".into()));
        }
        row.extend([
            pr.pid.to_string(),
            pr.user.clone().unwrap_or_else(|| "-".into()),
            val,
            extra,
            pr.command_line(),
        ]);
        rows.push(row);
    }
    // per-column widths; everything except USER (left-aligned) and the
    // trailing COMMAND (unpadded) runs right-aligned
    let ncols = rows[0].len();
    let w: Vec<usize> = (0..ncols)
        .map(|c| {
            rows.iter()
                .map(|r| r[c].chars().count())
                .max()
                .unwrap_or(3)
        })
        .collect();
    let mut out = String::new();
    let emit = |out: &mut String, r: &[String], head: bool| {
        for (c, cell) in r.iter().enumerate() {
            let shown = if head { p.bold(cell) } else { cell.clone() };
            let last = c + 1 == r.len();
            let width = w[c];
            if last {
                out.push_str(&shown);
                out.push('\n');
            } else if c == if fleet { 2 } else { 1 } {
                out.push_str(&format!("{shown:<width$}  "));
            } else {
                out.push_str(&format!("{shown:>width$}  "));
            }
        }
    };
    emit(&mut out, &rows[0], true);
    for r in rows.iter().skip(1) {
        emit(&mut out, r, false);
    }
    if ranked.is_empty() {
        let why = match metric {
            crate::cli::TopMetric::Fd => "no fd counts available on this platform".to_string(),
            crate::cli::TopMetric::Io | crate::cli::TopMetric::IoRate => {
                "no per-process I/O counters (a Linux /proc feature)".to_string()
            }
            crate::cli::TopMetric::Age => "no processes carry a start time".to_string(),
            crate::cli::TopMetric::Conn => "no connection table on this platform".to_string(),
            crate::cli::TopMetric::Net => "no per-socket byte counters (needs ss(8) on PATH, Linux)".to_string(),
            _ => "no processes report this metric".to_string(),
        };
        let _ = writeln!(out, "({why})");
    }
    out
}

/// One `--sys` frame: the machine's own numbers, gathered by the caller
/// (platform system_stats + mount_usage + a pair of net_counters sweeps
/// for rates). `nics` carries per-interface rates in MB/s — empty until
/// the second sweep arms the deltas.
pub struct SysFrame {
    pub stats: crate::platform::SystemStats,
    pub mounts: Vec<crate::platform::MountUsage>,
    /// (name, rx MB/s, tx MB/s), busiest first — the text view shows the
    /// top 8, the flat formats total them
    pub nics: Vec<(String, f64, f64)>,
    pub procs: usize,
    /// The state waterlines the machine sentinels watch, at rest — shown
    /// only when nonzero (zero dead width). Failed units ride as names;
    /// None/empty where there's no systemd to ask.
    pub zombies: usize,
    pub dstates: usize,
    pub failed_units: Vec<String>,
    /// Top service cgroup readings: (unit, memory bytes, cpu usage_usec,
    /// io read+write bytes, connection count), biggest by memory first —
    /// the "which unit is eating the box" line at its full four
    /// dimensions, matching the Services tab. Shown only when nonempty
    /// (zero dead width). Local frames carry the live sweep; fleet
    /// frames join the snapshot's rows (older servers carry zeros where
    /// their fields predate the reading).
    pub service_mems: Vec<(String, u64, u64, u64, u64)>,
    /// Open-but-deleted files (the df-full-du-disagrees answer) — the
    /// line shows only when the total is nonzero. Fleet frames carry the
    /// snapshot's top holders + total; local frames carry the walk.
    pub deleted_files: Vec<crate::platform::DeletedFile>,
    pub deleted_total_mb: u64,
}

impl SysFrame {
    /// Busiest mount's (used%, target) — the flat formats carry one disk
    /// cell, the watchdog detail names the fullest mount.
    fn worst_mount(&self) -> Option<(f64, &str)> {
        self.mounts
            .iter()
            .filter(|m| m.total_mb > 0)
            .map(|m| (m.used_mb as f64 / m.total_mb as f64 * 100.0, m.target.as_str()))
            .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
    }

    fn net_rx_total(&self) -> f64 {
        self.nics.iter().map(|(_, r, _)| r).sum()
    }

    fn net_tx_total(&self) -> f64 {
        self.nics.iter().map(|(_, _, t)| t).sum()
    }
}

/// `--sys`: the machine dashboard as text — cpu (with the per-core grid),
/// memory/swap, load, the fullest mounts, NIC rates, temperature and PSI.
/// Sections the platform can't measure just don't appear.
pub fn render_sys(frame: &SysFrame, p: &Painter) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "witr-rs sys · {}",
        fmt_time(crate::util::now_unix())
    );

    // cpu + per-core grid (the y page draws a box per core; a flat row of
    // percentages keeps the CLI twin one line)
    let mut cpu = String::new();
    match frame.stats.cpu_percent {
        Some(c) => {
            let styled = if c >= 90.0 {
                p.red(&format!("{c:.1}%"))
            } else {
                format!("{c:.1}%")
            };
            cpu.push_str(&styled);
        }
        None => cpu.push('-'),
    }
    if !frame.stats.cores.is_empty() {
        let grid = frame
            .stats
            .cores
            .iter()
            .map(|c| {
                if *c >= 90.0 {
                    p.red(&format!("{c:.0}"))
                } else {
                    format!("{c:.0}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let _ = write!(cpu, "   cores: {grid}");
    }
    let _ = writeln!(out, "cpu   {cpu}");

    // memory + swap
    let mem_cell = |used: Option<u64>, total: Option<u64>| match (used, total) {
        (Some(u), Some(t)) if t > 0 => {
            let pct = u as f64 / t as f64 * 100.0;
            let txt = format!(
                "{}/{} ({pct:.0}%)",
                crate::util::fmt_bytes(u * 1024 * 1024),
                crate::util::fmt_bytes(t * 1024 * 1024)
            );
            if pct >= 90.0 {
                p.red(&txt)
            } else if pct >= 70.0 {
                p.yellow(&txt)
            } else {
                txt
            }
        }
        (Some(u), _) => crate::util::fmt_bytes(u * 1024 * 1024),
        _ => "-".to_string(),
    };
    let mut mem = format!("mem   {}", mem_cell(frame.stats.mem_used_mb, frame.stats.mem_total_mb));
    if frame.stats.swap_total_mb.is_some_and(|t| t > 0) {
        let _ = write!(mem, "   swap {}", mem_cell(frame.stats.swap_used_mb, frame.stats.swap_total_mb));
    }
    let _ = writeln!(out, "{mem}");

    // load + process count, with the state waterlines when any is nonzero
    // (zero dead width — quiet machines look exactly like before)
    let loads = match (frame.stats.load1, frame.stats.load5, frame.stats.load15) {
        (Some(a), Some(b), Some(c)) => format!("{a:.2} {b:.2} {c:.2}"),
        _ => "-".to_string(),
    };
    let mut suffix = String::new();
    if frame.zombies > 0 {
        suffix.push_str(&format!(
            " · {} zombie{}",
            frame.zombies,
            if frame.zombies == 1 { "" } else { "s" }
        ));
    }
    if frame.dstates > 0 {
        suffix.push_str(&format!(" · {} stuck in D", frame.dstates));
    }
    if suffix.is_empty() {
        let _ = writeln!(out, "load  {}   procs {}", loads, frame.procs);
    } else {
        let _ = writeln!(
            out,
            "load  {}   procs {}{}",
            loads,
            frame.procs,
            p.yellow(&suffix)
        );
    }
    // deleted-but-held files — the df-full-du-disagrees answer; yellow
    // while it's small, red once it's a gigabyte class problem
    if frame.deleted_total_mb > 0 {
        let total = crate::util::fmt_bytes(frame.deleted_total_mb * 1024 * 1024);
        let named: Vec<String> = frame
            .deleted_files
            .iter()
            .take(2)
            .map(|d| format!("{} (pid {})", d.path, d.pid))
            .collect();
        let line = format!(
            "deleted {} file(s) holding {total} — {}{}",
            frame.deleted_files.len(),
            named.join(", "),
            if frame.deleted_files.len() > named.len() { "…" } else { "" }
        );
        let styled = if frame.deleted_total_mb >= 1024 {
            p.red(&line)
        } else {
            p.yellow(&line)
        };
        let _ = writeln!(out, "{}", styled);
    }
    // failed systemd units — the sentinel's raw list, red while pending
    if !frame.failed_units.is_empty() {
        let named: Vec<String> = frame.failed_units.iter().take(3).cloned().collect();
        let _ = writeln!(
            out,
            "{}",
            p.red(&format!(
                "failed {}{}",
                named.join(", "),
                if frame.failed_units.len() > named.len() { "…" } else { "" }
            ))
        );
    }

    // service cgroup memory — the "which unit is eating the box" line,
    // biggest few first; dim because informative, not alarming
    if !frame.service_mems.is_empty() {
        // mem / cpu-time / io-moved, one compact reading per unit — the
        // trio the Services tab and the sentinels judge
        let named: Vec<String> = frame
            .service_mems
            .iter()
            .take(3)
            .map(|(u, b, us, io, conns)| {
                let trio = format!(
                    "{u} {} · {} · {}",
                    crate::util::fmt_bytes(*b),
                    crate::util::fmt_age((*us / 1_000_000) as i64),
                    crate::util::fmt_bytes(*io)
                );
                // conns only when holding some — zero dead width per unit
                if *conns > 0 {
                    format!("{trio} · {conns}c")
                } else {
                    trio
                }
            })
            .collect();
        let more = frame.service_mems.len() - named.len();
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!(
                "services {}{}",
                named.join(", "),
                if more > 0 { format!(" +{more}") } else { String::new() }
            ))
        );
    }

    // disks: the fullest six, red past 90% like the y page
    if !frame.mounts.is_empty() {
        let mut ms: Vec<&crate::platform::MountUsage> = frame.mounts.iter().collect();
        ms.sort_by(|a, b| {
            let pa = a.total_mb.max(1) as f64;
            let pb = b.total_mb.max(1) as f64;
            (b.used_mb as f64 / pb)
                .partial_cmp(&(a.used_mb as f64 / pa))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let cells: Vec<String> = ms
            .iter()
            .take(6)
            .map(|m| {
                let pct = m.used_mb as f64 / m.total_mb.max(1) as f64 * 100.0;
                // inode share rides the same cell only when it's also
                // running hot — the flood-of-tiny-files signature df
                // percent can't show
                let inodes = match (m.inodes_used, m.inodes_total) {
                    (Some(u), Some(t)) if t > 0 && u * 100 / t >= 80 => {
                        format!(" inodes {}", u * 100 / t)
                    }
                    _ => String::new(),
                };
                let txt = format!(
                    "{} {}/{} {:.0}%{inodes}",
                    m.target,
                    crate::util::fmt_bytes(m.used_mb * 1024 * 1024),
                    crate::util::fmt_bytes(m.total_mb * 1024 * 1024),
                    pct
                );
                if pct >= 90.0 {
                    p.red(&txt)
                } else if pct >= 70.0 {
                    p.yellow(&txt)
                } else {
                    txt
                }
            })
            .collect();
        let _ = writeln!(out, "disk  {}", cells.join("  "));
    }

    // per-device IO: busy% (the iostat %util twin) + queue depth + IOPS —
    // which disk is the bottleneck, right next to which disk is nearly
    // full; red past 80% busy
    if !frame.stats.disks.is_empty() {
        let mut ds: Vec<&crate::platform::DiskIoSample> = frame.stats.disks.iter().collect();
        ds.sort_by(|a, b| {
            b.busy_pct
                .partial_cmp(&a.busy_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let cells: Vec<String> = ds
            .iter()
            .take(6)
            .map(|d| {
                let iops = match (d.read_iops, d.write_iops) {
                    (Some(r), Some(w)) => format!(" {r:.0}r/{w:.0}w"),
                    _ => String::new(),
                };
                let q = if d.in_flight > 0 {
                    format!(" q{}", d.in_flight)
                } else {
                    String::new()
                };
                let txt = match d.busy_pct {
                    Some(b) => format!("{} {:.0}%{q}{iops}", d.device, b),
                    None => format!("{} q{}{iops}", d.device, d.in_flight),
                };
                match d.busy_pct {
                    Some(b) if b >= 80.0 => p.red(&txt),
                    Some(b) if b >= 50.0 => p.yellow(&txt),
                    _ => txt,
                }
            })
            .collect();
        let _ = writeln!(out, "io    {}", cells.join("  "));
    }

    // network: the busiest eight interfaces by rx+tx
    if !frame.nics.is_empty() {
        let cells: Vec<String> = frame
            .nics
            .iter()
            .take(8)
            .map(|(name, rx, tx)| format!("{name} ↓{} ↑{}", crate::util::fmt_rate(*rx * 1024.0 * 1024.0), crate::util::fmt_rate(*tx * 1024.0 * 1024.0)))
            .collect();
        let _ = writeln!(out, "net   {}", cells.join("  "));
    }

    // temperature + PSI, where the kernel reports them
    if let Some((label, c)) = &frame.stats.temp {
        let txt = format!("{label} {c:.0}°C");
        let styled = if *c >= 80.0 {
            p.red(&txt)
        } else if *c >= 65.0 {
            p.yellow(&txt)
        } else {
            txt
        };
        let _ = writeln!(out, "temp  {styled}");
    }
    // whole-GPU row: busiest memory share first, util + capacity beside —
    // absent without NVIDIA hardware (zero dead width)
    if !frame.stats.gpus.is_empty() {
        let mut gs: Vec<&crate::gpu::GpuSample> = frame.stats.gpus.iter().collect();
        gs.sort_by(|a, b| {
            let sa = a.mem_used_mb * 100 / a.mem_total_mb.max(1);
            let sb = b.mem_used_mb * 100 / b.mem_total_mb.max(1);
            sb.cmp(&sa)
        });
        let cells: Vec<String> = gs
            .iter()
            .take(4)
            .map(|g| {
                let pct = g.mem_used_mb * 100 / g.mem_total_mb.max(1);
                let util = g
                    .util_pct
                    .map(|u| format!(" {u:.0}% util"))
                    .unwrap_or_default();
                let txt = format!(
                    "gpu {} ({}) {} · {}/{} MB ({pct}%){util}",
                    g.id, g.name, g.temp_c.map(|c| format!("{c:.0}°C")).unwrap_or_default(), g.mem_used_mb, g.mem_total_mb
                );
                if pct >= 90 {
                    p.red(&txt)
                } else if pct >= 75 {
                    p.yellow(&txt)
                } else {
                    txt
                }
            })
            .collect();
        let _ = writeln!(out, "gpu   {}", cells.join("  "));
    }
    if let Some(psi) = &frame.stats.psi {
        let line = psi.line();
        let worst = psi.worst_full();
        let styled = if worst >= 10.0 {
            p.red(&line)
        } else {
            line
        };
        let _ = writeln!(out, "psi   {styled}");
    }
    out
}

/// `--sys --csv`: the whole frame as one flat row (empty cell = the
/// platform doesn't report it; disk/net ride their busiest/total summaries).
/// The `--sys --json` envelope's value: one machine's flat snapshot as a
/// JSON object. `host` names the machine on the fleet form (`--remote ×
/// --sys` — one entry per peer); local runs omit the key entirely so the
/// existing shape stays byte-compatible.
pub fn sys_json(frame: &SysFrame, host: Option<&str>) -> serde_json::Value {
    let s = &frame.stats;
    let mut doc = serde_json::json!({
        "cpu_pct": s.cpu_percent,
        "cores": s.cores,
        "mem_used_mb": s.mem_used_mb,
        "mem_avail_mb": s.mem_avail_mb,
        "mem_total_mb": s.mem_total_mb,
        "swap_used_mb": s.swap_used_mb,
        "swap_total_mb": s.swap_total_mb,
        "load1": s.load1,
        "load5": s.load5,
        "load15": s.load15,
        "procs": frame.procs,
        "mounts": frame.mounts.iter().map(|m| serde_json::json!({
            "target": m.target, "used_mb": m.used_mb, "total_mb": m.total_mb,
        })).collect::<Vec<_>>(),
        "nics": frame.nics.iter().map(|(n, r, t)| serde_json::json!({
            "name": n, "rx_mbps": r, "tx_mbps": t,
        })).collect::<Vec<_>>(),
        "temp": s.temp.as_ref().map(|(l, c)| serde_json::json!({
            "sensor": l, "celsius": c,
        })),
        "psi": s.psi.as_ref().map(|p| serde_json::json!({
            "cpu_some": p.cpu_some, "cpu_full": p.cpu_full,
            "mem_some": p.mem_some, "mem_full": p.mem_full,
            "io_some": p.io_some, "io_full": p.io_full,
        })),
    });
    if let Some(h) = host {
        doc["host"] = serde_json::json!(h);
    }
    doc
}

pub fn render_sys_csv(frame: &SysFrame) -> String {
    let cells = sys_flat_cells(frame);
    let mut out = String::new();
    // csv headers run lowercase snake (render_csv's convention); the same
    // cells render UPPERCASE in the markdown twin
    let _ = writeln!(
        out,
        "{}",
        cells
            .iter()
            .map(|(h, _)| h.to_lowercase())
            .collect::<Vec<_>>()
            .join(",")
    );
    let _ = writeln!(out, "{}", cells.iter().map(|(_, v)| csv_field(v)).collect::<Vec<_>>().join(","));
    out
}

/// `--sys --markdown`: the same flat row pasted into docs.
pub fn render_sys_markdown(frame: &SysFrame) -> String {
    let cells = sys_flat_cells(frame);
    let mut out = String::from("| ");
    out.push_str(&cells.iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>().join(" | "));
    out.push_str(" |\n|");
    out.push_str(&"|".repeat(cells.len() + 1));
    out.push_str("\n| ");
    out.push_str(&cells.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(" | "));
    out.push_str(" |\n");
    out
}

/// The flat `--sys` row as (header, value) pairs, shared by --csv and
/// --markdown. Empty value = the platform doesn't report that number.
fn sys_flat_cells(frame: &SysFrame) -> Vec<(String, String)> {
    let s = &frame.stats;
    let f = |v: Option<f64>, prec: usize| v.map(|v| format!("{v:.prec$}")).unwrap_or_default();
    let i = |v: Option<u64>| v.map(|v| v.to_string()).unwrap_or_default();
    let worst = frame.worst_mount();
    let cells: Vec<(String, String)> = vec![
        ("CPU_PCT".into(), f(s.cpu_percent, 1)),
        ("MEM_USED_MB".into(), i(s.mem_used_mb)),
        ("MEM_AVAIL_MB".into(), i(s.mem_avail_mb)),
        ("MEM_TOTAL_MB".into(), i(s.mem_total_mb)),
        ("SWAP_USED_MB".into(), i(s.swap_used_mb)),
        ("SWAP_TOTAL_MB".into(), i(s.swap_total_mb)),
        ("LOAD1".into(), f(s.load1, 2)),
        ("LOAD5".into(), f(s.load5, 2)),
        ("LOAD15".into(), f(s.load15, 2)),
        ("PROCS".into(), frame.procs.to_string()),
        (
            "DISK_USED_PCT".into(),
            worst.map(|(p, _)| format!("{p:.1}")).unwrap_or_default(),
        ),
        (
            "DISK_BUSY_PCT".into(),
            frame
                .stats
                .disks
                .iter()
                .filter_map(|d| d.busy_pct)
                .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
                .map(|b| format!("{b:.1}"))
                .unwrap_or_default(),
        ),
        (
            "DISK_MOUNT".into(),
            worst.map(|(_, t)| t.to_string()).unwrap_or_default(),
        ),
        (
            "ZOMBIES".into(),
            if frame.zombies > 0 { frame.zombies.to_string() } else { String::new() },
        ),
        (
            "DSTATE".into(),
            if frame.dstates > 0 { frame.dstates.to_string() } else { String::new() },
        ),
        (
            "FAILED_UNITS".into(),
            frame.failed_units.len().to_string(),
        ),
        (
            "SERVICE_TOP_UNIT".into(),
            frame
                .service_mems
                .first()
                .map(|(u, _, _, _, _)| u.clone())
                .unwrap_or_default(),
        ),
        (
            "SERVICE_TOP_MEM_MB".into(),
            frame
                .service_mems
                .first()
                .map(|(_, b, _, _, _)| (b / 1024 / 1024).to_string())
                .unwrap_or_default(),
        ),
        ("NET_RX_MBPS".into(), f(Some(frame.net_rx_total()), 2)),
        ("NET_TX_MBPS".into(), f(Some(frame.net_tx_total()), 2)),
        (
            "TEMP_C".into(),
            s.temp
                .as_ref()
                .map(|(_, c)| format!("{c:.1}"))
                .unwrap_or_default(),
        ),
        (
            "TEMP_SENSOR".into(),
            s.temp.as_ref().map(|(l, _)| l.clone()).unwrap_or_default(),
        ),
        (
            "PSI_WORST_FULL_PCT".into(),
            s.psi
                .as_ref()
                .map(|p| format!("{:.1}", p.worst_full()))
                .unwrap_or_default(),
        ),
    ];
    cells
}


/// One Grafana panel: a timeseries box on the 24-column grid with plain
/// PromQL targets (legend, expr). The datasource rides the `${datasource}`
/// template variable so the dashboard works against any Prometheus input.
#[allow(clippy::too_many_arguments)] // one knob per dashboard field
fn grafana_panel(
    id: u32,
    title: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    unit: &str,
    max: Option<f64>,
    targets: &[(&str, &str)],
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "type": "timeseries",
        "title": title,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "datasource": {"type": "prometheus", "uid": "${datasource}"},
        "targets": targets.iter().enumerate().map(|(i, (legend, expr))| serde_json::json!({
            "refId": char::from(b'A' + i as u8).to_string(),
            "expr": expr,
            "legendFormat": legend,
        })).collect::<Vec<_>>(),
        "fieldConfig": {
            "defaults": {
                "unit": unit,
                "custom": max.map(|m| serde_json::json!({"max": m})).unwrap_or(serde_json::json!({})),
            },
            "overrides": [],
        },
        "options": {
            "legend": {"displayMode": "list", "placement": "bottom", "showLegend": true},
            "tooltip": {"mode": "multi", "sort": "desc"},
        },
    })
}

/// `--export-grafana FILE`: a ready-made Grafana dashboard over the
/// /metrics vocabulary — machine gauges, the sentinel data (PSI, retrans
/// rate, NIC drops, swap), container pressure counters and the top
/// process boards, laid out on one screen. Building the panels is the
/// only toil left after the exporter; this writes it as JSON for
/// Grafana's Import (pick the Prometheus datasource on the way in).
pub fn grafana_dashboard() -> serde_json::Value {
    let mut panels = Vec::new();
    let mut id = 1u32;
    let mut add = |title: &str, x: i32, y: i32, w: i32, h: i32, unit: &str, max: Option<f64>, targets: &[(&str, &str)]| {
        let p = grafana_panel(id, title, x, y, w, h, unit, max, targets);
        id += 1;
        panels.push(p);
    };

    add("CPU", 0, 0, 12, 8, "percent", Some(100.0), &[(
        "total",
        "witr_machine_cpu_percent",
    )]);
    add(
        "Memory",
        12, 0, 12, 8,
        "percent",
        Some(100.0),
        &[
            ("used", "witr_machine_mem_used_bytes / witr_machine_mem_total_bytes * 100"),
            ("available", "witr_machine_mem_available_bytes / witr_machine_mem_total_bytes * 100"),
        ],
    );
    add(
        "Swap",
        0, 8, 8, 7,
        "percent",
        Some(100.0),
        &[(
            "used",
            "witr_machine_swap_used_bytes / witr_machine_swap_total_bytes * 100",
        )],
    );
    add("Load (1m)", 8, 8, 8, 7, "short", None, &[("load1", "witr_machine_load1")]);
    add(
        "Process count",
        16, 8, 8, 7,
        "short",
        None,
        &[("processes", "witr_process_count")],
    );
    add(
        "PSI stalls",
        0, 15, 12, 8,
        "percent",
        Some(100.0),
        &[
            ("cpu some", "witr_machine_psi_stall_percent{resource=\"cpu\",kind=\"some\"}"),
            ("mem some", "witr_machine_psi_stall_percent{resource=\"mem\",kind=\"some\"}"),
            ("mem full", "witr_machine_psi_stall_percent{resource=\"mem\",kind=\"full\"}"),
            ("io some", "witr_machine_psi_stall_percent{resource=\"io\",kind=\"some\"}"),
            ("io full", "witr_machine_psi_stall_percent{resource=\"io\",kind=\"full\"}"),
        ],
    );
    add(
        "Network",
        12, 15, 12, 8,
        "Bps",
        None,
        &[
            ("rx {{nic}}", "rate(witr_machine_net_rx_bytes_total[5m])"),
            ("tx {{nic}}", "rate(witr_machine_net_tx_bytes_total[5m])"),
        ],
    );
    add(
        "TCP retransmits",
        0, 23, 8, 7,
        "ops",
        None,
        &[("retrans/s", "rate(witr_machine_tcp_retransmissions_total[5m])")],
    );
    add(
        "NIC drops",
        8, 23, 8, 7,
        "ops",
        None,
        &[(
            "{{nic}} {{direction}}",
            "rate(witr_machine_nic_drop_total[5m]) > 0",
        )],
    );
    add(
        "Container CPU",
        0, 30, 12, 8,
        "percent",
        Some(100.0),
        &[("{{name}}", "witr_container_cpu_percent")],
    );
    add(
        "Container memory",
        12, 30, 12, 8,
        "percent",
        Some(100.0),
        &[(
            "{{name}}",
            "witr_container_mem_used_bytes / witr_container_mem_total_bytes * 100",
        )],
    );
    add(
        "Container throttle",
        0, 38, 8, 7,
        "percent",
        None,
        &[("{{name}}", "rate(witr_container_throttled_seconds_total[5m]) * 100")],
    );
    add(
        "Container OOM kills",
        8, 38, 8, 7,
        "short",
        None,
        &[("{{name}}", "increase(witr_container_oom_kills_total[5m])")],
    );
    add(
        "Container I/O",
        16, 38, 8, 7,
        "Bps",
        None,
        &[
            ("{{name}} read", "rate(witr_container_io_read_bytes_total[5m])"),
            ("{{name}} write", "rate(witr_container_io_write_bytes_total[5m])"),
        ],
    );
    add(
        "Top CPU processes",
        0, 45, 12, 8,
        "percent",
        Some(100.0),
        &[("{{name}} (pid {{pid}})", "topk(5, witr_process_cpu_percent)")],
    );
    add(
        "Top RSS processes",
        12, 45, 12, 8,
        "bytes",
        None,
        &[("{{name}} (pid {{pid}})", "topk(5, witr_process_rss_bytes)")],
    );
    add(
        "Disk IO busy",
        0, 53, 12, 8,
        "percent",
        Some(100.0),
        &[("{{device}}", "witr_machine_disk_busy_percent")],
    );
    add(
        "Disk IOPS",
        12, 53, 12, 8,
        "iops",
        None,
        &[
            ("{{device}} read", "witr_machine_disk_iops{direction=\"read\"}"),
            ("{{device}} write", "witr_machine_disk_iops{direction=\"write\"}"),
        ],
    );
    add(
        "Filesystem usage",
        0, 61, 16, 8,
        "percent",
        Some(100.0),
        &[
            ("{{mount}} space", "witr_machine_fs_used_percent"),
            ("{{mount}} inodes", "witr_machine_fs_inode_used_percent"),
        ],
    );
    add(
        "Temperature",
        16, 61, 8, 8,
        "celsius",
        None,
        &[("{{sensor}}", "witr_machine_temp_celsius")],
    );
    add(
        "GPU",
        0, 77, 12, 8,
        "percent",
        Some(100.0),
        &[
            ("gpu {{gpu}} util", "witr_machine_gpu_utilization_percent"),
            (
                "gpu {{gpu}} mem",
                "witr_machine_gpu_memory_used_bytes / witr_machine_gpu_memory_total_bytes * 100",
            ),
        ],
    );
    add(
        "Predicted hours to full / exhausted",
        0, 69, 24, 8,
        "none",
        None,
        &[
            ("{{mount}}", "witr_machine_disk_eta_hours"),
            ("MemAvailable", "witr_machine_mem_eta_hours"),
        ],
    );
    add(
        "Service memory (top 5 units)",
        0, 85, 24, 8,
        "bytes",
        None,
        &[("{{unit}}", "topk(5, witr_service_memory_bytes)")],
    );
    add(
        "Service CPU (top 5 units)",
        0, 93, 24, 8,
        "percent",
        Some(100.0),
        &[("{{unit}}", "topk(5, rate(witr_service_cpu_time_seconds_total[5m]) * 100)")],
    );
    add(
        "Service disk I/O (top 5 units)",
        0, 101, 24, 8,
        "Bps",
        None,
        &[
            ("{{unit}} read", "topk(5, rate(witr_service_io_bytes_total{direction=\"read\"}[5m]))"),
            ("{{unit}} write", "topk(5, rate(witr_service_io_bytes_total{direction=\"write\"}[5m]))"),
        ],
    );

    serde_json::json!({
        "id": null,
        "uid": "witr-rs-overview",
        "title": "witr-rs overview",
        "tags": ["witr-rs"],
        "timezone": "browser",
        "schemaVersion": 39,
        "version": 1,
        "refresh": "30s",
        "time": {"from": "now-6h", "to": "now"},
        "templating": {
            "list": [{
                "name": "datasource",
                "label": "Prometheus",
                "type": "datasource",
                "query": "prometheus",
                "current": {},
                "hide": 0,
            }]
        },
        "panels": panels,
    })
}

/// `--export-alert-rules FILE`: the --export-grafana sibling. The machine
/// sentinels as Prometheus alerting rules — every threshold the built-in
/// --alert-* flags watch has a PromQL counterpart over /metrics, so the
/// rules file drops into Alertmanager's side of the stack and both halves
/// of the setup are one command each. Thresholds are round defaults (the
/// flag defaults, roughly); operators tune them per deployment like any
/// rules file.
pub fn alert_rules_yaml() -> String {
    // (alert, expr, for, severity, summary, description)
    let rules: Vec<(&str, &str, &str, &str, &str, &str)> = vec![
        (
            "WitrMachineCpuHigh",
            "witr_machine_cpu_percent > 90",
            "5m",
            "warning",
            "Machine CPU above 90% for 5 minutes",
            "Total CPU busy across all cores has been over 90% for 5m ({{ $value | humanize }}%).",
        ),
        (
            "WitrMachineLoadHigh",
            "witr_machine_load1 > 4",
            "5m",
            "warning",
            "1-minute load average above 4 for 5 minutes",
            "The run queue is deep: load1 {{ $value | humanize }} over 4 for 5m.",
        ),
        (
            "WitrMachineMemoryHigh",
            "witr_machine_mem_used_bytes / witr_machine_mem_total_bytes * 100 > 90",
            "5m",
            "warning",
            "Machine memory above 90% for 5 minutes",
            "RAM use {{ $value | humanize }}% — over 90% for 5m.",
        ),
        (
            "WitrMachineMemoryLow",
            "witr_machine_mem_available_bytes < 536870912",
            "2m",
            "critical",
            "Reclaimable memory below 512 MB",
            "MemAvailable {{ $value | humanize }}B — the last sentinel before the OOM killer; percentage thresholds lie on big-RAM machines, this one doesn't.",
        ),
        (
            "WitrSwapHigh",
            "(witr_machine_swap_used_bytes / witr_machine_swap_total_bytes * 100 > 80) and (witr_machine_swap_total_bytes > 0)",
            "5m",
            "warning",
            "Swap above 80% used",
            "Memory pressure is spilling onto disk: swap {{ $value | humanize }}% full.",
        ),
        (
            "WitrPsiStallHigh",
            "max(witr_machine_psi_stall_percent{kind=\"full\"}) by (resource) > 20",
            "5m",
            "warning",
            "PSI full stall above 20%",
            "Tasks are stalled on {{ $labels.resource }} ({{ $value | humanize }}% of the window) — when the machine is this stuck, load average lags but PSI is already shouting.",
        ),
        (
            "WitrTcpRetransHigh",
            "rate(witr_machine_tcp_retransmissions_total[5m]) > 100",
            "5m",
            "warning",
            "TCP retransmit rate above 100 segments/s",
            "The top cause of \"the network got slow\", invisible to load and PSI: {{ $value | humanize }} segments/s retransmitted.",
        ),
        (
            "WitrNicDropsHigh",
            "rate(witr_machine_nic_drop_total[5m]) > 50",
            "5m",
            "warning",
            "NIC drop/error rate above 50 packets/s",
            "Packets are falling off {{ $labels.nic }} ({{ $labels.direction }}) at {{ $value | humanize }}/s — throughput can look fine while packets never arrive.",
        ),
        (
            "WitrProcessCountHigh",
            "witr_process_count > 1000",
            "5m",
            "warning",
            "Visible process count above 1000",
            "{{ $value | humanize }} processes — a sentinel for table explosions (fork bombs, runaway task spawners).",
        ),
        (
            "WitrContainerThrottling",
            "rate(witr_container_throttled_seconds_total[5m]) * 100 > 25",
            "10m",
            "warning",
            "Container throttled over 25% of the time",
            "{{ $labels.name }} is CFS-throttled {{ $value | humanize }}% of the time — the \"container is slow but the host looks idle\" signature.",
        ),
        (
            "WitrContainerOomKills",
            "increase(witr_container_oom_kills_total[10m]) > 0",
            "0m",
            "critical",
            "Kernel OOM killed inside a container",
            "{{ $labels.name }}: {{ $value | humanize }} OOM kill(s) in 10m — a restart policy can hide the exit code, the cgroup counter can't.",
        ),
        (
            "WitrProcessRestarted",
            "changes(witr_process_start_time_seconds[10m]) > 0",
            "0m",
            "warning",
            "Process restarted under a new pid",
            "{{ $labels.name }} (was pid {{ $labels.pid }}) started fresh within the last 10m — the standard Prometheus restart signal.",
        ),
        (
            "WitrDiskBusyHigh",
            "witr_machine_disk_busy_percent > 90",
            "5m",
            "warning",
            "Disk IO busy above 90%",
            "{{ $labels.device }} has been busy (iostat %util) {{ $value | humanize }}% of the time for 5m — the bottleneck disk; space sentinels won't catch this.",
        ),
        (
            "WitrTemperatureHigh",
            "witr_machine_temp_celsius > 80",
            "5m",
            "warning",
            "Temperature above 80°C",
            "The hottest sensor ({{ $labels.sensor }}) reads {{ $value | humanize }}°C.",
        ),
        (
            "WitrFilesystemAlmostFull",
            "witr_machine_fs_used_percent > 90",
            "10m",
            "warning",
            "Filesystem above 90% used",
            "{{ $labels.mount }} has been over 90% used for 10m — the --alert-disk sentinel's own rule.",
        ),
        (
            "WitrZombiesHigh",
            "witr_machine_zombie_count > 10",
            "10m",
            "warning",
            "Zombie process pile-up",
            "{{ $value | humanize }} defunct processes for 10m — something stopped reaping its children; `witr-rs --zombies` on the host lists them.",
        ),
        (
            "WitrHostOomKills",
            "increase(witr_machine_oom_kills_total[10m]) > 0",
            "0m",
            "warning",
            "Host kernel OOM kill",
            "The host kernel's OOM killer claimed {{ $value | humanize }} victim(s) in 10m — one kill is worth shouting about.",
        ),
        (
            "WitrDStateHigh",
            "witr_machine_dstate_count > 5",
            "5m",
            "warning",
            "Processes stuck in uninterruptible IO wait",
            "{{ $value | humanize }} processes have sat in D-state (uninterruptible wait) for 5m — storage or NFS is hanging while CPU looks idle.",
        ),
        (
            "WitrFailedUnits",
            "witr_machine_failed_units > 0",
            "5m",
            "warning",
            "Systemd units failed",
            "{{ $value | humanize }} unit(s) sitting failed for 5m — a failed unit stays failed until someone runs reset-failed; `systemctl --failed` on the host lists them.",
        ),
        (
            "WitrServiceMemHigh",
            "witr_service_memory_bytes > 536870912",
            "10m",
            "warning",
            "Systemd service above 512 MB",
            "{{ $labels.unit }} has held {{ $value | humanize }}B of cgroup memory for 10m — the unit's whole process tree summed; a leak here survives per-process thresholds.",
        ),
        (
            "WitrServiceCpuHigh",
            "rate(witr_service_cpu_time_seconds_total[5m]) * 100 > 80",
            "10m",
            "warning",
            "Systemd service above 80% of one core",
            "{{ $labels.unit }} has burned {{ $value | humanize }} cores (rate over 5m) for 10m — the unit's whole process tree; the runaway service that eats every core surfaces here.",
        ),
        (
            "WitrServiceIoHigh",
            "sum by (unit) (rate(witr_service_io_bytes_total[5m])) > 104857600",
            "10m",
            "warning",
            "Systemd service above 100 MB/s disk",
            "{{ $labels.unit }} has pushed {{ $value | humanize }}B/s through the disk for 10m (read+write rate) — the answer to \"the disk is busy, but who is hammering it\".",
        ),
        (
            "WitrContainerCpuHigh",
            "witr_container_cpu_percent > 90",
            "5m",
            "warning",
            "Container CPU above 90%",
            "{{ $labels.name }} has been over 90% CPU for 5m — the quota-hungry container; the throttle panel shows whether the cgroup is already clamping it.",
        ),
        (
            "WitrContainerMemNearLimit",
            "witr_container_mem_used_bytes / witr_container_mem_total_bytes > 0.9",
            "5m",
            "warning",
            "Container memory near its limit",
            "{{ $labels.name }} sits over 90% of its own memory limit — the OOM kill's doorstep; containers without a limit produce no total series and can't alert.",
        ),
        (
            "WitrDiskFillPredicted",
            "witr_machine_disk_eta_hours < 4",
            "10m",
            "warning",
            "Filesystem predicted to fill",
            "{{ $labels.mount }} is predicted to fill in {{ $value }}h at the current fill rate — the trend behind --alert-disk-eta, exported so a rule can shout on the prediction.",
        ),
        (
            "WitrMemExhaustionPredicted",
            "witr_machine_mem_eta_hours < 4",
            "10m",
            "warning",
            "Memory predicted to exhaust",
            "MemAvailable is predicted to run out in {{ $value }}h at the current drain rate — the trend behind --alert-mem-eta, the OOM omen before the floor breaks.",
        ),
        (
            "WitrDeletedSpaceHeld",
            "witr_machine_deleted_reclaimable_bytes > 1073741824",
            "10m",
            "warning",
            "Deleted files still holding space",
            "Open-but-deleted files hold {{ $value | humanizeBytes }} — the failed-log-rotation signature; df feels it, du can't find it. Restart the holders to reclaim.",
        ),
        (
            "WitrGpuMemoryNearLimit",
            "witr_machine_gpu_memory_used_bytes / witr_machine_gpu_memory_total_bytes > 0.9",
            "5m",
            "warning",
            "GPU memory near capacity",
            "{{ $labels.name }} (gpu {{ $labels.gpu }}) sits over 90% of its own memory for 5m — the CUDA-alloc-failure doorstep, long before the host's RAM cares.",
        ),
        (
            "WitrInodesExhausted",
            "witr_machine_fs_inode_used_percent > 90",
            "10m",
            "warning",
            "Inode table nearly full",
            "{{ $labels.mount }} has over 90% of its inode table used for 10m — the flood-of-tiny-files failure; writes start failing while df still looks comfortable.",
        ),
    ];
    let mut out = String::from(
        "# Prometheus alerting rules over witr-rs /metrics — generated by\n\
         # `witr-rs --export-alert-rules`. Thresholds are round defaults\n\
         # (the flag defaults, roughly); tune them like any rules file.\n\
         # Validate with `promtool check rules <this file>` if you have it.\n\
         groups:\n  - name: witr-rs-machine\n    rules:\n",
    );
    for (alert, expr, for_, severity, summary, desc) in &rules {
        out.push_str(&format!(
            "      - alert: {alert}\n        expr: >-\n{expr_indented}\n        for: {for_}\n        labels:\n          severity: {severity}\n          source: witr-rs\n        annotations:\n          summary: {summary}\n          description: >-\n{desc_indented}\n",
            expr_indented = indent_expr(expr, 10),
            desc_indented = indent_expr(desc, 12),
        ));
    }
    out
}

/// Fold a one-line PromQL (or annotation) string into a YAML folded block
/// scalar: each wrap point becomes a line under the 11-space indent, and
/// YAML rejoins the lines with single spaces — the quoted PromQL keeps
/// its meaning and stays readable in the file.
fn indent_expr(s: &str, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::new();
    let mut line = pad.clone();
    for word in s.split(' ') {
        if line.chars().count() + word.len() + 1 > 76 {
            out.push_str(&line);
            out.push('\n');
            line = pad.clone();
        }
        if line.len() > pad.len() {
            line.push(' ');
        }
        line.push_str(word);
    }
    out.push_str(&line);
    out
}

/// `--report-html FILE`: a self-contained report — no JS, no external
/// assets. Summary + top-5 lists + the full table, with css bars for the
/// cpu/mem columns so outliers read at a glance.
pub fn render_html_report(procs: &[Process]) -> String {
    let now = crate::util::now_unix();
    let rows: Vec<ListingRow> = procs.iter().map(|p| listing_row(p, now)).collect();
    let max_cpu = rows.iter().filter_map(|r| r.cpu).fold(0.0f64, f64::max);
    let max_rss = rows.iter().filter_map(|r| r.rss_mb).max().unwrap_or(0);

    let mut top_cpu: Vec<&ListingRow> = rows.iter().filter(|r| r.cpu.is_some()).collect();
    top_cpu.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
    top_cpu.truncate(5);
    let mut top_mem: Vec<&ListingRow> = rows.iter().filter(|r| r.rss_mb.is_some_and(|m| m > 0)).collect();
    top_mem.sort_by_key(|r| std::cmp::Reverse(r.rss_mb));
    top_mem.truncate(5);

    let top_list = |items: &[&ListingRow], val: &dyn Fn(&ListingRow) -> String| -> String {
        let mut s = String::from("<ol>");
        for r in items {
            s.push_str(&format!(
                "<li><span class=\"who\">{}</span> <span class=\"val\">{}</span></li>",
                html_escape(&r.name),
                val(r),
            ));
        }
        s.push_str("</ol>");
        s
    };

    let mut table = String::new();
    for r in &rows {
        let cpu_bar = r.cpu.map(|c| {
            let w = if max_cpu > 0.0 { (c / max_cpu * 100.0).round() as u32 } else { 0 };
            format!("<div class=\"bar\"><div class=\"fill cpu\" style=\"width:{w}%\"></div></div> {:.1}", c)
        }).unwrap_or_else(|| "-".into());
        let rss_bar = r.rss_mb.map(|m| {
            let w = (m * 100).checked_div(max_rss).unwrap_or(0) as u32;
            format!("<div class=\"bar\"><div class=\"fill rss\" style=\"width:{w}%\"></div></div> {m} MB")
        }).unwrap_or_else(|| "-".into());
        table.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
            r.pid,
            r.ppid.map(|x| x.to_string()).unwrap_or_else(|| "-".into()),
            html_escape(&r.user),
            cpu_bar,
            rss_bar,
            html_escape(&r.state),
            html_escape(&r.age),
            html_escape(&r.name),
            html_escape(&r.command),
        ));
    }

    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <title>witr-rs report · {when}</title>\n\
         <style>\n\
         body {{ font-family: -apple-system, 'Segoe UI', sans-serif; margin: 2rem; color: #1a1a2e; }}\n\
         h1 {{ font-size: 1.4rem; }} .muted {{ color: #777; }}\n\
         .cols {{ display: flex; gap: 3rem; flex-wrap: wrap; }}\n\
         ol {{ padding-left: 1.2rem; }} .who {{ font-weight: 600; }} .val {{ color: #555; }}\n\
         table {{ border-collapse: collapse; width: 100%; margin-top: 2rem; font-size: 0.85rem; }}\n\
         th, td {{ text-align: left; padding: 0.3rem 0.6rem; border-bottom: 1px solid #e5e5ef; }}\n\
         td.num {{ white-space: nowrap; }}\n\
         .bar {{ display: inline-block; width: 8rem; height: 0.5rem; background: #eef; border-radius: 3px; vertical-align: middle; margin-right: 0.4rem; }}\n\
         .fill {{ height: 100%; border-radius: 3px; }} .fill.cpu {{ background: #e5534b; }} .fill.rss {{ background: #3f6ad8; }}\n\
         code {{ font-size: 0.8rem; color: #444; }}\n\
         </style></head><body>\n\
         <h1>witr-rs report</h1>\n\
         <p class=\"muted\">{when} · {n} processes</p>\n\
         <div class=\"cols\">\n\
         <div><h2>Top CPU</h2>{top_cpu_html}</div>\n\
         <div><h2>Top memory</h2>{top_mem_html}</div>\n\
         </div>\n\
         <table>\n\
         <tr><th>PID</th><th>PPID</th><th>USER</th><th>CPU%</th><th>RSS</th><th>STATE</th><th>AGE</th><th>NAME</th><th>COMMAND</th></tr>\n\
         {table}</table>\n\
         </body></html>\n",
        when = crate::util::fmt_time(now),
        n = rows.len(),
        top_cpu_html = top_list(&top_cpu, &|r| {
            format!("{:.1}%", r.cpu.unwrap_or(0.0))
        }),
        top_mem_html = top_list(&top_mem, &|r| {
            format!("{} MB", r.rss_mb.unwrap_or(0))
        }),
        table = table,
    )
}


/// Minimal ANSI painter; every method degrades to plain text when disabled.
pub struct Painter {
    enabled: bool,
}

impl Painter {
    pub fn new(enabled: bool) -> Self {
        Painter { enabled }
    }
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.enabled {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("36", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("31", s)
    }
}

pub fn render(reports: &[TargetReport], format: Format, color: bool) -> String {
    let p = Painter::new(color);
    if format == Format::Json {
        return serde_json::to_string_pretty(reports).unwrap_or_else(|_| "[]".into());
    }
    let body = |r: &TargetReport| match format {
        Format::Short => render_short(r, &p),
        Format::Tree => render_tree(r, &p),
        Format::Warnings => render_warnings(r, &p),
        Format::EnvOnly => render_env_only(r, &p),
        _ => render_standard(r, &p),
    };
    if reports.len() > 1 {
        // Go witr's multi-target mode: a cyan divider labels each section.
        let mut out = String::new();
        for r in reports {
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = writeln!(
                out,
                "{}",
                p.cyan(&format!("----- [{}] -----", r.target.divider_label()))
            );
            out.push_str(&body(r));
        }
        out
    } else {
        reports.iter().map(body).collect::<Vec<_>>().join("\n\n")
    }
}

fn error_line(r: &TargetReport, p: &Painter) -> String {
    if !r.found && r.container.is_some() {
        return render_container_fallback(r, p);
    }
    p.yellow(r.error.as_deref().unwrap_or("no process matched"))
}

/// A container whose main process witr-rs can't see on this host
/// (VM-backed runtime like Docker Desktop / podman machine): show the
/// runtime-side view instead of a bare error.
fn render_container_fallback(r: &TargetReport, p: &Painter) -> String {
    let mut out = String::new();
    let Some(c) = &r.container else {
        return out;
    };
    let _ = writeln!(
        out,
        "{} {}",
        p.bold("Target:"),
        r.target.divider_label()
    );
    let mut line = format!("{} {}", p.bold("Container:"), p.green(&c.name));
    let short: String = c.id.chars().take(12).collect();
    if !short.is_empty() {
        line.push_str(&format!(" {}", p.dim(&format!("(id {short})"))));
    }
    let tag = c.state_tag();
    if !tag.is_empty() {
        let colored = if tag == "healthy" {
            p.green(&format!("[{tag}]"))
        } else {
            p.red(&format!("[{tag}]"))
        };
        line.push_str(&format!(" {colored}"));
    }
    let _ = writeln!(out, "{}", line);
    if !c.image.is_empty() {
        let _ = writeln!(out, "{} {}", p.bold("Image:"), c.image);
    }
    if !c.command.is_empty() {
        let _ = writeln!(out, "{} {}", p.bold("Command:"), c.command);
    }
    if !c.status.is_empty() {
        let _ = writeln!(out, "{} {}", p.bold("Status:"), c.status);
    }
    if !c.ports.is_empty() {
        let _ = writeln!(out, "{} {}", p.bold("Ports:"), c.ports);
    }
    if let Some(e) = &r.error {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.yellow(e));
    }
    out.trim_end().to_string() + "\n"
}

fn render_short(r: &TargetReport, p: &Painter) -> String {
    if !r.found {
        if let Some(c) = &r.container {
            // compact fallback: just the identity line
            return format!("{} {}", p.bold("container:"), c.format_line());
        }
        return p.yellow(r.error.as_deref().unwrap_or("no match"));
    }
    let mut lines = Vec::new();
    for m in &r.matches {
        let mut parts = vec![format!("{} (pid {})", m.name, m.pid)];
        if let Some(u) = &m.user {
            parts.push(format!("user {}", u));
        }
        let chain: Vec<String> = r
            .ancestry
            .iter()
            .map(|a| format!("{}({})", a.name, a.pid))
            .collect();
        parts.push(format!("chain: {}", chain.join(" ← ")));
        if let Some(s) = &r.source {
            let mut src = format!("source: {}", s.kind);
            if let Some(l) = &s.label {
                src.push_str(&format!("/{}", l));
            }
            parts.push(src);
        }
        if let Some(t) = m.started {
            parts.push(format!("started {} ago", fmt_age(crate::util::now_unix() - t)));
        }
        lines.push(parts.join(" · "));
    }
    let warn = if r.warnings.is_empty() {
        String::new()
    } else {
        format!(" {}", p.yellow(&format!("⚠ {} warning(s)", r.warnings.len())))
    };
    lines
        .iter()
        .map(|l| format!("{}{}", l, warn))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_standard(r: &TargetReport, p: &Painter) -> String {
    let mut out = String::new();
    if !r.found {
        let _ = writeln!(out, "{}", error_line(r, p));
        return out;
    }

    for (i, m) in r.matches.iter().enumerate() {
        if i > 0 {
            let _ = writeln!(out);
        }
        let mut title = format!("{} — pid {}", m.name, m.pid);
        if let Some(u) = &m.user {
            title.push_str(&format!(" (user {})", u));
        }
        if m.forked {
            title.push_str(&format!(" {}", p.yellow("{forked}")));
        }
        let _ = writeln!(out, "{}", p.bold(&title));
        if let Some(t) = m.started {
            let _ = writeln!(
                out,
                "  started {}",
                fmt_started_line(t)
            );
        }
        if let Some(cwd) = &m.cwd {
            let _ = writeln!(out, "  cwd {}", cwd);
        }
        if let Some(t) = &m.tty {
            if t == "-" {
                let _ = writeln!(out, "  {}", p.dim("detached (no controlling terminal)"));
            } else {
                let _ = writeln!(out, "  tty {t}");
            }
        }
        if m.pgid.is_some() || m.sid.is_some() {
            let mut line = String::from("  ");
            if let Some(g) = m.pgid {
                line.push_str(&format!("pgid {g}"));
            }
            if m.pgid.is_some() && m.sid.is_some() {
                line.push_str(" · ");
            }
            if let Some(s) = m.sid {
                line.push_str(&format!("sid {s}"));
            }
            let _ = writeln!(out, "{line}");
        }
        // cgroup v2 (Linux detail-time): path plus the group's own memory
        // and CPU totals — the container/service view a bare RSS can't give
        if let Some(cg) = &m.cgroup {
            let mut line = format!("  cgroup {cg}");
            if let Some(bytes) = m.cgroup_mem_bytes {
                line.push_str(&format!(" · mem {}", crate::util::fmt_bytes(bytes)));
            }
            if let Some(usec) = m.cgroup_cpu_usec {
                line.push_str(&format!(" · cpu {:.1}s", usec as f64 / 1_000_000.0));
            }
            let _ = writeln!(out, "{}", p.dim(&line));
        }
        if m.git_repo.is_some() || m.git_branch.is_some() {
            let mut line = String::from("  git ");
            if let Some(repo) = &m.git_repo {
                line.push_str(repo);
                if let Some(branch) = &m.git_branch {
                    if !branch.is_empty() {
                        line.push_str(&format!(" ({branch})"));
                    }
                }
            }
            let _ = writeln!(out, "{}", p.dim(&line));
        }
        if let Some(container) = &m.container {
            let _ = writeln!(out, "  {} {}", p.bold("container:"), container);
        }
        if let Some(exe) = &m.exe {
            let mut exe_line = format!("  exe {}", exe);
            if m.exe_deleted {
                exe_line.push_str(&p.yellow("  [deleted from disk]"));
            }
            let _ = writeln!(out, "{}", exe_line);
        }
        if !m.cmdline.is_empty() {
            let _ = writeln!(out, "  cmd {}", m.command_line());
        }
        if let Some(env) = &m.env {
            let _ = writeln!(out, "  env {} variables (use --json for values)", env.len());
        }
        if let Some((used, limit)) = r.fd_usage {
            if let Some(pct) = (used * 100).checked_div(limit) {
                let line = format!("  open files {} of {} ({}%)", used, limit, pct);
                if pct > 80 {
                    let _ = writeln!(out, "{}", p.yellow(&line));
                } else {
                    let _ = writeln!(out, "{}", line);
                }
            }
        }

        if let Some(s) = &r.source {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {}", p.green("started by:"));
            let mut line = format!("    {} {}", s.kind, s.label.clone().unwrap_or_default());
            if let Some(d) = &s.detail {
                line.push_str(&format!(" — {}", d));
            }
            let _ = writeln!(out, "{}", line.trim_end());
            if let Some(n) = s.restarts {
                if n > 0 {
                    let _ = writeln!(out, "    {} restart(s) recorded by the service manager", p.yellow(&n.to_string()));
                }
            }
        }

        if r.ancestry.len() > 1 || r.matches.len() != r.ancestry.len() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {}", p.dim("chain (root → this):"));
            let last = r.ancestry.len().saturating_sub(1);
            for (depth, a) in r.ancestry.iter().enumerate() {
                let branch = if depth == 0 {
                    String::new()
                } else {
                    format!("{}└─ ", "   ".repeat(depth - 1))
                };
                let marker = if depth == last { "  ← this" } else { "" };
                let user = a.user.clone().unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    {}{} {}{}",
                    p.dim(&branch),
                    p.bold(&format!("{:<18}", a.name)),
                    p.dim(&format!("pid {:<7}", a.pid)),
                    if marker.is_empty() {
                        p.dim(&user)
                    } else {
                        format!("{} {}", user, p.green(marker))
                    }
                );
            }
        }

        if !r.sockets.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {}", p.dim("sockets:"));
            let mut explained: Vec<&str> = Vec::new();
            for s in &r.sockets {
                let mut line = format!("    {:<5} {}:{}", s.proto, s.local_addr, s.local_port);
                if let (Some(pa), Some(pp)) = (&s.peer_addr, s.peer_port) {
                    line.push_str(&format!(" → {}:{}", pa, pp));
                }
                line.push_str(&format!(" {}", s.state));
                let _ = writeln!(out, "{}", line);
                // For --port targets the state is the interesting part:
                // explain each distinct state once, under the list.
                if matches!(r.target, crate::model::TargetSpec::Port { .. })
                    && !explained.contains(&s.state.as_str())
                {
                    if let Some(note) = socket_explanation(&s.state) {
                        explained.push(&s.state);
                        let _ = writeln!(out, "      {} {}", p.dim(&s.state), p.dim(&format!("— {note}")));
                    }
                }
            }
        }

        if !r.children.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {} ({}):", p.dim("children"), r.children.len());
            for c in &r.children {
                let _ = writeln!(out, "    pid {:<7} {}", c.pid, c.name);
            }
        }

        if !r.locks.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {} ({}):", p.dim("locks"), r.locks.len());
            for l in r.locks.iter().take(10) {
                let _ = writeln!(
                    out,
                    "    {} {} {} ({})",
                    l.kind, l.mode, l.path, l.owner
                );
            }
            if r.locks.len() > 10 {
                let _ = writeln!(out, "    … {} more", r.locks.len() - 10);
            }
        }
    }

    if let Some(risk) = &r.risk {
        if risk.score > 0 {
            let _ = writeln!(
                out,
                "  {} risk {}/10: {}",
                p.yellow("⚠"),
                risk.score,
                risk.signals.join("; ")
            );
        }
    }

    if !r.warnings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}", p.yellow("warnings:"));
        for w in &r.warnings {
            let _ = writeln!(out, "  {} {}", p.yellow("⚠"), w);
        }
    }
    out.trim_end().to_string() + "\n"
}

/// Plain-text diagnostic report (the `--export` flag): everything the TUI
/// detail page shows, including env values, open files and locks, for
/// pasting into issues.
pub fn render_export(reports: &[TargetReport]) -> String {
    let mut out = String::new();
    for r in reports {
        let _ = writeln!(out, "== witr-rs report: {} ==", r.target.describe());
        if !r.found {
            let _ = writeln!(
                out,
                "  {}",
                r.error.as_deref().unwrap_or("no process matched")
            );
            out.push('\n');
            continue;
        }
        let m = &r.matches[0];
        fn kv(out: &mut String, k: &str, v: String) {
            let _ = writeln!(out, "{:<10}{}", format!("{k}:"), v);
        }
        kv(&mut out, "pid", m.pid.to_string());
        if let Some(pp) = m.ppid {
            kv(&mut out, "ppid", pp.to_string());
        }
        if let Some(u) = &m.user {
            kv(&mut out, "user", u.clone());
        }
        if let Some(t) = m.started {
            kv(&mut out, "started", fmt_started_line(t));
        }
        if let Some(cwd) = &m.cwd {
            kv(&mut out, "cwd", cwd.clone());
        }
        if let Some(t) = &m.tty {
            let v = if t == "-" {
                "(detached)".to_string()
            } else {
                t.clone()
            };
            kv(&mut out, "tty", v);
        }
        if let Some(g) = m.pgid {
            kv(&mut out, "pgid", g.to_string());
        }
        if let Some(s) = m.sid {
            kv(&mut out, "sid", s.to_string());
        }
        // cgroup v2 (Linux detail-time): bare path in the key/value export —
        // the memory/cpu numbers live on the human block above
        if let Some(cg) = &m.cgroup {
            kv(&mut out, "cgroup", cg.clone());
        }
        if let Some(exe) = &m.exe {
            let mut line = exe.clone();
            if m.exe_deleted {
                line.push_str("  [deleted from disk]");
            }
            kv(&mut out, "exe", line);
        }
        if let Some(b) = &r.binary {
            if let Some(h) = &b.sha256 {
                kv(&mut out, "sha256", h.clone());
            }
            if let Some(sig) = &b.signature {
                kv(&mut out, "signature", sig.clone());
            }
        }
        if !m.cmdline.is_empty() {
            kv(&mut out, "cmd", m.command_line());
        }
        if let Some(s) = &r.source {
            let mut line = format!("{} {}", s.kind, s.label.clone().unwrap_or_default());
            if let Some(d) = &s.detail {
                line.push_str(&format!(" — {d}"));
            }
            kv(&mut out, "started by", line.trim_end().to_string());
        }
        if r.ancestry.len() > 1 {
            kv(&mut out, "chain", "root → this".to_string());
            let last = r.ancestry.len() - 1;
            for (i, a) in r.ancestry.iter().enumerate() {
                let branch = if i == 0 {
                    String::new()
                } else {
                    format!("{}└─ ", "   ".repeat(i - 1))
                };
                let marker = if i == last { "  ← this" } else { "" };
                let _ = writeln!(
                    out,
                    "  {}{} (pid {}){}",
                    branch,
                    a.name,
                    a.pid,
                    marker
                );
            }
        }
        if !r.sockets.is_empty() {
            kv(&mut out, "sockets", format!("{} (see below)", r.sockets.len()));
        }
        if let Some(risk) = &r.risk {
            if risk.score > 0 {
                kv(
                    &mut out,
                    "risk",
                    format!("{}/10 — {}", risk.score, risk.signals.join("; ")),
                );
            }
        }
        if !r.warnings.is_empty() {
            kv(&mut out, "warnings", String::new());
            for w in &r.warnings {
                let _ = writeln!(out, "  ⚠ {w}");
            }
        }
        if let Some(env) = &m.env {
            if !env.is_empty() {
                kv(&mut out, "environment", format!("{} variables", env.len()));
                for (k, v) in env.iter().take(60) {
                    let _ = writeln!(out, "  {k}={v}");
                }
                if env.len() > 60 {
                    let _ = writeln!(out, "  … {} more", env.len() - 60);
                }
            }
        }
        if let Some((used, limit)) = r.fd_usage {
            kv(&mut out, "fds", format!("{used}/{limit}"));
        }
        if !r.locks.is_empty() {
            kv(&mut out, "locks", format!("{}", r.locks.len()));
            for l in r.locks.iter().take(20) {
                let _ = writeln!(out, "  {} {} {} ({})", l.kind, l.mode, l.path, l.owner);
            }
            if r.locks.len() > 20 {
                let _ = writeln!(out, "  … {} more", r.locks.len() - 20);
            }
        }
        if let Some(fs) = &r.open_files {
            if !fs.is_empty() {
                kv(&mut out, "open files", format!("{}", fs.len()));
                for f in fs.iter().take(50) {
                    let _ = writeln!(out, "  {f}");
                }
                if fs.len() > 50 {
                    let _ = writeln!(out, "  … {} more", fs.len() - 50);
                }
            }
        }
        out.push('\n');
    }
    out
}

fn fmt_started_line(t: i64) -> String {
    let now = crate::util::now_unix();
    format!("{} ({} ago)", fmt_time(t), fmt_age(now - t))
}

fn render_tree(r: &TargetReport, p: &Painter) -> String {
    let mut out = String::new();
    if !r.found {
        let _ = writeln!(
            out,
            "{}",
            p.yellow(r.error.as_deref().unwrap_or("no process matched"))
        );
        return out;
    }
    let matched_pids: Vec<i32> = r.matches.iter().map(|m| m.pid).collect();
    let last = r.ancestry.len().saturating_sub(1);
    for (depth, a) in r.ancestry.iter().enumerate() {
        let is_match = matched_pids.contains(&a.pid);
        let prefix = if depth == 0 {
            String::new()
        } else {
            format!("{}└─ ", "  ".repeat(depth - 1))
        };
        let star = if is_match { p.green(" ★") } else { String::new() };
        let user = a.user.as_deref().unwrap_or("?");
        let _ = writeln!(
            out,
            "  {}{}{} (pid {}, {})",
            p.dim(&prefix),
            p.bold(&a.name),
            star,
            a.pid,
            user
        );
        let _ = last;
    }
    // children of the matched process(es)
    if !r.children.is_empty() {
        let indent = "  ".repeat(r.ancestry.len()) + "  ";
        for (i, c) in r.children.iter().enumerate() {
            let branch = if i + 1 == r.children.len() { "└─ " } else { "├─ " };
            let _ = writeln!(out, "{}{}{} (pid {})", indent, p.dim(branch), c.name, c.pid);
        }
    }
    if !r.warnings.is_empty() {
        let _ = writeln!(out);
        for w in &r.warnings {
            let _ = writeln!(out, "  {} {}", p.yellow("⚠"), w);
        }
    }
    out
}

/// Go witr's RenderWarnings: process identity, then only the warnings.
fn render_warnings(r: &TargetReport, p: &Painter) -> String {
    let mut out = String::new();
    let Some(m) = r.matches.first() else {
        let _ = writeln!(out, "{}", p.yellow(r.error.as_deref().unwrap_or("no process matched")));
        return out;
    };
    let _ = writeln!(out, "{} {}", p.bold(&format!("{} (pid {})", m.name, m.pid)), m.command_line());
    if r.warnings.is_empty() {
        let _ = writeln!(out, "{} {}", p.bold("Warnings:"), p.green("No warnings."));
        return out;
    }
    let _ = writeln!(out, "{}", p.red("Warnings:"));
    for w in &r.warnings {
        let _ = writeln!(out, "  {} {}", p.yellow("•"), w);
    }
    out
}

/// Go witr's RenderEnvOnly: the command and environment block, nothing else.
/// Multiple matches are an error so the values can't be misattributed.
fn render_env_only(r: &TargetReport, p: &Painter) -> String {
    let mut out = String::new();
    if !r.found {
        if let Some(c) = &r.container {
            let _ = writeln!(out, "{}", p.yellow(&format!("error: {} ({})", r.error.as_deref().unwrap_or("not visible"), c.format_line())));
        } else {
            let _ = writeln!(out, "{}", p.yellow(r.error.as_deref().unwrap_or("no process matched")));
        }
        return out;
    }
    if r.matches.len() > 1 {
        let _ = writeln!(
            out,
            "{}",
            p.yellow(&format!(
                "error: multiple processes matched ({} results) — narrow the target",
                r.matches.len()
            ))
        );
        return out;
    }
    let m = &r.matches[0];
    let _ = writeln!(
        out,
        "{} {} {}",
        p.bold("Process"),
        p.dim(&format!("(pid {}):", m.pid)),
        p.green(&m.command_line())
    );
    match &m.env {
        Some(env) if !env.is_empty() => {
            let _ = writeln!(out, "{}", p.bold("Environment:"));
            for (k, v) in env {
                let _ = writeln!(out, "  {k}={v}");
            }
        }
        _ => {
            let _ = writeln!(
                out,
                "{} {}",
                p.bold("Environment:"),
                p.red("No environment variables found.")
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: i32, name: &str, cpu: Option<f64>, mem_kb: Option<u64>) -> Process {
        Process {
            pid,
            name: name.into(),
            cmdline: vec![name.into(), "--flag".into()],
            cpu,
            mem_kb,
            ..Default::default()
        }
    }

    #[test]
    fn csv_fields_escape_commas_quotes_and_newlines() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("two\nlines"), "\"two\nlines\"");
    }

    #[test]
    fn listeners_table_and_csv_cover_empty_and_shared_ports() {
        let p = Painter::new(false);
        // empty: the nothing-to-see note, no panic on max() over nothing
        assert!(render_listeners(&[], &p).contains("no listening sockets"));
        assert_eq!(render_listeners_csv(&[]), "port,proto,owners,scope\n");

        let mk = |proto: &str, port: u16, who: &[&str], binds: &[&str]| crate::snapshot::Listener {
            proto: proto.into(),
            port,
            who: who.iter().map(|s| s.to_string()).collect(),
            binds: binds.iter().map(|s| s.to_string()).collect(),
        };
        let listeners = vec![
            mk("tcp", 80, &["nginx (pid 7)"], &["0.0.0.0"]),
            mk("tcp", 8080, &["a (pid 1)", "b (pid 2)"], &["127.0.0.1"]),
        ];
        let table = render_listeners(&listeners, &p);
        assert!(
            table.contains("PORT")
                && table.contains("PROTO")
                && table.contains("SCOPE")
                && table.contains("OWNER(S)")
        );
        let l80 = table.lines().find(|l| l.contains(" 80 ")).unwrap();
        assert!(l80.contains("nginx (pid 7)"), "{table}");
        // the wildcard listener reads as internet-reachable, the loopback
        // one as local-only
        assert!(table.contains("internet"), "{table}");
        assert!(table.contains("loopback"), "{table}");

        let csv = render_listeners_csv(&listeners);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "port,proto,owners,scope");
        assert_eq!(lines[1], "80,tcp,nginx (pid 7),internet");
        // two owners on one port: "; "-joined so the comma stays a separator
        assert_eq!(lines[2], "8080,tcp,a (pid 1); b (pid 2),loopback");
    }

    #[test]
    fn by_name_folds_identities_and_sorts_by_total_rss() {
        let mk = |pid: i32, name: &str, user: Option<&str>, kb: u64, cpu: f64, ms: u64| Process {
            pid,
            name: name.into(),
            user: user.map(|u| u.into()),
            mem_kb: Some(kb),
            cpu: Some(cpu),
            cpu_time_ms: Some(ms),
            started: Some(crate::util::now_unix() - 100),
            ..Default::default()
        };
        // two nginx under root fold together; the same name under another
        // user stays a separate identity
        let procs = vec![
            mk(1, "nginx", Some("root"), 1024, 1.0, 60_000),
            mk(2, "nginx", Some("root"), 2048, 2.0, 120_000),
            mk(3, "nginx", Some("www"), 4096, 4.0, 240_000),
            mk(4, "idle", None, 0, 0.0, 0),
        ];
        let groups = aggregate_by_name(&procs);
        assert_eq!(groups.len(), 3);
        // heaviest total RSS first: www's 4 MB single instance
        assert_eq!(&groups[0].name, "nginx");
        assert_eq!(&groups[0].user, "www");
        assert_eq!(groups[0].rss_mb, 4);
        // root's pair folded: count 2, Σrss 3, Σcpu 3.0, Σcputime 180s
        let root = groups.iter().find(|g| g.user == "root").unwrap();
        assert_eq!(root.count, 2);
        assert_eq!(root.rss_mb, 3);
        assert!((root.cpu_pct - 3.0).abs() < 0.001, "{}", root.cpu_pct);
        assert_eq!(root.cpu_time_ms, 180_000);
        assert_eq!(root.oldest_secs, Some(100));
        // a userless process still aggregates under "-"
        assert_eq!(&groups.iter().find(|g| g.name == "idle").unwrap().user, "-");

        let p = Painter::new(false);
        let table = render_by_name(&groups, &p);
        assert!(table.contains("NAME") && table.contains("ΣCPUTIME"), "{table}");
        assert!(render_by_name(&[], &p).contains("no processes"));
        let csv = render_by_name_csv(&groups);
        assert_eq!(
            csv.lines().next().unwrap(),
            "name,user,count,cpu_pct,rss_mb,cpu_time_ms,oldest_age_secs"
        );
        assert!(csv.contains("nginx,root,2,3.0,3,180000,100\n"), "{csv}");
    }

    #[test]
    fn zombies_resolve_parents_and_sort_oldest_first() {
        let mk = |pid: i32, ppid: Option<i32>, state: Option<&str>, name: &str, started: Option<i64>| Process {
            pid,
            ppid,
            state: state.map(|s| s.into()),
            name: name.into(),
            started,
            ..Default::default()
        };
        let now = crate::util::now_unix();
        let procs = vec![
            mk(1, None, Some("S"), "init", Some(now - 500)),
            // oldest zombie first, parent resolved by ppid
            mk(2, Some(1), Some("Z"), "old-zombie", Some(now - 100)),
            mk(4, Some(2), Some("Z"), "young-zombie", Some(now - 10)),
            // parent 999 not in the table → parent None, age None sorts last
            mk(5, Some(999), Some("Z"), "orphan-zombie", None),
            // a healthy process is not a zombie
            mk(6, Some(1), Some("S"), "live", Some(now - 50)),
        ];
        let rows = collect_zombies(&procs);
        let pids: Vec<i32> = rows.iter().map(|r| r.pid).collect();
        assert_eq!(pids, vec![2, 4, 5]);
        assert_eq!(rows[0].parent.as_deref(), Some("init"));
        assert_eq!(rows[0].age_secs, Some(100));
        assert_eq!(rows[2].parent, None);
        assert_eq!(rows[2].age_secs, None);
        let p = Painter::new(false);
        assert!(render_zombies(&[], &p).contains("clean"));
        let table = render_zombies(&rows, &p);
        assert!(table.contains("old-zombie"), "{table}");
        assert!(table.contains("init (pid 1)"), "{table}");
    }

    #[test]
    fn locks_table_sorts_by_pid_then_path() {
        let e = |pid, owner: &str, mode: &str, path: &str| crate::model::LockEntry {
            id: String::new(),
            kind: "FLOCK".into(),
            mode: mode.into(),
            pid: Some(pid),
            owner: owner.into(),
            path: path.into(),
        };
        let entries = vec![
            e(9, "b", "READ", "/z.lock"),
            e(9, "b", "RW", "/a.lock"),
            e(2, "a", "WRITE", "/m.lock"),
            e(1, "c", "READ", "/k.lock"),
        ];
        let p = Painter::new(false);
        let out = render_locks_table(&entries, &p);
        let body: Vec<String> = out
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect();
        // pid ascending, path ascending within one pid
        assert!(body[0].contains("/k.lock"), "{out}");
        assert!(body[1].contains("/m.lock"), "{out}");
        assert!(body[2].contains("/a.lock"), "{out}");
        assert!(body[3].contains("/z.lock"), "{out}");
        assert!(render_locks_table(&[], &p).contains("no file locks"));
    }

    #[test]
    fn zombies_csv_and_markdown_keep_raw_age_and_parent_columns() {
        let rows = vec![ZombieRow {
            pid: 2,
            name: "old-zombie, v1".into(),
            ppid: Some(1),
            parent: Some("init".into()),
            age_secs: Some(100),
        }];
        let csv = render_zombies_csv(&rows);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "pid,name,parent_pid,parent,age_secs");
        // comma inside the name must be quoted; age raw seconds
        assert_eq!(lines[1], "2,\"old-zombie, v1\",1,init,100");
        assert_eq!(render_zombies_csv(&[]), "pid,name,parent_pid,parent,age_secs\n");

        // parent gone (None): empty cells, not "(gone)" prose
        let orphan = vec![ZombieRow {
            pid: 5,
            name: "orphan-zombie".into(),
            ppid: Some(999),
            parent: None,
            age_secs: None,
        }];
        let orphan_csv = render_zombies_csv(&orphan);
        assert_eq!(orphan_csv.lines().nth(1).unwrap(), "5,orphan-zombie,999,,");

        let md = render_zombies_markdown(&rows);
        assert!(md.starts_with("| PID | NAME | PARENT | AGE |"));
        assert!(md.contains("| init (pid 1) |"), "{md}");
        assert!(md.contains("| 1m 40s |"), "{md}");
    }

    #[test]
    fn dstates_collect_sort_and_render_like_the_zombie_lister() {
        let mk = |pid: i32, state: Option<&str>, name: &str, user: &str, started: Option<i64>| Process {
            pid,
            state: state.map(|s| s.into()),
            name: name.into(),
            user: Some(user.into()),
            started,
            ..Default::default()
        };
        let now = crate::util::now_unix();
        let procs = vec![
            mk(1, Some("S"), "init", "root", Some(now - 500)),
            // D on Linux and U on macOS are the same wait — both collected
            mk(2, Some("D"), "nfs-io", "www", Some(now - 400)),
            mk(3, Some("U"), "stuck-mac", "bob", Some(now - 50)),
            // running/sleeping states stay out
            mk(4, Some("R"), "live", "root", Some(now - 10)),
            mk(5, None, "unknown", "root", Some(now - 10)),
        ];
        let rows = collect_dstates(&procs);
        let pids: Vec<i32> = rows.iter().map(|r| r.pid).collect();
        // oldest first; the state letter rides verbatim
        assert_eq!(pids, vec![2, 3], "{rows:?}");
        assert_eq!(rows[0].state, "D");
        assert_eq!(rows[0].age_secs, Some(400));
        assert_eq!(rows[1].state, "U");
        let p = Painter::new(false);
        assert!(render_dstates(&[], &p).contains("clean"));
        let table = render_dstates(&rows, &p);
        assert!(table.contains("PID  USER  NAME"), "{table}");
        assert!(table.contains("nfs-io"), "{table}");
        assert!(table.lines().nth(1).unwrap().contains("D"), "{table}");
        assert!(table.lines().nth(2).unwrap().contains("U"), "{table}");

        // csv keeps raw ages; markdown mirrors the columns
        let csv = render_dstates_csv(&rows);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "pid,user,name,state,age_secs");
        assert_eq!(lines[1], "2,www,nfs-io,D,400");
        assert_eq!(lines[2], "3,bob,stuck-mac,U,50");
        let md = render_dstates_markdown(&rows);
        assert!(md.starts_with("| PID | USER | NAME | ST | AGE |"), "{md}");
        assert!(md.contains("| nfs-io |"), "{md}");
    }

    #[test]
    fn locks_csv_and_markdown_sort_like_the_text_table() {
        let e = |pid, owner: &str, mode: &str, path: &str| crate::model::LockEntry {
            id: String::new(),
            kind: "POSIX".into(),
            mode: mode.into(),
            pid: Some(pid),
            owner: owner.into(),
            path: path.into(),
        };
        let entries = vec![e(9, "b", "READ", "/z.lock"), e(2, "a", "WRITE", "/m.lock")];
        let csv = render_locks_csv(&entries);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "pid,owner,mode,type,path");
        assert_eq!(lines[1], "2,a,WRITE,POSIX,/m.lock");
        assert_eq!(lines[2], "9,b,READ,POSIX,/z.lock");
        assert_eq!(render_locks_csv(&[]), "pid,owner,mode,type,path\n");

        let md = render_locks_markdown(&entries);
        assert!(md.starts_with("| PID | OWNER | MODE | TYPE | PATH |"));
        assert!(md.contains("| /m.lock |"), "{md}");
    }

    #[test]
    fn services_table_sorts_running_first_and_formats_all_ways() {
        let svc = |mgr: &str, name: &str, state: &str, pid: Option<i32>, desc: &str| {
            crate::model::Service {
                manager: mgr.into(),
                name: name.into(),
                state: state.into(),
                desc: desc.into(),
                pid,
                mem_current: None,
                cpu_time_us: None,
                host: None,
                io_by_device: None,
                conns: None,
            }
        };
        let mut svcs = vec![
            svc("launchd", "zeta.agent", "not running", None, ""),
            svc("systemd", "nginx.service", "active/running", Some(7), "web server"),
            svc("systemd", "alpha.service", "failed", None, "broken"),
        ];
        sort_services(&mut svcs);
        // running first; then manager (launchd < systemd) and name
        assert_eq!(svcs[0].name, "nginx.service");
        assert_eq!(svcs[1].name, "zeta.agent");
        assert_eq!(svcs[2].name, "alpha.service");

        let p = Painter::new(false);
        assert!(render_services(&[], &p).contains("no services reported"));
        let table = render_services(&svcs, &p);
        assert!(
            table.contains("MANAGER") && table.contains("DESCRIPTION"),
            "{table}"
        );
        assert!(table.contains("nginx.service"), "{table}");
        assert!(table.lines().nth(1).unwrap().contains("web server"));

        // resource cells: "-" until the cgroup counters are merged in
        assert!(table.contains("MEM") && table.contains("CPU-TIME"), "{table}");
        let cells: Vec<&str> = table.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(&cells[4..6], &["-", "-"], "{table}");
        let mut with_res = svcs.clone();
        with_res[0].mem_current = Some(7 * 1024 * 1024);
        with_res[0].cpu_time_us = Some(194 * 1_000_000_000_000 / 1_000); // ~19.4G us
        let res_table = render_services(&with_res, &p);
        assert!(res_table.contains("7.0M"), "{res_table}");
        let csv = render_services_csv(&with_res);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "manager,name,state,pid,mem_bytes,cpu_time_us,desc");
        assert_eq!(
            lines[1],
            "systemd,nginx.service,active/running,7,7340032,194000000000,web server"
        );
        // not running: empty pid and resource fields
        assert!(
            csv.lines()
                .any(|l| l == "systemd,alpha.service,failed,,,,broken"),
            "{csv}"
        );

        let md = render_services_markdown(&with_res);
        assert!(md.starts_with("| MANAGER | NAME | STATE | PID | MEM | CPU-TIME | DESCRIPTION |"));
        assert!(md.contains("| 7 |"), "{md}");
        assert!(md.contains("| 7.0M |"), "{md}");

        // fleet form: host-tagged rows open the HOST column in all three
        // formats; a local table never grows it
        let mut fleet_rows = with_res.clone();
        for (i, r) in fleet_rows.iter_mut().enumerate() {
            r.host = Some(format!("host{i}"));
        }
        let ftext = render_services(&fleet_rows, &p);
        assert!(ftext.contains("HOST"), "{ftext}");
        assert!(ftext.contains("host0"), "{ftext}");
        assert!(!table.contains("HOST"), "local table stays host-less: {table}");
        let fcsv = render_services_csv(&fleet_rows);
        assert!(fcsv.starts_with("host,manager,name,state,pid,mem_bytes,cpu_time_us,desc"), "{fcsv}");
        let fmd = render_services_markdown(&fleet_rows);
        assert!(fmd.starts_with("| HOST | MANAGER |"), "{fmd}");

        // the CONNS column rides the fleet merge's counts: appears when
        // any unit carries one, "-" for the units without
        let mut conns_rows = with_res.clone();
        conns_rows[0].conns = Some(12);
        let ctext = render_services(&conns_rows, &p);
        assert!(ctext.contains("CONNS"), "{ctext}");
        assert!(ctext.contains("12") && ctext.contains("  - "), "{ctext}");
        assert!(!table.contains("CONNS"), "local table hides it: {table}");
        let ccsv = render_services_csv(&conns_rows);
        assert!(
            ccsv.starts_with("manager,name,state,pid,conns,mem_bytes,cpu_time_us,desc"),
            "{ccsv}"
        );
        let cmd = render_services_markdown(&conns_rows);
        assert!(cmd.contains(" CONNS |"), "{cmd}");
    }

    #[test]
    fn service_conn_rows_fold_by_unit_and_rank_peers() {
        let s = |proto: &str, state: &str, pid: Option<i32>, peer: Option<(&str, u16)>| {
            crate::model::Socket {
                proto: proto.into(),
                local_addr: "10.0.0.1".into(),
                local_port: 1000,
                peer_addr: peer.map(|(a, _)| a.to_string()),
                peer_port: peer.map(|(_, p)| p),
                state: state.into(),
                pid,
            }
        };
        let units = [(1i32, "nginx.service".to_string()), (2, "postgres.service".into())]
            .into_iter()
            .collect();
        let sockets = vec![
            // nginx talks to one peer four times
            s("tcp", "ESTABLISHED", Some(1), Some(("10.0.0.9", 5432))),
            s("tcp", "ESTABLISHED", Some(1), Some(("10.0.0.9", 5432))),
            s("tcp", "ESTABLISHED", Some(1), Some(("10.0.0.9", 5432))),
            s("tcp", "ESTABLISHED", Some(1), Some(("10.0.1.2", 80))),
            // postgres: udp, no peer
            s("udp", "UNCONNECTED", Some(2), None),
            // LISTEN is --ports' turf — excluded
            s("tcp", "LISTEN", Some(1), None),
            // a dead owner lands on the "-" row
            s("tcp", "ESTABLISHED", Some(99), Some(("9.9.9.9", 4444))),
        ];
        let rows = service_conn_rows(&sockets, &units);
        assert_eq!(rows.len(), 3, "{rows:?}");
        // busiest unit first
        assert_eq!(rows[0].unit, "nginx.service");
        assert_eq!(rows[0].conns, 4);
        assert_eq!(
            rows[0].peers,
            vec![("10.0.0.9:5432".to_string(), 3), ("10.0.1.2:80".to_string(), 1)]
        );
        assert_eq!((rows[1].unit.as_str(), rows[1].conns), ("postgres.service", 1));
        assert!(rows[1].peers.is_empty(), "udp without a peer stays empty");
        // the leftover row sorts last whatever its count
        assert_eq!(rows[2].unit, "-");
        assert_eq!(rows[2].conns, 1);

        let p = Painter::new(false);
        let text = render_service_conns(&rows, &p);
        assert!(text.contains("TOP PEERS") && text.contains("10.0.0.9:5432 ×3"), "{text}");
        let csv = render_service_conns_csv(&rows);
        assert!(csv.lines().nth(1).unwrap().starts_with("nginx.service,4,"), "{csv}");
        let md = render_service_conns_markdown(&rows);
        assert!(md.starts_with("| UNIT | CONNS |"), "{md}");
        assert!(
            render_service_conns(&[], &p).contains("no connections outside LISTEN"),
            "empty machine renders the note"
        );
    }

    #[test]
    fn service_deserializes_from_the_fleet_envelope() {
        // the fleet --services merge feeds peers' /api/services rows
        // through serde: machine fields ride, absent Option fields read
        // None, and host stays unset until the merge tags it
        let row = serde_json::json!({
            "manager": "systemd",
            "name": "nginx.service",
            "state": "active/running",
            "desc": "web server",
            "pid": 7,
            "mem_current": 7340032,
            "cpu_time_us": 19476239407u64,
            "io_by_device": [
                {"device": "vda", "read_bytes": 100, "write_bytes": 200}
            ],
        });
        let s: crate::model::Service = serde_json::from_value(row).unwrap();
        assert_eq!(s.name, "nginx.service");
        assert_eq!(s.pid, Some(7));
        assert_eq!(s.mem_current, Some(7_340_032));
        assert_eq!(s.cpu_time_us, Some(19_476_239_407));
        let devices = s.io_by_device.unwrap();
        assert_eq!(devices[0].device, "vda");
        assert_eq!((devices[0].read_bytes, devices[0].write_bytes), (100, 200));
        assert_eq!(s.host, None);
        // an old peer without the resource fields still parses
        let bare = serde_json::json!({
            "manager": "systemd", "name": "a.service", "state": "failed", "desc": "",
        });
        let s: crate::model::Service = serde_json::from_value(bare).unwrap();
        assert_eq!((s.pid, s.mem_current, s.host), (None, None, None));
    }

    fn sock(
        proto: &str,
        local: &str,
        lport: u16,
        peer: Option<(&str, u16)>,
        state: &str,
        pid: Option<i32>,
    ) -> crate::model::Socket {
        crate::model::Socket {
            proto: proto.into(),
            local_addr: local.into(),
            local_port: lport,
            peer_addr: peer.map(|(a, _)| a.to_string()),
            peer_port: peer.map(|(_, p)| p),
            state: state.into(),
            pid,
        }
    }

    #[test]
    fn conns_drop_listen_attribute_loopback_peers_and_sort_ownerless_last() {
        let sockets = vec![
            // a loopback request/response pair + its listener
            sock("tcp", "127.0.0.1", 52000, Some(("127.0.0.1", 8080)), "ESTABLISHED", Some(100)),
            sock("tcp", "127.0.0.1", 8080, Some(("127.0.0.1", 52000)), "ESTABLISHED", Some(200)),
            sock("tcp", "127.0.0.1", 8080, None, "LISTEN", Some(200)),
            // a remote connection and an ownerless time-wait leftover
            sock("tcp", "10.0.0.5", 33976, Some(("8.8.8.8", 443)), "ESTABLISHED", Some(100)),
            sock("tcp", "10.0.0.5", 40001, Some(("8.8.8.8", 443)), "TIME_WAIT", None),
        ];
        let procs = vec![proc(100, "curl", None, None), proc(200, "nginx", None, None)];
        let rows = collect_conns(&sockets, &procs);
        // LISTEN dropped: 4 rows
        assert_eq!(rows.len(), 4, "{rows:?}");
        // both ends of the loopback pair attributed to each other
        let client = rows.iter().find(|r| r.local.contains(":52000")).unwrap();
        assert_eq!(client.owner, "curl (pid 100)");
        assert_eq!(client.peer_pid, Some(200));
        assert_eq!(client.peer_owner, "nginx (pid 200)");
        let server = rows.iter().find(|r| r.local.contains(":8080")).unwrap();
        assert_eq!(server.peer_pid, Some(100));
        // remote peer stays unattributed
        let remote = rows.iter().find(|r| r.peer.contains("8.8.8.8:443") && r.pid == Some(100)).unwrap();
        assert_eq!(remote.peer_owner, "");
        // ownerless rows sort last
        assert_eq!(rows.last().unwrap().owner, "");
        // don't attribute to yourself: a socket pair within one pid stays quiet
        let solo = collect_conns(
            &[sock(
                "tcp",
                "127.0.0.1",
                9000,
                Some(("127.0.0.1", 9001)),
                "ESTABLISHED",
                Some(100),
            )],
            &procs,
        );
        assert_eq!(solo[0].peer_owner, "");

        let p = Painter::new(false);
        assert!(render_conns(&[], &p).contains("no connections"));
        let table = render_conns(&rows, &p);
        assert!(table.contains("PROTO") && table.contains("OWNER"));
        assert!(table.contains("↔ nginx (pid 200)"), "{table}");

        let csv = render_conns_csv(&rows);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "proto,local,peer,state,pid,owner,peer_pid,peer_owner");
        assert!(
            lines
                .iter()
                .any(|l| l.contains(":52000") && l.ends_with(",200,nginx (pid 200)")),
            "{csv}"
        );

        let md = render_conns_markdown(&rows);
        assert!(md.starts_with("| PROTO | LOCAL | PEER | STATE | PID | OWNER | PEER OWNER |"));
        assert!(md.contains("| nginx (pid 200) |"), "{md}");
    }

    #[test]
    fn conns_by_peer_folds_ports_and_sorts_busiest_first() {
        let sockets = vec![
            sock("tcp", "10.0.0.5", 33976, Some(("8.8.8.8", 443)), "ESTABLISHED", Some(100)),
            sock("tcp", "10.0.0.5", 40001, Some(("8.8.8.8", 443)), "TIME_WAIT", None),
            sock("tcp", "10.0.0.5", 41000, Some(("8.8.4.4", 53)), "ESTABLISHED", Some(100)),
            // unconnected UDP folds under the (no peer) bucket
            sock("udp", "0.0.0.0", 5353, None, "UNCONNECTED", Some(200)),
        ];
        let procs = vec![proc(100, "curl", None, None), proc(200, "mdns", None, None)];
        let rows = collect_conns(&sockets, &procs);
        let peers = collect_conns_by_peer(&rows);
        assert_eq!(peers.len(), 3, "{peers:?}");
        // the two :443 connections fold into one peer, ports stripped
        let dns = peers.iter().find(|p| p.peer == "8.8.4.4").unwrap();
        let gw = peers.iter().find(|p| p.peer == "8.8.8.8").unwrap();
        assert_eq!(gw.conns, 2);
        assert_eq!(gw.established, 1);
        assert_eq!(gw.states.get("TIME_WAIT"), Some(&1));
        assert_eq!(gw.owners, vec!["curl (pid 100)"], "TIME_WAIT unowned adds no owner");
        // busiest first
        assert_eq!(peers[0].peer, "8.8.8.8");
        assert_eq!(dns.conns, 1);
        let none = peers.iter().find(|p| p.peer == "(no peer)").unwrap();
        assert_eq!(none.conns, 1);
        assert_eq!(none.established, 0);

        let p = Painter::new(false);
        assert!(render_conns_by_peer(&[], &p).contains("no connections"));
        let table = render_conns_by_peer(&peers, &p);
        assert!(table.contains("PEER") && table.contains("CONNS") && table.contains("EST"));
        assert!(table.contains("TIME_WAIT 1"), "{table}");
        let csv = render_conns_by_peer_csv(&peers);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "peer,conns,established,states,owners");
        assert!(
            lines.iter().any(|l| l.starts_with("8.8.8.8,2,1,")),
            "{csv}"
        );
        let md = render_conns_by_peer_markdown(&peers);
        assert!(md.starts_with("| PEER | CONNS | EST | STATES | OWNERS |"), "{md}");
    }

    #[test]
    fn csv_and_markdown_render_header_plus_rows() {
        let procs = vec![proc(7, "nginx", Some(1.5), Some(2048))];
        let csv = render_csv(&procs);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "pid,ppid,user,cpu_pct,rss_mb,state,age,name,command");
        assert!(lines[1].starts_with("7,,"));
        assert!(lines[1].contains("1.5"));
        assert!(lines[1].contains("2"), "2048 KiB → 2 MB");
        assert!(lines[1].contains("nginx --flag"));
        let md = render_markdown(&procs);
        assert!(md.starts_with("| PID | PPID | USER | CPU% | RSS MB | STATE | AGE | NAME | COMMAND |"));
        assert!(md.contains("| 7 |"));
        assert!(md.contains("| 1.5 |"));
    }

    #[test]
    fn markdown_escapes_pipes_in_commands() {
        let mut p = proc(1, "sh", None, None);
        p.cmdline = vec!["sh".into(), "-c".into(), "a | b".into()];
        let md = render_markdown(std::slice::from_ref(&p));
        assert!(md.contains("a \\| b"), "{md}");
    }

    #[test]
    fn top_ranks_by_metric_and_drops_unmeasured() {
        use crate::cli::TopMetric;
        let painter = Painter::new(false);
        let procs = vec![
            proc(1, "low", Some(0.5), Some(1024)),
            proc(2, "high", Some(9.0), Some(8192)),
            proc(3, "unknown", None, None),
        ];
        let out = render_top(&procs, TopMetric::Cpu, 10, None, None, None, &painter);
        let high = out.find("high").unwrap();
        let low = out.find("low").unwrap();
        assert!(high < low, "9.0 ranks above 0.5:\n{out}");
        assert!(!out.contains("unknown"), "unmeasured processes drop out");
        // count caps the rows
        let out2 = render_top(&procs, TopMetric::Cpu, 1, None, None, None, &painter);
        assert!(out2.contains("high"));
        assert!(!out2.contains("low"), "count=1 keeps only the best");
        // fd without a counts map → nothing to rank, note explains
        let out3 = render_top(&procs, TopMetric::Fd, 10, None, None, None, &painter);
        assert!(out3.contains("no fd counts"));
        // io never measured → platform note
        let out4 = render_top(&procs, TopMetric::Io, 10, None, None, None, &painter);
        assert!(out4.contains("no per-process I/O counters"));
    }

    #[test]
    fn top_fd_uses_the_counts_map() {
        use crate::cli::TopMetric;
        use std::collections::HashMap;
        let painter = Painter::new(false);
        let procs = vec![proc(1, "a", None, None), proc(2, "b", None, None)];
        let mut fds = HashMap::new();
        fds.insert(1, 4u64);
        fds.insert(2, 900u64);
        let out = render_top(&procs, TopMetric::Fd, 10, Some(&fds), None, None, &painter);
        let b = out.find("b").unwrap();
        let a = out.find("a").unwrap();
        assert!(b < a, "900 fds ranks above 4:\n{out}");
    }

    #[test]
    fn html_report_escapes_and_bars() {
        let mut p = proc(1, "<script>", Some(50.0), Some(4096));
        p.cmdline = vec!["x".into(), "&y".into()];
        let html = render_html_report(std::slice::from_ref(&p));
        assert!(!html.contains("<script>"), "name is escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&amp;y"));
        assert!(html.contains("width:100%"), "max-cpu row gets a full bar");
        assert!(html.contains("Top CPU"));
        assert!(html.contains("1 processes"));
    }

    #[test]
    fn top_mem_reads_bytes_and_the_user_board_rolls_up() {
        // mem_kb is KB in the table; the board renders through fmt_bytes,
        // so the value arrives pre-scaled (a KB number fed straight in
        // used to read 1024× small)
        let mk = |pid: i32, user: Option<&str>, mem_kb: Option<u64>, name: &str| Process {
            pid,
            name: name.into(),
            user: user.map(|u| u.into()),
            mem_kb,
            ..Default::default()
        };
        let root_big = mk(1, Some("root"), Some(307_200), "pg_basebackup"); // 300M
        let root_small = mk(2, Some("root"), Some(102_400), "sshd"); // 100M
        let web = mk(3, Some("web"), Some(51_200), "nginx"); // 50M
        let p = Painter::new(false);
        let out = render_top(
            &[root_big.clone(), root_small.clone(), web.clone()],
            crate::cli::TopMetric::Mem,
            10,
            None,
            None,
            None,
            &p,
        );
        assert!(out.contains("300.0M"), "{out}");

        // --by-user: root's two processes sum to 400M and the row names
        // the biggest single contributor
        let rows = rank_by_user(
            &[root_big.clone(), root_small, web],
            crate::cli::TopMetric::Mem,
            10,
            None,
            None,
            None,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].user, "root");
        assert_eq!(rows[0].value, 400.0 * 1024.0 * 1024.0);
        assert_eq!(rows[0].procs, 2);
        assert!(rows[0].top_command.contains("pg_basebackup"), "{rows:?}");
        assert_eq!(rows[1].user, "web");
        let board = render_top_by_user(&rows, crate::cli::TopMetric::Mem, &p);
        assert!(board.contains("400.0M") && board.contains("PROCS"), "{board}");

        // --by-user --csv keeps raw bytes and no host column on a local board
        let csv = render_top_by_user_csv(&rows);
        assert!(csv.lines().nth(1).unwrap().starts_with(",root,419430400,"), "{csv}");

        // markdown: no HOST column on a local board
        let md = render_top_by_user_markdown(&rows, crate::cli::TopMetric::Mem);
        assert!(md.starts_with("| USER | VALUE | PROCS | TOP PROC |"), "{md}");
        // markdown: no HOST column on a local board
        let md = render_top_by_user_markdown(&rows, crate::cli::TopMetric::Mem);
        assert!(md.starts_with("| USER | VALUE | PROCS | TOP PROC |"), "{md}");

        // age is non-additive: the row takes the oldest process, not a sum
        let now = crate::util::now_unix();
        let mut a = mk(4, Some("root"), None, "young");
        let mut b = mk(5, Some("root"), None, "old");
        a.started = Some(now - 100);
        b.started = Some(now - 500);
        let ages = rank_by_user(&[a, b], crate::cli::TopMetric::Age, 10, None, None, None);
        assert_eq!(ages.len(), 1);
        assert!((ages[0].value - 500.0).abs() < 2.0, "{ages:?}");
        assert!(ages[0].top_command.contains("old"), "{ages:?}");
    }

    #[test]
    fn render_top_names_the_host_on_a_fleet_board() {
        let mk = |pid: i32, host: Option<&str>, cpu: Option<f64>, name: &str| Process {
            pid,
            name: name.into(),
            host: host.map(|h| h.into()),
            cpu,
            ..Default::default()
        };
        // two machines' tables merged: equal-cpu ties read host-then-pid,
        // not arrival order
        let procs = vec![
            mk(1, Some("hostB"), Some(30.0), "web-b"),
            mk(2, Some("hostA"), Some(30.0), "web-a"),
            mk(3, Some("hostA"), Some(90.0), "db-a"),
            mk(4, None, Some(5.0), "local"),
        ];
        let p = Painter::new(false);
        let out = render_top(
            &procs,
            crate::cli::TopMetric::Cpu,
            10,
            None,
            None,
            None,
            &p,
        );
        assert!(out.contains("HOST"), "header gains HOST: {out}");
        // ranks first (90 db-a), then the tie: hostA pid2 before hostB pid1
        let lines: Vec<&str> = out.lines().collect();
        let db = lines.iter().position(|l| l.contains("db-a")).unwrap();
        let a = lines.iter().position(|l| l.contains("web-a")).unwrap();
        let b = lines.iter().position(|l| l.contains("web-b")).unwrap();
        assert!(db < a && a < b, "{out}");
        assert!(lines[db].contains("hostA"), "{out}");
        // a local-only table (no hosts) renders exactly as before — no
        // HOST column, no width drift
        let local = vec![mk(1, None, Some(9.0), "solo")];
        let out = render_top(
            &local,
            crate::cli::TopMetric::Cpu,
            10,
            None,
            None,
            None,
            &p,
        );
        assert!(!out.contains("HOST"), "{out}");
    }

    #[test]
    fn render_markdown_opens_with_host_on_fleet_rows() {
        let mk = |pid: i32, host: Option<&str>| Process {
            pid,
            name: format!("p{pid}"),
            host: host.map(|h| h.into()),
            ..Default::default()
        };
        let fleet = vec![mk(1, Some("a")), mk(2, None)];
        let md = render_markdown(&fleet);
        assert!(md.starts_with("| HOST | PID |"), "{md}");
        assert!(md.contains("| a | 1 |"), "{md}");
        // local rows keep the classic header
        assert!(render_markdown(&[mk(1, None)]).starts_with("| PID | PPID | USER |"));
    }

    #[test]
    fn render_csv_carries_the_host_in_line_on_fleet_rows() {
        let mk = |pid: i32, host: Option<&str>| Process {
            pid,
            name: format!("p{pid}"),
            host: host.map(|h| h.into()),
            ..Default::default()
        };
        let fleet = vec![mk(1, Some("a")), mk(2, Some("b")), mk(3, Some("a"))];
        let csv = render_csv(&fleet);
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().unwrap(),
            "host,pid,ppid,user,cpu_pct,rss_mb,state,age,name,command"
        );
        assert!(lines.next().unwrap().starts_with("a,1,"), "{csv}");
        assert!(lines.next().unwrap().starts_with("b,2,"), "{csv}");
        // a local table keeps the classic header (no dead host column)
        let local = vec![mk(1, None)];
        assert!(render_csv(&local).starts_with("pid,ppid,user,"));
    }

    #[test]
    fn render_top_threads_and_conn() {
        use crate::cli::TopMetric;
        let painter = Painter::new(false);
        let mut a = proc(1, "a", None, None);
        a.threads = Some(4);
        let mut b = proc(2, "b", None, None);
        b.threads = Some(64);
        let out = render_top(&[a, b], TopMetric::Threads, 10, None, None, None, &painter);
        let b = out.find("b").unwrap();
        let a = out.find("a").unwrap();
        assert!(b < a, "64 threads ranks above 4:\n{out}");
        assert!(out.contains("THR"));

        use std::collections::HashMap;
        let mut conns = HashMap::new();
        conns.insert(2, 40u64);
        let procs = vec![proc(1, "a", None, None), proc(2, "b", None, None)];
        let out = render_top(&procs, TopMetric::Conn, 10, None, None, Some(&conns), &painter);
        let b = out.find("b").unwrap();
        let a = out.find("a").unwrap();
        assert!(b < a, "40 conns ranks above unlisted:\n{out}");
        assert!(out.contains("CONNS"));
    }

    #[test]
    fn render_sys_text_csv_and_markdown() {
        let painter = Painter::new(false);
        let stats = crate::platform::SystemStats {
            cpu_percent: Some(37.25),
            cores: vec![10.0, 95.0],
            mem_used_mb: Some(6000),
            mem_total_mb: Some(16000),
            mem_avail_mb: Some(10_000),
            swap_used_mb: Some(512),
            swap_total_mb: Some(4096),
            load1: Some(0.42),
            load5: Some(0.35),
            load15: Some(0.30),
            psi: Some(crate::platform::PsiStats {
                cpu_some: 1.2,
                cpu_full: 0.0,
                mem_some: 0.4,
                mem_full: 0.0,
                io_some: 3.1,
                io_full: 12.5,
            }),
            temp: Some(("acpitz".into(), 54.0)),
            retrans_segs: Some(4242),
            oom_kills: Some(2),
            gpus: vec![crate::gpu::GpuSample {
                id: "0".into(),
                name: "NVIDIA A100".into(),
                util_pct: Some(85.0),
                mem_used_mb: 40_960,
                mem_total_mb: 81_920,
                temp_c: Some(67.0),
            }],
            disks: vec![crate::platform::DiskIoSample {
                device: "vda".into(),
                busy_pct: Some(87.4),
                in_flight: 3,
                read_iops: Some(120.0),
                write_iops: Some(45.0),
            }],
        };
        let frame = SysFrame {
            stats,
            mounts: vec![crate::platform::MountUsage {
                target: "/".into(),
                total_mb: 51_200,
                used_mb: 50_000,
                inodes_used: Some(460_000),
                inodes_total: Some(512_000),
            }],
            nics: vec![("eth0".into(), 12.5, 1.25), ("eth1".into(), 0.0, 0.0)],
            procs: 214,
            zombies: 2,
            dstates: 1,
            failed_units: vec!["ipmi.service".into(), "lightdm.service".into(), "plymouth-quit.service".into()],
            service_mems: vec![(
                "leaky.service".into(),
                768 * 1024 * 1024,
                19_476_239_407,
                4 * 1024 * 1024 * 1024,
                6,
            )],
            deleted_files: vec![crate::platform::DeletedFile {
                pid: 900,
                name: "rsyslogd".into(),
                path: "/var/log/journal.log".into(),
                size_mb: 512,
            }],
            deleted_total_mb: 512,
        };
        let text = render_sys(&frame, &painter);
        assert!(text.contains("cpu   37.2%"), "{text}");
        assert!(text.contains("cores: 10 95"));
        assert!(text.contains("swap"));
        assert!(text.contains("load  0.42 0.35 0.30"));
        assert!(text.contains("procs 214"));
        // the state waterlines ride the procs line only when nonzero, and
        // the failed units get their own red line (the fixture arms all
        // three: 2 zombies, 1 stuck in D, 3 failed units elided to three)
        assert!(text.contains("procs 214 · 2 zombies · 1 stuck in D"), "{text}");
        assert!(
            text.contains("failed ipmi.service, lightdm.service, plymouth-quit.service"),
            "{text}"
        );
        // the services line: the trio mem/cpu-time/io, biggest few, dim
        assert!(
            text.contains("services leaky.service 768.0M · 5h 24m · 4.0G · 6c"),
            "{text}"
        );
        assert!(text.contains("disk  /"), "fullest mount first: {text}");
        assert!(text.contains("net   eth0"));
        assert!(text.contains("temp  acpitz 54°C"));
        // the disk cell shows the inode share once it runs hot (fixture:
        // 90% of the inode table used) — the tiny-files signature df % can't show
        assert!(text.contains("inodes 89"), "{text}");
        // the deleted line: 512 MB held — yellow (below the GB-class red)
        assert!(
            text.contains("deleted 1 file(s) holding 512.0M — /var/log/journal.log (pid 900)"),
            "{text}"
        );
        // the gpu row: memory share first, temp + util beside; 50% share
        // stays plain
        assert!(
            text.contains("gpu 0 (NVIDIA A100) 67°C · 40960/81920 MB (50%) 85% util"),
            "{text}"
        );
        assert!(text.contains("psi   cpu 1.2/0.0"));
        // per-device IO under the space bars: busiest device with busy%,
        // queue depth and the IOPS tail; past 80% busy it goes red
        assert!(text.contains("io    vda 87% q3 120r/45w"), "{text}");

        let csv = render_sys_csv(&frame);
        let mut lines = csv.lines();
        let header = lines.next().unwrap();
        let row = lines.next().unwrap();
        assert_eq!(header.split(',').count(), row.split(',').count(), "{csv}");
        assert!(header.starts_with("cpu_pct,mem_used_mb"));
        // the state waterlines ride the flat row: counts (failed units as
        // a count — the names live in the text view and the json commands)
        assert!(
            header.contains("zombies,dstate,failed_units"),
            "{header}"
        );
        assert!(row.starts_with("37.2,6000,10000,16000,512,4096,0.42,0.35,0.30,214,"));
        assert!(row.contains("97.7"), "disk used pct: {row}");
        assert!(row.contains("87.4"), "busiest device busy pct: {row}");
        // the service pairs land in the flat cells: top unit + its MB
        assert!(row.contains(",leaky.service,768,"), "service cells: {row}");
        assert!(row.ends_with(",54.0,acpitz,12.5"), "temp/psi tail: {row}");

        let md = render_sys_markdown(&frame);
        assert!(md.starts_with("| CPU_PCT |"));
        assert!(md.contains("DISK_BUSY_PCT"));
        assert!(md.contains("ZOMBIES"));
        assert!(md.contains("DSTATE"));
        assert!(md.contains("FAILED_UNITS"));
        assert!(md.contains("| 37.2 | 6000 |"));
    }

    #[test]
    fn render_top_net_ranks_and_formats_rates() {
        use crate::cli::TopMetric;
        let painter = Painter::new(false);
        let mut hist = crate::history::History::new();
        let mut sweep = std::collections::HashMap::new();
        sweep.insert(1, 1_000_000u64);
        sweep.insert(2, 9_000_000u64);
        hist.update_net(&sweep);
        std::thread::sleep(std::time::Duration::from_millis(60));
        sweep.insert(1, 9_000_000);
        sweep.insert(2, 10_000_000);
        hist.update_net(&sweep);
        let procs = vec![proc(1, "a", None, None), proc(2, "b", None, None)];
        let out = render_top(&procs, TopMetric::Net, 10, None, Some(&hist), None, &painter);
        // pid 2 moved ~16MB/s, pid 1 ~133MB/s — a tops the board
        let a = out.find("a").unwrap();
        let b = out.find("b").unwrap();
        assert!(a < b, "higher rate ranks first:\n{out}");
        assert!(out.contains("NET"));
        assert!(out.contains("/s"), "rate formatting: {out}");
        // no sweep data at all → the explanatory note
        let empty = crate::history::History::new();
        let out = render_top(&procs, TopMetric::Net, 10, None, Some(&empty), None, &painter);
        assert!(out.contains("needs ss(8) on PATH"), "{out}");
    }

    #[test]
    fn render_sys_handles_missing_sections() {
        // a platform reporting nothing renders dashes, not panics
        let painter = Painter::new(false);
        let frame = SysFrame {
            stats: crate::platform::SystemStats::default(),
            mounts: Vec::new(),
            nics: Vec::new(),
            procs: 0,
            zombies: 0,
            dstates: 0,
            failed_units: Vec::new(),
            service_mems: Vec::new(),
            deleted_files: Vec::new(),
            deleted_total_mb: 0,
        };
        let text = render_sys(&frame, &painter);
        assert!(text.contains("cpu   -"));
        assert!(text.contains("mem   -"));
        assert!(text.contains("load  -   procs 0"));
        assert!(!text.contains("disk"), "{text}");
        assert!(!text.contains("net "), "{text}");
        let csv = render_sys_csv(&frame);
        assert!(csv.lines().nth(1).unwrap().starts_with(",,,,"));
    }
    #[test]
    fn alert_rules_file_covers_the_metric_vocabulary() {
        let yaml = alert_rules_yaml();
        let alerts = yaml.matches("      - alert:").count();
        assert!(alerts >= 10, "{alerts} rules");
        // every rule carries the four mandatory sections
        for block in yaml.split("      - alert:").skip(1) {
            assert!(block.contains("expr: >-"), "{block}");
            assert!(block.contains("for:"), "{block}");
            assert!(block.contains("severity:"), "{block}");
            assert!(block.contains("summary:"), "{block}");
            assert!(block.contains("description: >-"), "{block}");
            // block-scalar content must sit deeper than its key line
            for (key, deeper) in [("expr: >-", 10), ("description: >-", 12)] {
                if let Some(i) = block.find(key) {
                    let after = &block[i + key.len()..];
                    let line = after.lines().nth(1).unwrap_or("");
                    assert!(
                        line.starts_with(&" ".repeat(deeper)) && !line.starts_with(&" ".repeat(deeper + 1)),
                        "content after {key} sits at the wrong indent: {line:?}"
                    );
                }
            }
        }
        // YAML folds block scalars with single spaces — no tabs anywhere
        assert!(!yaml.contains('\t'), "tabs would break the YAML");
        // the whole /metrics vocabulary the sentinels watch is alertable
        for probe in [
            "witr_machine_cpu_percent",
            "witr_machine_load1",
            "witr_machine_mem_available_bytes",
            "witr_machine_swap_used_bytes",
            "witr_machine_psi_stall_percent",
            "witr_machine_tcp_retransmissions_total",
            "witr_machine_nic_drop_total",
            "witr_process_count",
            "witr_container_throttled_seconds_total",
            "witr_container_oom_kills_total",
            "witr_process_start_time_seconds",
            "witr_machine_disk_busy_percent",
            "witr_machine_temp_celsius",
            "witr_machine_fs_used_percent",
            "witr_machine_zombie_count",
            "witr_machine_oom_kills_total",
            "witr_machine_dstate_count",
            "witr_machine_failed_units",
            "witr_service_memory_bytes",
            "witr_service_cpu_time_seconds_total",
            "witr_service_io_bytes_total",
            "witr_machine_fs_inode_used_percent",
            "witr_machine_gpu_memory_total_bytes",
            "witr_machine_deleted_reclaimable_bytes",
            "witr_container_cpu_percent",
            "witr_container_mem_total_bytes",
            "witr_machine_disk_eta_hours",
            "witr_machine_mem_eta_hours",
        ] {
            assert!(yaml.contains(probe), "{probe} has a rule:\n{yaml}");
        }
        // the one quoted-label PromQL survives the folding intact
        assert!(
            yaml.contains("witr_machine_psi_stall_percent{kind=\"full\"}"),
            "{yaml}"
        );
    }

    #[test]
    fn grafana_dashboard_is_import_ready() {
        let doc = grafana_dashboard();
        assert_eq!(doc["title"], "witr-rs overview");
        assert_eq!(doc["schemaVersion"], 39);
        assert_eq!(doc["templating"]["list"][0]["name"], "datasource");
        let panels = doc["panels"].as_array().unwrap();
        assert!(panels.len() >= 15, "{} panels", panels.len());
        let ids: std::collections::HashSet<u32> = panels
            .iter()
            .filter_map(|p| p["id"].as_u64().map(|i| i as u32))
            .collect();
        assert_eq!(ids.len(), panels.len(), "panel ids unique");
        let mut exprs: Vec<&str> = Vec::new();
        for p in panels {
            assert!(p["title"].is_string());
            assert!(
                p["datasource"]["uid"] == "${datasource}",
                "every panel rides the template variable"
            );
            let targets = p["targets"].as_array().unwrap();
            assert!(!targets.is_empty(), "panel has targets");
            for t in targets {
                assert!(t["expr"].is_string());
                exprs.push(t["expr"].as_str().unwrap());
            }
        }
        // the whole /metrics vocabulary the sentinels watch is representable
        for probe in [
            "witr_machine_cpu_percent",
            "witr_machine_swap_used_bytes",
            "witr_machine_psi_stall_percent",
            "witr_machine_tcp_retransmissions_total",
            "witr_machine_nic_drop_total",
            "witr_container_throttled_seconds_total",
            "witr_container_oom_kills_total",
            "witr_process_cpu_percent",
            "witr_machine_disk_busy_percent",
            "witr_machine_disk_iops",
            "witr_machine_fs_used_percent",
            "witr_machine_fs_inode_used_percent",
            "witr_machine_temp_celsius",
            "witr_machine_gpu_utilization_percent",
            "witr_machine_gpu_memory_used_bytes",
        ] {
            assert!(
                exprs.iter().any(|e| e.contains(probe)),
                "{probe} has a panel: {exprs:?}"
            );
        }
    }
}
