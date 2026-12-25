//! `--serve [HOST]:PORT`: a Prometheus text-format endpoint (/metrics) and
//! a small JSON API — /api/ps (process table), /api/ports (listeners),
//! /api/tree (nested forest), /api/top?metric=&n= (ranked slice),
//! /api/services (service-manager units), /api/conns (sockets outside
//! LISTEN with owner + loopback peer attribution), all in the same
//! versioned envelopes the CLI prints. Every scrape samples the
//! process table fresh — no background
//! sampler, no interval to tune; scrape frequency IS the sample rate.
//! The one exception is /api/events (Server-Sent Events): a 5s delta
//! sampler arms lazily on the first hit and streams the process
//! started/exited/restarted edges.
//! Container series and the /api/containers + dashboard container table
//! ride a background snapshot (enumerate + cgroup pressure + the
//! `stats --no-stream` sweep, merged into full rows, refreshed at most
//! every 30s) — scrapes never block on a runtime CLI.
//!
//! Hand-rolled on std::net (one thread per connection, sequential reads)
//! so the binary keeps zero extra dependencies. Cardinality stays bounded:
//! per-process gauges cover the union of the top-20 CPU and top-20 RSS
//! processes (including cumulative IO read/write counters — `rate()` them
//! for throughput), plus the machine totals; port gauges are one series per
//! listening (proto, port).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;

use crate::model::{Pid, Process};
use crate::platform::Platform;

/// How many processes get per-process series, per metric (the union of the
/// two sets is exported — keeps label cardinality predictable).
const TOP_N: usize = 20;

/// Parse a `--serve` value: `[HOST]:PORT` or a bare PORT (host defaults to
/// 127.0.0.1 — metrics may name processes; don't broadcast by default).
pub fn parse_addr(spec: &str) -> Option<String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    if let Ok(port) = spec.parse::<u16>() {
        return Some(format!("127.0.0.1:{port}"));
    }
    // reject obvious garbage early; the real check is TcpListener::bind
    (spec.contains(':') && !spec.ends_with(':')).then(|| spec.to_string())
}

/// Metric labels escape: backslash, quote and newline (Prometheus label
/// value rules).
fn label_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// The `/` dashboard: a self-contained, zero-JS HTML view of the machine —
/// gauges (cpu / memory / load / procs), the top-10 CPU and RSS tables,
/// the container table (from the background snapshot) and the current
/// listeners, auto-refreshed by a meta tag. Every request samples fresh,
/// same as /metrics; the cpu gauge is a delta between requests, so the
/// very first view of a cold server shows "–" until the second refresh.
fn dashboard_html(platform: &dyn Platform, containers: &[crate::model::Container]) -> String {
    let esc = crate::render::html_escape;
    let procs = platform.list_processes().unwrap_or_default();
    let stats = platform.system_stats().unwrap_or_default();
    let listeners = {
        let socks = platform.list_sockets().unwrap_or_default();
        let mut ls = crate::snapshot::to_listeners(&socks, &procs);
        ls.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
        ls
    };
    let top_cpu: Vec<&Process> = {
        let mut v: Vec<&Process> = procs.iter().filter(|p| p.cpu.is_some()).collect();
        v.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
        v.truncate(10);
        v
    };
    let top_mem: Vec<&Process> = {
        let mut v: Vec<&Process> = procs.iter().filter(|p| p.mem_kb.is_some()).collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.mem_kb));
        v.truncate(10);
        v
    };

    let mut out = String::with_capacity(24 * 1024);
    out.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"refresh\" content=\"5\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>witr-rs · dashboard</title>\n\
         <style>\n\
         body{font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;\
         margin:24px;color:#1c1c1c;background:#fafafa}\n\
         h1{font-size:19px;margin:0 0 2px}h2{font-size:13px;margin:22px 0 6px;color:#555;\
         text-transform:uppercase;letter-spacing:.05em}\n\
         .sub{color:#777;font-size:12px;margin-bottom:14px}.sub a{color:#0366d6}\n\
         .tiles{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:6px}\n\
         .tile{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:10px 14px;min-width:130px}\n\
         .tile .k{font-size:11px;color:#777;text-transform:uppercase;letter-spacing:.05em}\n\
         .tile .v{font-size:22px;font-variant-numeric:tabular-nums;margin-top:2px}\n\
         .tile .bar{height:5px;border-radius:3px;background:#e6e6e6;margin-top:7px;overflow:hidden}\n\
         .tile .bar i{display:block;height:100%;background:#4a8f57}\n\
         table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e3e3e3}\n\
         th,td{padding:5px 10px;text-align:left;border-bottom:1px solid #eee;\
         font-variant-numeric:tabular-nums;font-size:13px}\n\
         th{background:#f4f4f4;font-weight:600;font-size:11px;text-transform:uppercase;\
         letter-spacing:.04em;color:#555}\n\
         td.cmd{color:#666;max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n\
         .hot{color:#b02a2a}.warm{color:#9a6b00}\n\
         </style></head><body>\n",
    );
    let _ = writeln!(
        out,
        "<h1>witr-rs dashboard</h1>\n\
         <div class=\"sub\">{} · {} process(es) · auto-refreshes every 5s · APIs: \
         <a href=\"/metrics\">/metrics</a> <a href=\"/api/ps\">/api/ps</a> \
         <a href=\"/api/ports\">/api/ports</a> <a href=\"/api/conns\">/api/conns</a> \
         <a href=\"/api/tree\">/api/tree</a> <a href=\"/api/services\">/api/services</a> \
         <a href=\"/api/events\">/api/events</a> \
         <a href=\"/api/top?metric=cpu&amp;n=10\">/api/top</a></div>",
        esc(&crate::util::fmt_time(crate::util::now_unix())),
        procs.len(),
    );

    // gauge tiles
    let tile = |k: &str, v: String, pct: Option<f64>| -> String {
        let bar = pct
            .map(|p| {
                let w = p.clamp(0.0, 100.0);
                let cls = if p >= 90.0 { "hot" } else { "" };
                format!(
                    "<div class=\"bar\"><i class=\"{cls}\" style=\"width:{w:.0}%\"></i></div>"
                )
            })
            .unwrap_or_default();
        format!("<div class=\"tile\"><div class=\"k\">{}</div><div class=\"v\">{}</div>{bar}</div>", esc(k), v)
    };
    let cpu_v = stats
        .cpu_percent
        .map(|c| format!("{c:.1}<span style=\"font-size:12px\">%</span>"))
        .unwrap_or_else(|| "–".into());
    let mem_v = match (stats.mem_used_mb, stats.mem_total_mb) {
        (Some(u), Some(t)) if t > 0 => format!(
            "{}<span style=\"font-size:12px\"> / {}</span>",
            esc(&crate::util::fmt_bytes(u * 1024 * 1024)),
            esc(&crate::util::fmt_bytes(t * 1024 * 1024))
        ),
        _ => "–".into(),
    };
    let load_v = stats
        .load1
        .map(|l| format!("{l:.2}"))
        .unwrap_or_else(|| "–".into());
    out.push_str("<div class=\"tiles\">");
    out.push_str(&tile("cpu", cpu_v, stats.cpu_percent));
    out.push_str(&tile(
        "memory",
        mem_v,
        stats
            .mem_used_mb
            .zip(stats.mem_total_mb)
            .and_then(|(u, t)| {
                if t > 0 {
                    Some(u as f64 / t as f64 * 100.0)
                } else {
                    None
                }
            }),
    ));
    out.push_str(&tile("load (1m)", load_v, None));
    out.push_str(&tile("processes", procs.len().to_string(), None));
    if let Some((label, c)) = &stats.temp {
        out.push_str(&tile(
            &format!("temp · {label}"),
            format!("{c:.0}°C"),
            None,
        ));
    }
    if let Some(psi) = &stats.psi {
        let worst = psi.worst_full();
        out.push_str(&tile(
            "psi full (worst)",
            format!("{worst:.1}<span style=\"font-size:12px\">%</span>"),
            None,
        ));
    }
    // the state waterlines the machine sentinels watch — tiles only when
    // they read nonzero (zero dead width), failed units when systemd has
    // any; a quiet machine shows exactly the base tiles
    let zombies = procs
        .iter()
        .filter(|p| p.state.as_deref() == Some("Z"))
        .count();
    if zombies > 0 {
        out.push_str(&tile("zombies", zombies.to_string(), None));
    }
    let dstates = procs
        .iter()
        .filter(|p| matches!(p.state.as_deref(), Some("D") | Some("U")))
        .count();
    if dstates > 0 {
        out.push_str(&tile(
            "stuck in D",
            dstates.to_string(),
            Some(dstates.min(10) as f64 * 10.0),
        ));
    }
    if let Some(units) = platform.failed_units() {
        if !units.is_empty() {
            let mut v = format!(
                "{}<span style=\"font-size:12px\"> unit{}",
                units.len(),
                if units.len() == 1 { "" } else { "s" }
            );
            v.push_str("</span>");
            out.push_str(&tile("failed", v, None));
        }
    }
    // whole-GPU tiles: the hottest memory share, only when hardware
    // answers (zero dead width)
    if !stats.gpus.is_empty() {
        let mut gs: Vec<&crate::gpu::GpuSample> = stats.gpus.iter().collect();
        gs.sort_by(|a, b| {
            let sa = a.mem_used_mb * 100 / a.mem_total_mb.max(1);
            let sb = b.mem_used_mb * 100 / b.mem_total_mb.max(1);
            sb.cmp(&sa)
        });
        let g = gs[0];
        let pct = g.mem_used_mb * 100 / g.mem_total_mb.max(1);
        let cls = if pct >= 90 { "hot" } else if pct >= 75 { "warm" } else { "" };
        out.push_str(&format!(
            "<div class=\"tile\"><div class=\"k\">gpu {} · {}</div><div class=\"v\">{pct}<span style=\"font-size:12px\">% mem</span></div><div class=\"bar\"><i class=\"{cls}\" style=\"width:{pct}\"></i></div></div>",
            esc(&g.id),
            esc(&g.name),
        ));
    }
    // whole-GPU tiles: the hottest memory share, only when hardware
    // answers (zero dead width)
    if !stats.gpus.is_empty() {
        let mut gs: Vec<&crate::gpu::GpuSample> = stats.gpus.iter().collect();
        gs.sort_by(|a, b| {
            let sa = a.mem_used_mb * 100 / a.mem_total_mb.max(1);
            let sb = b.mem_used_mb * 100 / b.mem_total_mb.max(1);
            sb.cmp(&sa)
        });
        let g = gs[0];
        let pct = g.mem_used_mb * 100 / g.mem_total_mb.max(1);
        let cls = if pct >= 90 { "hot" } else if pct >= 75 { "warm" } else { "" };
        out.push_str(&format!(
            "<div class=\"tile\"><div class=\"k\">gpu {} · {}</div><div class=\"v\">{pct}<span style=\"font-size:12px\">% mem</span></div><div class=\"bar\"><i class=\"{cls}\" style=\"width:{pct}\"></i></div></div>",
            esc(&g.id),
            esc(&g.name),
        ));
    }
    out.push_str("</div>\n");

    let head = "<tr><th>PID</th><th>USER</th><th>NAME</th><th>COMMAND</th><th>VALUE</th></tr>";
    let row = |p: &Process, v: String, cls: &str| -> String {
        format!(
            "<tr><td>{}</td><td>{}</td><td><b>{}</b></td><td class=\"cmd\">{}</td><td class=\"{cls}\">{}</td></tr>",
            p.pid,
            esc(p.user.as_deref().unwrap_or("-")),
            esc(&p.name),
            esc(&p.command_line()),
            v,
        )
    };
    let _ = writeln!(out, "<h2>top cpu</h2><table>{head}");
    for p in &top_cpu {
        out.push_str(&row(
            p,
            format!("{:.1}%", p.cpu.unwrap_or(0.0)),
            if p.cpu.unwrap_or(0.0) >= 80.0 { "hot" } else { "" },
        ));
    }
    out.push_str("</table>\n");
    let _ = writeln!(out, "<h2>top memory</h2><table>{head}");
    for p in &top_mem {
        out.push_str(&row(
            p,
            crate::util::fmt_bytes(p.mem_kb.unwrap_or(0) * 1024),
            "",
        ));
    }
    out.push_str("</table>\n");

    // per-device IO — the same busy%/queue/IOPS picture the sys page and
    // TUI render, busiest first; busy% needs a previous tick to diff
    // against, so the first view after startup shows in-flight only
    if !stats.disks.is_empty() {
        let mut ds: Vec<&crate::platform::DiskIoSample> = stats.disks.iter().collect();
        ds.sort_by(|a, b| {
            b.busy_pct
                .partial_cmp(&a.busy_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let _ = writeln!(
            out,
            "<h2>disk io</h2><table><tr><th>DEVICE</th><th>BUSY</th><th>IN FLIGHT</th><th>READ IOPS</th><th>WRITE IOPS</th></tr>"
        );
        for d in ds.iter().take(8) {
            let (busy, cls) = match d.busy_pct {
                Some(b) => (
                    format!("{b:.0}<span style=\"font-size:12px\">%</span>"),
                    if b >= 80.0 {
                        "hot"
                    } else if b >= 50.0 {
                        "warm"
                    } else {
                        ""
                    },
                ),
                None => ("–".to_string(), ""),
            };
            let _ = writeln!(
                out,
                "<tr><td><b>{}</b></td><td class=\"{cls}\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&d.device),
                busy,
                d.in_flight,
                d.read_iops
                    .map(|v| format!("{v:.0}"))
                    .unwrap_or_else(|| "–".into()),
                d.write_iops
                    .map(|v| format!("{v:.0}"))
                    .unwrap_or_else(|| "–".into()),
            );
        }
        out.push_str("</table>\n");
    }

    if !containers.is_empty() {
        let _ = writeln!(
            out,
            "<h2>containers</h2><table><tr><th>NAME</th><th>STATE</th><th>CPU%</th><th>MEM</th><th>LIMIT</th><th>OOM</th></tr>"
        );
        for c in containers {
            let oom = match c.oom_kills {
                Some(n) if n > 0 => format!("<span class=\"hot\">{n}</span>"),
                Some(_) => "0".into(),
                None => "-".into(),
            };
            let _ = writeln!(
                out,
                "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&c.name),
                esc(&c.state),
                c.cpu_pct
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "–".into()),
                c.mem_used_mb
                    .map(|m| esc(&crate::util::fmt_bytes(m * 1024 * 1024)))
                    .unwrap_or_else(|| "–".into()),
                c.mem_total_mb
                    .map(|m| esc(&crate::util::fmt_bytes(m * 1024 * 1024)))
                    .unwrap_or_else(|| "–".into()),
                oom,
            );
        }
        out.push_str("</table>\n");
    }
    let _ = writeln!(
        out,
        "<h2>listeners</h2><table><tr><th>PORT</th><th>PROTO</th><th>SCOPE</th><th>OWNER(S)</th></tr>"
    );
    for l in &listeners {
        let scope = l.scope();
        let scope_cls = match scope {
            "internet" => "hot",
            "loopback" => "",
            _ => "warm",
        };
        let _ = writeln!(
            out,
            "<tr><td><b>{}</b></td><td>{}</td><td class=\"{scope_cls}\">{}</td><td>{}</td></tr>",
            l.port,
            esc(&l.proto),
            scope,
            esc(&l.who.join(", ")),
        );
    }
    out.push_str("</table>\n</body></html>\n");
    out
}

/// The union of the top-N cpu and top-N rss processes — the set that gets
/// per-process series this scrape.
fn export_set(procs: &[Process], n: usize) -> Vec<&Process> {
    let mut pick: HashSet<Pid> = HashSet::new();
    let mut by_cpu: Vec<&Process> = procs.iter().filter(|p| p.cpu.is_some()).collect();
    by_cpu.sort_by(|a, b| {
        b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal)
    });
    pick.extend(by_cpu.iter().take(n).map(|p| p.pid));
    let mut by_mem: Vec<&Process> = procs.iter().filter(|p| p.mem_kb.is_some()).collect();
    by_mem.sort_by_key(|p| std::cmp::Reverse(p.mem_kb));
    pick.extend(by_mem.iter().take(n).map(|p| p.pid));
    let mut out: Vec<&Process> = procs.iter().filter(|p| pick.contains(&p.pid)).collect();
    out.sort_by_key(|p| p.pid);
    out
}

/// The machine snapshot riding the /api/ps envelope's `system` key —
/// every field the machine-wide sentinels judge (the fleet-watch feed),
/// sampled fresh with the table. Cumulative NIC counters (not rates —
/// the watcher diffs them across ticks) and the mount sweep ride along
/// so net/drop/disk/disk-eta work remotely too.
#[allow(clippy::too_many_arguments)] // one field per snapshot key
pub(crate) fn system_snapshot(
    stats: &crate::platform::SystemStats,
    nics: &[crate::platform::NicCounters],
    mounts: &[crate::platform::MountUsage],
    proc_count: usize,
    zombie_count: usize,
    failed_units: &[String],
    // (unit, cgroup bytes), biggest first — the far host's own service
    // sweep; the fleet --alert-service-mem sentinel and the cockpit's
    // services line read it here
    service_mems: &[(String, u64)],
    // (unit, cpu.stat usage_usec) — cumulative; the fleet watch diffs
    // tick-to-tick into per-service CPU percent
    service_cpus: &[(String, u64)],
    // (unit, io.stat read bytes, write bytes) — cumulative; the watch
    // diffs into throughput
    service_ios: &[(String, u64, u64)],
    // (unit, connection count) — the fleet --alert-service-conns
    // sentinel's level reading
    service_conns: &[(String, u64)],
    // this tick's LISTEN set — the fleet --alert-listen-change sentinel
    // diffs it per host on the watcher side
    listeners: &[(String, u16, String)],
    deleted_files: &[crate::platform::DeletedFile],
) -> serde_json::Value {
    let pct = |u: Option<u64>, t: Option<u64>| match (u, t) {
        (Some(u), Some(t)) if t > 0 => Some((u * 100) / t),
        _ => None,
    };
    let net = (!nics.is_empty()).then(|| {
        let (rx, tx, drops) = nics.iter().fold(
            (0u64, 0u64, 0u64),
            |(rx, tx, drops), n| {
                (
                    rx + n.rx_bytes,
                    tx + n.tx_bytes,
                    drops + n.rx_drops + n.tx_drops,
                )
            },
        );
        serde_json::json!({"rx_bytes": rx, "tx_bytes": tx, "drop_total": drops})
    });
    serde_json::json!({
        "load1": stats.load1,
        "load5": stats.load5,
        "load15": stats.load15,
        "cpu_pct": stats.cpu_percent,
        "mem_used_mb": stats.mem_used_mb,
        "mem_total_mb": stats.mem_total_mb,
        "mem_avail_mb": stats.mem_avail_mb,
        "mem_pct": pct(stats.mem_used_mb, stats.mem_total_mb),
        "swap_used_mb": stats.swap_used_mb,
        "swap_total_mb": stats.swap_total_mb,
        "swap_pct": pct(stats.swap_used_mb, stats.swap_total_mb),
        "psi": stats.psi.as_ref().map(|p| serde_json::json!({
            "cpu_some": p.cpu_some,
            "cpu_full": p.cpu_full,
            "mem_some": p.mem_some,
            "mem_full": p.mem_full,
            "io_some": p.io_some,
            "io_full": p.io_full,
        })),
        "temp_c": stats.temp.as_ref().map(|(_, c)| c),
        "retrans_segs": stats.retrans_segs,
        "oom_kills": stats.oom_kills,
        "proc_count": proc_count,
        "zombie_count": zombie_count,
        // the far host's own failed-unit list — the fleet --alert-failed-units
        // sentinel and fleet --sys read it here instead of assuming blindness;
        // servers predating the field leave it empty (an honest "nothing seen")
        "failed_units": failed_units,
        // the far host's own service cgroup memory, biggest first — the
        // fleet --alert-service-mem sentinel's input and the --sys
        // services line's raw list (servers predating the field parse to
        // an empty list — an honest "nothing seen")
        "service_mems": service_mems
            .iter()
            .map(|(unit, mem)| serde_json::json!({"unit": unit, "mem_bytes": mem}))
            .collect::<Vec<_>>(),
        // cumulative cpu.stat / io.stat per unit — the fleet watch diffs
        // tick-to-tick (or across its two fetches) into cpu percent and
        // throughput; servers predating the fields parse to empty lists
        "service_cpus": service_cpus
            .iter()
            .map(|(unit, us)| serde_json::json!({"unit": unit, "usage_usec": us}))
            .collect::<Vec<_>>(),
        "service_conns": service_conns
            .iter()
            .map(|(unit, n)| serde_json::json!({"unit": unit, "conns": n}))
            .collect::<Vec<_>>(),
        "service_ios": service_ios
            .iter()
            .map(|(unit, r, w)| {
                serde_json::json!({"unit": unit, "read_bytes": r, "write_bytes": w})
            })
            .collect::<Vec<_>>(),
        "listeners": listeners
            .iter()
            .map(|(proto, port, who)| {
                serde_json::json!({"proto": proto, "port": port, "who": who})
            })
            .collect::<Vec<_>>(),
        // whole-GPU readings ride inside stats — the fleet --alert-gpu-
        // mem-pct sentinel and the cockpit's gpu row read them here
        "gpus": stats
            .gpus
            .iter()
            .map(|g| {
                serde_json::json!({
                    "id": g.id,
                    "name": g.name,
                    "util_pct": g.util_pct,
                    "mem_used_mb": g.mem_used_mb,
                    "mem_total_mb": g.mem_total_mb,
                    "temp_c": g.temp_c,
                })
            })
            .collect::<Vec<_>>(),
        // the deleted-hold story: the total drives the fleet sentinel, the
        // biggest few holders name it (the walk is the same one the
        // /metrics gauge pays per scrape)
        "deleted_reclaimable_mb": deleted_files
            .iter()
            .map(|d| d.size_mb)
            .sum::<u64>(),
        "deleted_files": deleted_files
            .iter()
            .take(3)
            .map(|d| {
                serde_json::json!({
                    "pid": d.pid,
                    "name": d.name,
                    "path": d.path,
                    "size_mb": d.size_mb,
                })
            })
            .collect::<Vec<_>>(),
        "disks": stats
            .disks
            .iter()
            .map(|d| {
                serde_json::json!({
                    "device": d.device,
                    "busy_pct": d.busy_pct,
                    "in_flight": d.in_flight,
                    "read_iops": d.read_iops,
                    "write_iops": d.write_iops,
                })
            })
            .collect::<Vec<_>>(),
        "net": net,
        // per-NIC cumulative counters — a fleet --sys diffs them into
        // rates (the totals above drive the machine sentinels; these drive
        // the dashboard's NIC section, which the snapshot previously left
        // starving)
        "nics": nics
            .iter()
            .map(|n| serde_json::json!({
                "name": n.name,
                "rx_bytes": n.rx_bytes,
                "tx_bytes": n.tx_bytes,
                "rx_drops": n.rx_drops,
                "tx_drops": n.tx_drops,
            }))
            .collect::<Vec<_>>(),
        "mounts": mounts
            .iter()
            .map(|m| serde_json::json!({
                "target": m.target,
                "total_mb": m.total_mb,
                "used_mb": m.used_mb,
                "inodes_used": m.inodes_used,
                "inodes_total": m.inodes_total,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Trend histories behind the eta gauges — the disk-eta / mem-eta
/// machinery accrues its trailing window across scrapes (scrape
/// frequency IS the sample rate here too). One per serve process,
/// mutated under the platform lock: every scrape path takes that lock
/// around scrape(), so the Mutex serializes the only writers. Predictions
/// need ~10 minutes of scrapes before the significance gate trusts them —
/// the gauges simply don't exist until then, like busy%'s first-sample
/// gap.
static TRENDS: std::sync::OnceLock<Mutex<crate::history::SysAlertState>> =
    std::sync::OnceLock::new();

fn trends() -> &'static Mutex<crate::history::SysAlertState> {
    TRENDS.get_or_init(|| Mutex::new(crate::history::SysAlertState::default()))
}

/// One scrape: sample the platform and render the Prometheus exposition.
/// `trends` carries the eta machinery's trailing windows — the handler
/// passes the process-wide store; tests pass their own.
fn scrape(platform: &dyn Platform, fds: Option<&HashMap<Pid, u64>>, trends: &mut crate::history::SysAlertState) -> String {
    let mut out = String::with_capacity(16 * 1024);
    let mut procs = platform.list_processes().unwrap_or_default();
    // IO counters need enrich_listing (proc_pid_rusage / /proc/<pid>/io per
    // process) — same cost class as the fd sweep, paid once per scrape
    platform.enrich_listing(&mut procs);
    let rss_total: u64 = procs.iter().filter_map(|p| p.mem_kb).sum::<u64>() / 1024;
    out.push_str("# HELP witr_process_count Visible processes\n");
    out.push_str("# TYPE witr_process_count gauge\n");
    out.push_str(&format!("witr_process_count {}\n", procs.len()));
    // the --alert-zombies sentinel's raw input — derivable from the
    // process table already in hand, so it exports unconditionally
    let zombies = procs
        .iter()
        .filter(|p| p.state.as_deref() == Some("Z"))
        .count();
    out.push_str("# HELP witr_machine_zombie_count Defunct (state Z) processes — a corpse pile means something stopped reaping its children\n");
    out.push_str("# TYPE witr_machine_zombie_count gauge\n");
    out.push_str(&format!("witr_machine_zombie_count {zombies}\n"));
    // the --alert-dstate sentinel's raw input — D on Linux, U on macOS,
    // both uninterruptible wait
    let dstate = procs
        .iter()
        .filter(|p| matches!(p.state.as_deref(), Some("D") | Some("U")))
        .count();
    out.push_str("# HELP witr_machine_dstate_count Processes stuck in uninterruptible IO wait (Linux state D / macOS state U)\n");
    out.push_str("# TYPE witr_machine_dstate_count gauge\n");
    out.push_str(&format!("witr_machine_dstate_count {dstate}\n"));
    // the failed-units sentinel's raw input — one systemctl sweep per
    // scrape, the same cost class as the df sweep above; no systemd (or
    // not booted with it) leaves the series out entirely
    if let Some(units) = platform.failed_units() {
        out.push_str("# HELP witr_machine_failed_units Systemd units sitting in failed state\n");
        out.push_str("# TYPE witr_machine_failed_units gauge\n");
        out.push_str(&format!("witr_machine_failed_units {}\n", units.len()));
    }
    // the service-memory sentinel's raw input — one service sweep per
    // scrape (the same cost class as the failed-units sweep). Only units
    // with readable cgroup counters emit series, so platforms without
    // systemd cgroups leave both families out entirely.
    let services = crate::platform::enumerate_services();
    let svc_devices: Vec<(String, Vec<crate::model::ContainerDeviceIo>)> =
        crate::platform::service_cgroup_io_by_device()
            .into_iter()
            .collect();
    if !svc_devices.is_empty() {
        out.push_str("# HELP witr_service_device_io_bytes_total Systemd service cgroup disk I/O per device (which service hammers which disk)\n");
        out.push_str("# TYPE witr_service_device_io_bytes_total counter\n");
        for (unit, devices) in &svc_devices {
            for d in devices {
                out.push_str(&format!(
                    "witr_service_device_io_bytes_total{{unit=\"{unit}\",device=\"{}\",direction=\"read\"}} {}\n",
                    label_escape(&d.device),
                    d.read_bytes,
                ));
                out.push_str(&format!(
                    "witr_service_device_io_bytes_total{{unit=\"{unit}\",device=\"{}\",direction=\"write\"}} {}\n",
                    label_escape(&d.device),
                    d.write_bytes,
                ));
            }
        }
    }
    let svc_ios: Vec<(String, u64, u64)> = crate::platform::service_cgroup_io()
        .into_iter()
        .map(|(u, (r, w))| (u, r, w))
        .collect();
    if !svc_ios.is_empty() {
        out.push_str("# HELP witr_service_io_bytes_total Systemd service cgroup disk I/O (io.stat rbytes/wbytes)\n");
        out.push_str("# TYPE witr_service_io_bytes_total counter\n");
        for (unit, r, w) in &svc_ios {
            out.push_str(&format!(
                "witr_service_io_bytes_total{{unit=\"{unit}\",direction=\"read\"}} {r}\n"
            ));
            out.push_str(&format!(
                "witr_service_io_bytes_total{{unit=\"{unit}\",direction=\"write\"}} {w}\n"
            ));
        }
    }
    let svc_mems: Vec<(&str, u64)> = services
        .iter()
        .filter_map(|s| s.mem_current.map(|m| (s.name.as_str(), m)))
        .collect();
    if !svc_mems.is_empty() {
        out.push_str("# HELP witr_service_memory_bytes Systemd service cgroup memory (memory.current)\n");
        out.push_str("# TYPE witr_service_memory_bytes gauge\n");
        for (unit, mem) in &svc_mems {
            out.push_str(&format!("witr_service_memory_bytes{{unit=\"{unit}\"}} {mem}\n"));
        }
        let svc_cpus: Vec<(&str, u64)> = services
            .iter()
            .filter_map(|s| s.cpu_time_us.map(|c| (s.name.as_str(), c)))
            .collect();
        out.push_str("# HELP witr_service_cpu_time_seconds_total Systemd service cgroup CPU time (cpu.stat usage_usec)\n");
        out.push_str("# TYPE witr_service_cpu_time_seconds_total counter\n");
        for (unit, us) in &svc_cpus {
            let secs = *us as f64 / 1_000_000.0;
            out.push_str(&format!(
                "witr_service_cpu_time_seconds_total{{unit=\"{unit}\"}} {secs}\n"
            ));
        }
    }
    out.push_str("# HELP witr_rss_total_mb Sum of resident memory (MB) across visible processes\n");
    out.push_str("# TYPE witr_rss_total_mb gauge\n");
    out.push_str(&format!("witr_rss_total_mb {rss_total}\n"));

    // machine-wide gauges: whole-box cpu/memory/load so a witr scrape can
    // be the only node exporter a small host needs. CPU is a delta between
    // scrapes — the very first one reports nothing (same as the TUI's
    // first tick).
    let mut mem_avail: Option<u64> = None;
    let mut gpus: Vec<crate::gpu::GpuSample> = Vec::new();
    if let Some(s) = platform.system_stats() {
        mem_avail = s.mem_avail_mb;
        gpus = s.gpus.clone();
        if let Some(cpu) = s.cpu_percent {
            out.push_str("# HELP witr_machine_cpu_percent Total CPU busy percent across all cores\n");
            out.push_str("# TYPE witr_machine_cpu_percent gauge\n");
            out.push_str(&format!("witr_machine_cpu_percent {cpu:.2}\n"));
        }
        if let Some(mb) = s.mem_used_mb {
            out.push_str("# HELP witr_machine_mem_used_bytes Used physical memory in bytes\n");
            out.push_str("# TYPE witr_machine_mem_used_bytes gauge\n");
            out.push_str(&format!("witr_machine_mem_used_bytes {}\n", mb * 1024 * 1024));
        }
        if let Some(mb) = s.mem_total_mb {
            out.push_str("# HELP witr_machine_mem_total_bytes Total physical memory in bytes\n");
            out.push_str("# TYPE witr_machine_mem_total_bytes gauge\n");
            out.push_str(&format!("witr_machine_mem_total_bytes {}\n", mb * 1024 * 1024));
        }
        if let Some(l) = s.load1 {
            out.push_str("# HELP witr_machine_load1 1-minute load average\n");
            out.push_str("# TYPE witr_machine_load1 gauge\n");
            out.push_str(&format!("witr_machine_load1 {l:.2}\n"));
        }
        // the machine sentinels' raw data: what the built-in --alert-*
        // thresholds watch is what a Prometheus rule can watch too
        if let Some(mb) = s.mem_avail_mb {
            out.push_str("# HELP witr_machine_mem_available_bytes Reclaimable memory (MemAvailable) in bytes\n");
            out.push_str("# TYPE witr_machine_mem_available_bytes gauge\n");
            out.push_str(&format!("witr_machine_mem_available_bytes {}\n", mb * 1024 * 1024));
        }
        if let Some(mb) = s.swap_used_mb {
            out.push_str("# HELP witr_machine_swap_used_bytes Swap in use in bytes\n");
            out.push_str("# TYPE witr_machine_swap_used_bytes gauge\n");
            out.push_str(&format!("witr_machine_swap_used_bytes {}\n", mb * 1024 * 1024));
        }
        if let Some(mb) = s.swap_total_mb {
            out.push_str("# HELP witr_machine_swap_total_bytes Total swap in bytes\n");
            out.push_str("# TYPE witr_machine_swap_total_bytes gauge\n");
            out.push_str(&format!("witr_machine_swap_total_bytes {}\n", mb * 1024 * 1024));
        }
        if let Some(segs) = s.retrans_segs {
            out.push_str("# HELP witr_machine_tcp_retransmissions_total Cumulative TCP retransmitted segments\n");
            out.push_str("# TYPE witr_machine_tcp_retransmissions_total counter\n");
            out.push_str(&format!("witr_machine_tcp_retransmissions_total {segs}\n"));
        }
        // the host kernel's kill tally (--alert-oom's input) — the
        // container-scoped witr_container_oom_kills_total has shipped all
        // along; this is the bare-host counter it never covered
        if let Some(kills) = s.oom_kills {
            out.push_str("# HELP witr_machine_oom_kills_total Cumulative host kernel OOM-killer kills since boot\n");
            out.push_str("# TYPE witr_machine_oom_kills_total counter\n");
            out.push_str(&format!("witr_machine_oom_kills_total {kills}\n"));
        }
        if let Some(psi) = &s.psi {
            out.push_str("# HELP witr_machine_psi_stall_percent Pressure Stall Information, 10-second window share\n");
            out.push_str("# TYPE witr_machine_psi_stall_percent gauge\n");
            for (resource, some, full) in [
                ("cpu", psi.cpu_some, psi.cpu_full),
                ("mem", psi.mem_some, psi.mem_full),
                ("io", psi.io_some, psi.io_full),
            ] {
                out.push_str(&format!(
                    "witr_machine_psi_stall_percent{{resource=\"{resource}\",kind=\"some\"}} {some:.2}\n"
                ));
                out.push_str(&format!(
                    "witr_machine_psi_stall_percent{{resource=\"{resource}\",kind=\"full\"}} {full:.2}\n"
                ));
            }
        }
        // per-device IO — busy% answers "which disk is the bottleneck",
        // in-flight the queue depth, IOPS the request rates (already
        // diffed refresh-to-refresh by the platform, so they're gauges)
        if !s.disks.is_empty() {
            out.push_str("# HELP witr_machine_disk_busy_percent Share of wall time the device had IO in flight (iostat %util)\n");
            out.push_str("# TYPE witr_machine_disk_busy_percent gauge\n");
            for d in &s.disks {
                if let Some(b) = d.busy_pct {
                    out.push_str(&format!(
                        "witr_machine_disk_busy_percent{{device=\"{}\"}} {b:.2}\n",
                        label_escape(&d.device),
                    ));
                }
            }
            out.push_str("# HELP witr_machine_disk_io_in_flight Requests issued but not completed (queue depth)\n");
            out.push_str("# TYPE witr_machine_disk_io_in_flight gauge\n");
            for d in &s.disks {
                out.push_str(&format!(
                    "witr_machine_disk_io_in_flight{{device=\"{}\"}} {}\n",
                    label_escape(&d.device),
                    d.in_flight,
                ));
            }
            out.push_str("# HELP witr_machine_disk_iops Per-device read/write request rates, diffed refresh-to-refresh\n");
            out.push_str("# TYPE witr_machine_disk_iops gauge\n");
            for d in &s.disks {
                if let Some(r) = d.read_iops {
                    out.push_str(&format!(
                        "witr_machine_disk_iops{{device=\"{}\",direction=\"read\"}} {r:.2}\n",
                        label_escape(&d.device),
                    ));
                }
                if let Some(w) = d.write_iops {
                    out.push_str(&format!(
                        "witr_machine_disk_iops{{device=\"{}\",direction=\"write\"}} {w:.2}\n",
                        label_escape(&d.device),
                    ));
                }
            }
        }
        if let Some((label, c)) = &s.temp {
            out.push_str("# HELP witr_machine_temp_celsius Hottest readable thermal sensor reading\n");
            out.push_str("# TYPE witr_machine_temp_celsius gauge\n");
            out.push_str(&format!(
                "witr_machine_temp_celsius{{sensor=\"{}\"}} {c:.2}\n",
                label_escape(label),
            ));
        }
    }
    // filesystem usage — the space sentinels' (--alert-disk/--alert-disk-eta)
    // raw input. The mount sweep is one df spawn per scrape, the same cost
    // the /api/ps refresh pays every few seconds; used_percent is the
    // direct rule target, total_bytes the capacity anchor for fill math
    let mounts = platform.mount_usage();
    if !mounts.is_empty() {
        out.push_str("# HELP witr_machine_fs_used_percent Percent of each device-backed filesystem used\n");
        out.push_str("# TYPE witr_machine_fs_used_percent gauge\n");
        for m in &mounts {
            if m.total_mb > 0 {
                let pct = m.used_mb as f64 * 100.0 / m.total_mb as f64;
                out.push_str(&format!(
                    "witr_machine_fs_used_percent{{mount=\"{}\"}} {pct:.2}\n",
                    label_escape(&m.target),
                ));
            }
        }
        out.push_str("# HELP witr_machine_fs_total_bytes Total size of each device-backed filesystem in bytes\n");
        out.push_str("# TYPE witr_machine_fs_total_bytes gauge\n");
        for m in &mounts {
            out.push_str(&format!(
                "witr_machine_fs_total_bytes{{mount=\"{}\"}} {}\n",
                label_escape(&m.target),
                m.total_mb * 1024 * 1024,
            ));
        }
    }
        // inode usage — the --alert-inodes sentinel's raw input (the df -Pi
        // sweep rides the mount sweep; mounts without inode stats sit out)
        // deleted-but-held space — the --alert-deleted-gb sentinel's raw
        // input; the walk is one readlink pass per fd (fd-sweep cost)
        {
            let deleted = platform.deleted_files();
            let total_mb: u64 = deleted.iter().map(|d| d.size_mb).sum();
            out.push_str("# HELP witr_machine_deleted_reclaimable_bytes Space held by open-but-deleted files\n");
            out.push_str("# TYPE witr_machine_deleted_reclaimable_bytes gauge\n");
            out.push_str(&format!("witr_machine_deleted_reclaimable_bytes {}\n", total_mb * 1024 * 1024));
        }
        // whole-GPU readings — the device-side view the process rows can't
        // give (utilization is the whole device; memory is its own pool)
        if !gpus.is_empty() {
            out.push_str("# HELP witr_machine_gpu_utilization_percent Whole-GPU SM utilization\n");
            out.push_str("# TYPE witr_machine_gpu_utilization_percent gauge\n");
            for g in &gpus {
                if let Some(u) = g.util_pct {
                    out.push_str(&format!(
                        "witr_machine_gpu_utilization_percent{{gpu=\"{}\",name=\"{}\"}} {u:.2}\n",
                        label_escape(&g.id),
                        label_escape(&g.name),
                    ));
                }
            }
            out.push_str("# HELP witr_machine_gpu_memory_used_bytes GPU memory in use in bytes\n");
            out.push_str("# TYPE witr_machine_gpu_memory_used_bytes gauge\n");
            out.push_str("# HELP witr_machine_gpu_memory_total_bytes GPU memory capacity in bytes\n");
            out.push_str("# TYPE witr_machine_gpu_memory_total_bytes gauge\n");
            for g in &gpus {
                let id = (label_escape(&g.id), label_escape(&g.name));
                out.push_str(&format!(
                    "witr_machine_gpu_memory_used_bytes{{gpu=\"{}\",name=\"{}\"}} {}\n",
                    id.0,
                    id.1,
                    g.mem_used_mb * 1024 * 1024,
                ));
                out.push_str(&format!(
                    "witr_machine_gpu_memory_total_bytes{{gpu=\"{}\",name=\"{}\"}} {}\n",
                    id.0,
                    id.1,
                    g.mem_total_mb * 1024 * 1024,
                ));
            }
            out.push_str("# HELP witr_machine_gpu_temp_celsius GPU temperature\n");
            out.push_str("# TYPE witr_machine_gpu_temp_celsius gauge\n");
            for g in &gpus {
                if let Some(c) = g.temp_c {
                    out.push_str(&format!(
                        "witr_machine_gpu_temp_celsius{{gpu=\"{}\",name=\"{}\"}} {c:.2}\n",
                        label_escape(&g.id),
                        label_escape(&g.name),
                    ));
                }
            }
        }
        let inode_rows: Vec<(&crate::platform::MountUsage, f64)> = mounts
            .iter()
            .filter_map(|m| {
                let (used, total) = (m.inodes_used?, m.inodes_total?);
                (total > 0).then_some((m, used as f64 * 100.0 / total as f64))
            })
            .collect();
        if !inode_rows.is_empty() {
            out.push_str("# HELP witr_machine_fs_inode_used_percent Percent of each mount's inode table used\n");
            out.push_str("# TYPE witr_machine_fs_inode_used_percent gauge\n");
            for (m, pct) in &inode_rows {
                out.push_str(&format!(
                    "witr_machine_fs_inode_used_percent{{mount=\"{}\"}} {pct:.2}\n",
                    label_escape(&m.target),
                ));
            }
        }
    // trend predictions — the disk-eta / mem-eta sentinels' exact machinery
    // (least squares + significance gate), exported so a Grafana line can
    // draw "full in ~4h" without every dashboard re-deriving slopes from
    // raw history. INFINITY passes the threshold filter: anything the gate
    // deems trustworthy exports, whatever its horizon. Absent until ~10
    // minutes of scrapes accrue.
    {
        let picks = crate::history::disk_eta_picks(trends, &mounts, f64::INFINITY);
        if !picks.is_empty() {
            out.push_str("# HELP witr_machine_disk_eta_hours Predicted hours until each filesystem fills (least-squares trend, significance-gated)\n");
            out.push_str("# TYPE witr_machine_disk_eta_hours gauge\n");
            for (eta, _mbh, m) in &picks {
                out.push_str(&format!(
                    "witr_machine_disk_eta_hours{{mount=\"{}\"}} {eta:.2}\n",
                    label_escape(&m.target),
                ));
            }
        }
        if let Some((eta, _mbh)) =
            crate::history::mem_eta_picks(trends, mem_avail, f64::INFINITY)
        {
            out.push_str("# HELP witr_machine_mem_eta_hours Predicted hours until MemAvailable exhausts (least-squares trend, significance-gated)\n");
            out.push_str("# TYPE witr_machine_mem_eta_hours gauge\n");
            out.push_str(&format!("witr_machine_mem_eta_hours {eta:.2}\n"));
        }
    }
    // cumulative NIC bytes as counters (loopback excluded) — rate() gives
    // per-interface throughput
    let nics = platform.net_counters();
    if !nics.is_empty() {
        out.push_str("# HELP witr_machine_net_rx_bytes_total Cumulative received bytes per non-loopback interface\n");
        out.push_str("# TYPE witr_machine_net_rx_bytes_total counter\n");
        for n in &nics {
            out.push_str(&format!(
                "witr_machine_net_rx_bytes_total{{nic=\"{}\"}} {}\n",
                label_escape(&n.name),
                n.rx_bytes,
            ));
        }
        out.push_str("# HELP witr_machine_net_tx_bytes_total Cumulative transmitted bytes per non-loopback interface\n");
        out.push_str("# TYPE witr_machine_net_tx_bytes_total counter\n");
        for n in &nics {
            out.push_str(&format!(
                "witr_machine_net_tx_bytes_total{{nic=\"{}\"}} {}\n",
                label_escape(&n.name),
                n.tx_bytes,
            ));
        }
        // drop/error counters ride the same sweep — throughput can look
        // fine while packets never arrive (0 where the platform doesn't
        // report them, so the series exists but rates flatline)
        out.push_str("# HELP witr_machine_nic_drop_total Cumulative rx/tx drops and errors per non-loopback interface\n");
        out.push_str("# TYPE witr_machine_nic_drop_total counter\n");
        for n in &nics {
            out.push_str(&format!(
                "witr_machine_nic_drop_total{{nic=\"{}\",direction=\"rx\"}} {}\n",
                label_escape(&n.name),
                n.rx_drops,
            ));
            out.push_str(&format!(
                "witr_machine_nic_drop_total{{nic=\"{}\",direction=\"tx\"}} {}\n",
                label_escape(&n.name),
                n.tx_drops,
            ));
        }
    }

    let set = export_set(&procs, TOP_N);
    out.push_str("# HELP witr_process_cpu_percent CPU percent (lifetime average as reported by the platform)\n");
    out.push_str("# TYPE witr_process_cpu_percent gauge\n");
    for p in &set {
        if let Some(v) = p.cpu {
            out.push_str(&format!(
                "witr_process_cpu_percent{{pid=\"{}\",name=\"{}\",user=\"{}\"}} {v:.2}\n",
                p.pid,
                label_escape(&p.name),
                label_escape(p.user.as_deref().unwrap_or("-")),
            ));
        }
    }
    out.push_str("# HELP witr_process_rss_bytes Resident set size in bytes\n");
    out.push_str("# TYPE witr_process_rss_bytes gauge\n");
    for p in &set {
        if let Some(kb) = p.mem_kb {
            out.push_str(&format!(
                "witr_process_rss_bytes{{pid=\"{}\",name=\"{}\",user=\"{}\"}} {}\n",
                p.pid,
                label_escape(&p.name),
                label_escape(p.user.as_deref().unwrap_or("-")),
                kb * 1024,
            ));
        }
    }
    // cumulative disk I/O as counters — `rate()` in PromQL turns them into
    // per-process read/write throughput (same top-N set, bounded cardinality)
    out.push_str("# HELP witr_process_io_read_bytes_total Cumulative disk read bytes\n");
    out.push_str("# TYPE witr_process_io_read_bytes_total counter\n");
    for p in &set {
        if let Some(v) = p.io_read_bytes {
            out.push_str(&format!(
                "witr_process_io_read_bytes_total{{pid=\"{}\",name=\"{}\"}} {v}\n",
                p.pid,
                label_escape(&p.name),
            ));
        }
    }
    out.push_str("# HELP witr_process_io_write_bytes_total Cumulative disk write bytes\n");
    out.push_str("# TYPE witr_process_io_write_bytes_total counter\n");
    for p in &set {
        if let Some(v) = p.io_write_bytes {
            out.push_str(&format!(
                "witr_process_io_write_bytes_total{{pid=\"{}\",name=\"{}\"}} {v}\n",
                p.pid,
                label_escape(&p.name),
            ));
        }
    }
    out.push_str("# HELP witr_process_open_fds Open file descriptors\n");
    out.push_str("# TYPE witr_process_open_fds gauge\n");
    for p in &set {
        if let Some(n) = fds.and_then(|m| m.get(&p.pid)) {
            out.push_str(&format!(
                "witr_process_open_fds{{pid=\"{}\",name=\"{}\"}} {n}\n",
                p.pid,
                label_escape(&p.name),
            ));
        }
    }
    // process start time as a unix timestamp: a series reset to now after a
    // dip is the standard Prometheus restart signal (rate() breaks, alert
    // on the jump)
    out.push_str("# HELP witr_process_start_time_seconds Process start time as unix seconds\n");
    out.push_str("# TYPE witr_process_start_time_seconds gauge\n");
    for p in &set {
        if let Some(t) = p.started {
            out.push_str(&format!(
                "witr_process_start_time_seconds{{pid=\"{}\",name=\"{}\"}} {t}\n",
                p.pid,
                label_escape(&p.name),
            ));
        }
    }
    // listening sockets: one series per (proto, port), owner a comma-joined
    // "name (pid N)" list, scope the exposure class (internet/loopback/
    // iface) — port sprawl and unexpected listeners at a glance. The same
    // socket family carries the per-unit connection counts (the
    // services×connections matrix's gauge twin)
    let socks = platform.list_sockets().unwrap_or_default();
    let listeners = crate::snapshot::to_listeners(&socks, &procs);
    {
        let pid_units = crate::platform::pid_service_map();
        let all_socks = platform.list_all_sockets().unwrap_or_default();
        let conns = crate::render::service_conn_rows(&all_socks, &pid_units);
        if !conns.is_empty() {
            out.push_str("# HELP witr_service_connections Connections outside LISTEN, attributed to the owning systemd unit\n");
            out.push_str("# TYPE witr_service_connections gauge\n");
            for r in &conns {
                out.push_str(&format!(
                    "witr_service_connections{{unit=\"{}\"}} {}\n",
                    label_escape(&r.unit),
                    r.conns,
                ));
            }
        }
    }
    out.push_str("# HELP witr_port_listeners Listening sockets by proto and port\n");
    out.push_str("# TYPE witr_port_listeners gauge\n");
    for l in &listeners {
        out.push_str(&format!(
            "witr_port_listeners{{proto=\"{}\",port=\"{}\",scope=\"{}\",owner=\"{}\"}} 1\n",
            label_escape(&l.proto),
            l.port,
            l.scope(),
            label_escape(&l.who.join(", ")),
        ));
    }
    // container gauges: one info series per container from the runtime
    // listing (a cheap `ps --all`), cpu/mem from the cached background
    // container series ride the background snapshot (enumerate + cgroup
    // pressure + stats merged off the scrape path — the first scrapes
    // report no container series until the first sweep lands)
    let containers = refresh_container_snapshot();
    if !containers.is_empty() {
        render_container_metrics(&mut out, &containers);
    }
    // self-monitoring: total scrapes served and how long the last one took
    out.push_str("# HELP witr_scrapes_total Scrapes served since startup\n");
    out.push_str("# TYPE witr_scrapes_total counter\n");
    out.push_str(&format!(
        "witr_scrapes_total {}\n",
        SCRAPES.load(std::sync::atomic::Ordering::Relaxed)
    ));
    out.push_str("# HELP witr_scrape_duration_seconds Duration of the last scrape\n");
    out.push_str("# TYPE witr_scrape_duration_seconds gauge\n");
    out.push_str(&format!(
        "witr_scrape_duration_seconds {:.6}\n",
        LAST_SCRAPE_MICROS.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1_000_000.0
    ));
    out.push_str("# HELP witr_scrape_timestamp_unix Unix seconds of this scrape\n");
    out.push_str("# TYPE witr_scrape_timestamp_unix gauge\n");
    out.push_str(&format!(
        "witr_scrape_timestamp_unix {}\n",
        crate::util::now_unix()
    ));
    out
}

/// The cached container snapshot: enumerate + cgroup pressure + the
/// runtime `stats` sweep, merged into full [`Container`] rows by one
/// background sweep — at most one in flight, results older than 30s
/// trigger a refresh on the next scrape. Scrapes read the last completed
/// snapshot and never wait on a runtime CLI (enumerate alone can take
/// seconds per runtime; stats several more).
fn refresh_container_snapshot() -> Vec<crate::model::Container> {
    let mut g = snapshot_cache().lock().unwrap();
    let stale = g
        .at
        .is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(30));
    if stale && !g.in_flight {
        g.in_flight = true;
        std::thread::spawn(|| {
            let mut cs = crate::platform::enumerate_containers();
            let pressure = crate::platform::container_pressure();
            let stats = crate::platform::container_stats();
            for c in cs.iter_mut() {
                let key: String = c.id.chars().take(12).collect();
                if let Some(p) = pressure.get(&key) {
                    c.throttled_usec = Some(p.throttled_usec);
                    c.oom_kills = Some(p.oom_kills);
                    c.io_read_bytes = Some(p.io_read);
                    c.io_by_device = Some(
                        p.io_by_device
                            .iter()
                            .map(|(device, r, w)| crate::model::ContainerDeviceIo {
                                device: device.clone(),
                                read_bytes: *r,
                                write_bytes: *w,
                            })
                            .collect(),
                    );
                    c.io_write_bytes = Some(p.io_write);
                }
                if let Some(&(cpu, used, total)) = stats
                    .get(&c.id)
                    .or_else(|| stats.iter().find(|(k, _)| k.starts_with(&key)).map(|(_, v)| v))
                {
                    c.cpu_pct = Some(cpu);
                    c.mem_used_mb = Some(used / 1024 / 1024);
                    c.mem_total_mb = Some(total / 1024 / 1024);
                }
            }
            cs.sort_by(|a, b| {
                (a.state != "running")
                    .cmp(&(b.state != "running"))
                    .then(a.name.cmp(&b.name))
            });
            let mut g = snapshot_cache().lock().unwrap();
            g.containers = cs;
            g.at = Some(std::time::Instant::now());
            g.in_flight = false;
        });
    }
    g.containers.clone()
}

struct ContainerSnapshotCache {
    at: Option<std::time::Instant>,
    in_flight: bool,
    containers: Vec<crate::model::Container>,
}

/// The shared cache cell — module-level so both the scrape path and the
/// spawned sweep thread see the same state.
fn snapshot_cache() -> &'static Mutex<ContainerSnapshotCache> {
    static CACHE: std::sync::OnceLock<Mutex<ContainerSnapshotCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ContainerSnapshotCache {
            at: None,
            in_flight: false,
            containers: Vec::new(),
        })
    })
}

/// One container series family's HELP/TYPE block, emitted once — the
/// `said` set tracks which families have had their header already.
fn container_family_meta(
    out: &mut String,
    said: &mut std::collections::HashSet<&'static str>,
    family: &'static str,
) {
    const META: &[(&str, &str, &str)] = &[
        (
            "info",
            "Container metadata, one series per container",
            "gauge",
        ),
        (
            "cpu_percent",
            "Live CPU percent from the runtime's stats sweep",
            "gauge",
        ),
        (
            "mem_used_bytes",
            "Resident memory in use, from the runtime's stats sweep",
            "gauge",
        ),
        (
            "mem_total_bytes",
            "Memory limit visible to the container",
            "gauge",
        ),
        (
            "throttled_seconds_total",
            "CFS throttle time accumulated by the container's cgroup",
            "counter",
        ),
        (
            "oom_kills_total",
            "Kernel OOM kills inside the container's cgroup since boot",
            "counter",
        ),
        (
            "io_read_bytes_total",
            "Disk read bytes of the container's cgroup, summed across devices",
            "counter",
        ),
        (
            "io_write_bytes_total",
            "Disk write bytes of the container's cgroup, summed across devices",
            "counter",
        ),
    ];
    if !said.insert(family) {
        return;
    }
    let Some((_, help, kind)) = META.iter().find(|(k, _, _)| k == &family) else {
        return;
    };
    out.push_str(&format!(
        "# HELP witr_container_{family} {help}\n# TYPE witr_container_{family} {kind}\n"
    ));
}

/// Container series: `witr_container_info` one per container, plus
/// cpu/mem gauges where the sweep has a sample and the cgroup pressure
/// counters (throttle time, oom kills, disk I/O — `rate()` them for
/// throughput) where the platform reads them. Pure so tests can feed
/// fixtures; every value rides the Container row itself.
fn render_container_metrics(out: &mut String, containers: &[crate::model::Container]) {
    let mut said: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
    for c in containers {
        container_family_meta(out, &mut said, "info");
        // the owning unit rides every container series as a label (empty
        // when unattributed — uniform label sets per family)
        out.push_str(&format!(
            "witr_container_info{{runtime=\"{}\",id=\"{}\",name=\"{}\",image=\"{}\",state=\"{}\",service=\"{}\"}} 1\n",
            label_escape(&c.runtime),
            label_escape(&c.id),
            label_escape(&c.name),
            label_escape(&c.image),
            label_escape(&c.state),
            label_escape(c.service.as_deref().unwrap_or_default()),
        ));
        if let Some(cpu) = c.cpu_pct {
            container_family_meta(out, &mut said, "cpu_percent");
            out.push_str(&format!(
                "witr_container_cpu_percent{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {cpu:.2}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
            ));
        }
        if let Some(used) = c.mem_used_mb {
            container_family_meta(out, &mut said, "mem_used_bytes");
            out.push_str(&format!(
                "witr_container_mem_used_bytes{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
                used * 1024 * 1024,
            ));
        }
        if let Some(total) = c.mem_total_mb {
            container_family_meta(out, &mut said, "mem_total_bytes");
            out.push_str(&format!(
                "witr_container_mem_total_bytes{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
                total * 1024 * 1024,
            ));
        }
        if let Some(usec) = c.throttled_usec {
            container_family_meta(out, &mut said, "throttled_seconds_total");
            out.push_str(&format!(
                "witr_container_throttled_seconds_total{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {:.6}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
                usec as f64 / 1_000_000.0,
            ));
        }
        if let Some(kills) = c.oom_kills {
            container_family_meta(out, &mut said, "oom_kills_total");
            out.push_str(&format!(
                "witr_container_oom_kills_total{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {kills}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
            ));
        }
        if let Some(r) = c.io_read_bytes {
            container_family_meta(out, &mut said, "io_read_bytes_total");
            out.push_str(&format!(
                "witr_container_io_read_bytes_total{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {r}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
            ));
        }
        if let Some(w) = c.io_write_bytes {
            container_family_meta(out, &mut said, "io_write_bytes_total");
            out.push_str(&format!(
                "witr_container_io_write_bytes_total{{runtime=\"{}\",id=\"{}\",name=\"{}\"}} {w}\n",
                label_escape(&c.runtime),
                label_escape(&c.id),
                label_escape(&c.name),
            ));
        }
        // per-device attribution — the "which container hammers which
        // disk" series (cumulative like the totals; rate() them per
        // device). Absent where the platform can't attribute.
        if let Some(devs) = &c.io_by_device {
            for d in devs {
                container_family_meta(out, &mut said, "device_io_bytes_total");
                out.push_str(&format!(
                    "witr_container_device_io_bytes_total{{runtime=\"{}\",id=\"{}\",name=\"{}\",device=\"{}\",direction=\"read\"}} {}\n",
                    label_escape(&c.runtime),
                    label_escape(&c.id),
                    label_escape(&c.name),
                    label_escape(&d.device),
                    d.read_bytes,
                ));
                out.push_str(&format!(
                    "witr_container_device_io_bytes_total{{runtime=\"{}\",id=\"{}\",name=\"{}\",device=\"{}\",direction=\"write\"}} {}\n",
                    label_escape(&c.runtime),
                    label_escape(&c.id),
                    label_escape(&c.name),
                    label_escape(&d.device),
                    d.write_bytes,
                ));
            }
        }
    }
}

/// Parse the /api/top query string: `metric=` and `n=` params, defaults
/// cpu / 10, n clamped to 1..=500 (unknown params ignored, a bad n falls
/// back to 10 — same leniency as the CLI's defaults).
/// Pull the `Authorization: Bearer <token>` value out of a raw request
/// text (header name matched case-insensitively, per RFC 7235). None when
/// the header is absent or not a Bearer credential.
fn bearer_token(req: &str) -> Option<String> {
    for line in req.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("authorization") {
            return value
                .trim()
                .strip_prefix("Bearer ")
                .map(|t| t.trim().to_string());
        }
    }
    None
}

fn parse_top_query(query: &str) -> (String, usize) {
    let mut metric = "cpu".to_string();
    let mut n: usize = 10;
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "metric" => metric = v.to_string(),
                "n" => n = v.parse().unwrap_or(10),
                _ => {}
            }
        }
    }
    (metric, n.clamp(1, 500))
}

/// Self-monitoring counters (process-global — each connection thread bumps
/// them around its scrape).
static SCRAPES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LAST_SCRAPE_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

/// Subscribers waiting on /api/events plus the one-shot flag for the
/// sampler thread. A subscriber whose receiver hung up is pruned on the
/// first failed publish.
struct EventHub {
    subs: Mutex<Vec<std::sync::mpsc::Sender<crate::history::TuiEvent>>>,
    sampler_armed: std::sync::atomic::AtomicBool,
}

impl EventHub {
    fn new() -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
            sampler_armed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn publish(&self, events: &[crate::history::TuiEvent]) {
        let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|tx| events.iter().all(|e| tx.send(e.clone()).is_ok()));
    }

    /// Arm the delta sampler on the first /api/events hit — pure /metrics
    /// deployments pay nothing. It shares the scrapes' platform instance
    /// (process CPU% deltas need consecutive samples on one instance) but
    /// keeps its own History, whose update deltas are exactly the
    /// started/exited/restarted edges the TUI ring carries.
    fn ensure_sampler(self: &std::sync::Arc<Self>) {
        if self
            .sampler_armed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let hub = self.clone();
        std::thread::Builder::new()
            .name("serve-events".into())
            .spawn(move || {
                let platform = crate::platform::get_shared();
                let mut hist = crate::history::History::new();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    let procs = {
                        let guard = platform.lock().unwrap_or_else(|e| e.into_inner());
                        guard.list_processes().unwrap_or_default()
                    };
                    let events = hist.update(&procs);
                    if !events.is_empty() {
                        hub.publish(&events);
                    }
                }
            })
            .ok();
    }
}

/// Bind and serve until the process is killed. Each connection thread
/// builds its own platform instance (`platform::get()` — the impls carry
/// internal caches, and the trait isn't Sync), so scrapes never contend.
/// Per-pid fd counts cost one sweep; they're only paid for real scrapes
/// when the platform supports them (a native libproc sweep on macOS, a
/// /proc walk on Linux). `token` arms bearer auth: every request must
/// carry `Authorization: Bearer <token>` or get a 401 — the metrics name
/// processes, so gate them before binding past 127.0.0.1.
pub fn run(addr: &str, fds_enabled: bool, token: Option<&str>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    // owned so the per-connection threads can move it in ('static)
    let token = token.map(str::to_string);
    // one platform for every request: the delta-based metrics (machine
    // CPU%) need consecutive calls on the same instance
    let platform = crate::platform::get_shared();
    let hub = std::sync::Arc::new(EventHub::new());
    crate::write_out(&format!(
        "serving Prometheus metrics → http://{addr}/metrics{} (Ctrl-C to stop)",
        if token.is_some() { " · bearer auth on" } else { "" },
    ));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let platform = platform.clone();
        let token = token.clone();
        let hub = hub.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let Ok(n) = stream.read(&mut buf) else { return };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("");
            // bearer auth (when armed) before any routing — one check for
            // /metrics and every /api/* endpoint alike. The raw request
            // buffer already holds the headers for the clients that matter
            // (Prometheus, curl, jq pipelines).
            if let Some(expected) = &token {
                if bearer_token(&req).as_deref() != Some(expected.as_str()) {
                    respond(
                        &mut stream,
                        "401 Unauthorized",
                        "application/json",
                        "{\"error\":\"unauthorized\"}",
                    );
                    return;
                }
            }
            // /api/ps: the full process table as the same versioned JSON
            // envelope `--json` prints — a machine-readable sibling to the
            // Prometheus gauges. The envelope carries the machine snapshot
            // in its `system` key (the fleet-watch feed: every field the
            // machine-wide sentinels judge, sampled fresh with the table —
            // the --record file's `system` key is the compact subset).
            if path == "/api/ps" || path.starts_with("/api/ps?") {
                let (procs, system) = {
                    let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                    let mut procs = platform.list_processes().unwrap_or_default();
                    platform.enrich_listing(&mut procs);
                    let zombies = procs
                        .iter()
                        .filter(|p| p.state.as_deref() == Some("Z"))
                        .count();
                    let stats = platform.system_stats();
                    let nics = platform.net_counters();
                    let mounts = platform.mount_usage();
                    // one more systemctl sweep per refresh — the fleet
                    // failed-units sentinel reads the far host's own list
                    // (the same sweep the /metrics gauge pays per scrape)
                    let failed = platform.failed_units().unwrap_or_default();
                    // one service sweep per refresh — the fleet service-
                    // memory sentinel reads the far host's own cgroup
                    // counters (the same sweep /metrics pays per scrape)
                    let mut service_mems: Vec<(String, u64)> =
                        crate::platform::enumerate_services()
                            .iter()
                            .filter_map(|s| s.mem_current.map(|m| (s.name.clone(), m)))
                            .collect();
                    service_mems.sort_by_key(|(_, b)| std::cmp::Reverse(*b));
                    let service_cpus: Vec<(String, u64)> =
                        crate::platform::enumerate_services()
                            .iter()
                            .filter_map(|s| s.cpu_time_us.map(|c| (s.name.clone(), c)))
                            .collect();
                    let service_ios: Vec<(String, u64, u64)> =
                        crate::platform::service_cgroup_io()
                            .into_iter()
                            .map(|(u, (r, w))| (u, r, w))
                            .collect();
                    let service_conns: Vec<(String, u64)> = {
                        let units = crate::platform::pid_service_map();
                        let socks = platform.list_all_sockets().unwrap_or_default();
                        crate::render::service_conn_rows(&socks, &units)
                            .into_iter()
                            .map(|r| (r.unit, r.conns as u64))
                            .collect()
                    };
                    // the LISTEN set rides along — the fleet listen-change
                    // sentinel's raw input (one socket sweep per refresh)
                    let mut listeners: Vec<(String, u16, String)> =
                        crate::snapshot::to_listeners(
                            &platform.list_all_sockets().unwrap_or_default(),
                            &procs,
                        )
                        .into_iter()
                        .map(|l| (l.proto.clone(), l.port, crate::render::listener_owner(&l)))
                        .collect();
                    listeners
                        .sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                    let deleted = platform.deleted_files();
                    let system = stats.map(|s| {
                        system_snapshot(
                            &s,
                            &nics,
                            &mounts,
                            procs.len(),
                            zombies,
                            &failed,
                            &service_mems,
                            &service_cpus,
                            &service_ios,
                            &service_conns,
                            &listeners,
                            &deleted,
                        )
                    });
                    (procs, system)
                };
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "process_count": procs.len(),
                    "system": system,
                    "processes": procs,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/containers: the runtime container table with the
            // cgroup pressure fields, from the same background snapshot
            // the /metrics container series ride (never blocks a scrape —
            // or this route — on a runtime CLI)
            if path == "/api/containers" || path.starts_with("/api/containers?") {
                let containers = refresh_container_snapshot();
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "container_count": containers.len(),
                    "containers": containers,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/ports: the LISTEN table (proto, port, owners) — the
            // `--ports` listing as JSON
            if path == "/api/ports" || path.starts_with("/api/ports?") {
                let (procs, socks) = {
                    let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                    let procs = platform.list_processes().unwrap_or_default();
                    let socks = platform.list_sockets().unwrap_or_default();
                    (procs, socks)
                };
                let mut listeners = crate::snapshot::to_listeners(&socks, &procs);
                listeners.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "listener_count": listeners.len(),
                    "listeners": listeners,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/tree: the nested children forest — `--tree --json` over
            // HTTP
            if path == "/api/tree" || path.starts_with("/api/tree?") {
                let procs = {
                    let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                    platform.list_processes().unwrap_or_default()
                };
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &crate::json_tree_forest(&procs),
                );
                return;
            }
            // /api/services: the service manager's units — the `--services`
            // listing as JSON (running units first, same order the CLI prints)
            if path == "/api/services" || path.starts_with("/api/services?") {
                let mut svcs = crate::platform::enumerate_services();
                crate::render::sort_services(&mut svcs);
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "service_count": svcs.len(),
                    "services": svcs,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/conns: every socket outside LISTEN, owners resolved and
            // loopback peers attributed — the `--conns` board as JSON
            if path == "/api/conns" || path.starts_with("/api/conns?") {
                let (procs, socks) = {
                    let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                    let procs = platform.list_processes().unwrap_or_default();
                    let socks = platform.list_all_sockets().unwrap_or_default();
                    (procs, socks)
                };
                let rows = crate::render::collect_conns(&socks, &procs);
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "connection_count": rows.len(),
                    "connections": rows,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/top?metric=cpu|mem|fd|age|io|io-rate&n=N: a ranked slice of the
            // process table — the `--top` view over HTTP. One entry per
            // process ({pid, name, user, value}); value's unit follows the
            // metric (percent / bytes / count / seconds).
            if path == "/api/top" || path.starts_with("/api/top?") {
                let (metric, n) = parse_top_query(
                    path.split_once('?').map(|(_, q)| q).unwrap_or(""),
                );
                if !matches!(
                    metric.as_str(),
                    "cpu" | "mem" | "fd" | "age" | "io" | "io-rate" | "threads" | "conn" | "net"
                ) {
                    respond(
                        &mut stream,
                        "400 Bad Request",
                        "text/plain",
                        "metric must be one of: cpu, mem, fd, age, io, io-rate, threads, conn, net\n",
                    );
                    return;
                }
                let mut guard = platform.lock().unwrap_or_else(|e| e.into_inner());
                let platform: &mut dyn crate::platform::Platform = &mut **guard;
                let mut procs = platform.list_processes().unwrap_or_default();
                // the io metrics rank enriched counters — paid only when asked
                if matches!(metric.as_str(), "io" | "io-rate") {
                    platform.enrich_listing(&mut procs);
                }
                // conn ranks live ESTABLISHED sockets per pid — one socket
                // sweep, same attribution the /api/conns view uses
                let conn_map = if metric == "conn" {
                    Some(crate::tui::established_per_pid(
                        &platform.list_all_sockets().unwrap_or_default(),
                    ))
                } else {
                    None
                };
                // io-rate is a delta metric: two enriched samples one second
                // apart turn the cumulative counters into bytes/s (the CLI's
                // one-shot --top io-rate works the same way)
                let rates = if metric == "io-rate" {
                    let mut hist = crate::history::History::new();
                    let _ = hist.update(&procs);
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    let mut again = platform.list_processes().unwrap_or_default();
                    platform.enrich_listing(&mut again);
                    let _ = hist.update(&again);
                    Some(hist)
                } else {
                    None
                };
                // net is a delta metric too, but its ss sweep is cheap enough
                // to run twice inside one scrape — the same two-samples-1s-
                // apart shape as the CLI's one-shot --top net
                let net_rates = if metric == "net" {
                    let mut hist = crate::history::History::new();
                    if let Some(sweep) = crate::platform::net_bytes_per_pid() {
                        hist.update_net(&sweep);
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        let again = crate::platform::net_bytes_per_pid().unwrap_or_default();
                        hist.update_net(&again);
                    }
                    Some(hist)
                } else {
                    None
                };
                let fd_map = if metric == "fd" {
                    platform.fd_counts()
                } else {
                    None
                };
                if metric == "fd" && fd_map.is_none() {
                    respond(
                        &mut stream,
                        "400 Bad Request",
                        "text/plain",
                        "fd counts not available on this platform\n",
                    );
                    return;
                }
                // (sort key, pid, name, user, value) — sorted by value desc,
                // pid asc as the tiebreak so equal values stay stable
                let mut ranked: Vec<(f64, Pid, String, String, serde_json::Value)> = Vec::new();
                for p in &procs {
                    let value = match metric.as_str() {
                        "cpu" => p.cpu.map(|c| serde_json::json!(c)),
                        "mem" => p.mem_kb.map(|kb| serde_json::json!(kb * 1024)),
                        "fd" => fd_map
                            .as_ref()
                            .and_then(|m| m.get(&p.pid))
                            .map(|v| serde_json::json!(v)),
                        // cumulative read+write bytes; zero-IO processes stay
                        // out of the ranking rather than pinning the top
                        "io" => {
                            let r = p.io_read_bytes.unwrap_or(0);
                            let w = p.io_write_bytes.unwrap_or(0);
                            (r + w > 0).then(|| serde_json::json!(r + w))
                        }
                        "io-rate" => rates
                            .as_ref()
                            .and_then(|h| h.io_rate_of(p.pid))
                            .map(|(r, w)| serde_json::json!(r + w)),
                        "threads" => p.threads.map(|t| serde_json::json!(t)),
                        "conn" => conn_map
                            .as_ref()
                            .and_then(|m| m.get(&p.pid))
                            .map(|v| serde_json::json!(v)),
                        // combined sent+received bytes/s from the ss diffs
                        "net" => net_rates
                            .as_ref()
                            .and_then(|h| h.net_rate_of(p.pid))
                            .and_then(|r| (r > 0.0).then(|| serde_json::json!(r))),
                        _ => p
                            .started
                            .map(|t| serde_json::json!(crate::util::now_unix() - t)),
                    };
                    if let Some(value) = value {
                        ranked.push((
                            value.as_f64().unwrap_or(0.0),
                            p.pid,
                            p.name.clone(),
                            p.user.clone().unwrap_or_else(|| "-".into()),
                            value,
                        ));
                    }
                }
                ranked.sort_by(|a, b| {
                    b.0.partial_cmp(&a.0)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.1.cmp(&b.1))
                });
                ranked.truncate(n);
                let entries: Vec<serde_json::Value> = ranked
                    .into_iter()
                    .map(|(_, pid, name, user, value)| {
                        serde_json::json!({
                            "pid": pid, "name": name, "user": user, "value": value
                        })
                    })
                    .collect();
                let doc = serde_json::json!({
                    "schema_version": crate::SCHEMA_VERSION,
                    "generated_at": crate::util::now_unix(),
                    "metric": metric,
                    "n": entries.len(),
                    "entries": entries,
                });
                respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                );
                return;
            }
            // /api/events: Server-Sent Events — the delta sampler's
            // started/exited/restarted edges (the same TuiEvent JSON the
            // TUI ring and --events-log carry), one `data:` line per
            // event and a comment ping every 15s of silence. The sampler
            // arms on the first hit; a hung-up client is pruned by the
            // next publish.
            if path == "/api/events" || path.starts_with("/api/events?") {
                hub.ensure_sampler();
                let (tx, rx) = std::sync::mpsc::channel::<crate::history::TuiEvent>();
                hub.subs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(tx);
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(b"retry: 5000\n\n");
                let _ = stream.flush();
                loop {
                    match rx.recv_timeout(std::time::Duration::from_secs(15)) {
                        Ok(e) => {
                            let json = serde_json::to_string(&e).unwrap_or_default();
                            if stream
                                .write_all(format!("data: {json}\n\n").as_bytes())
                                .is_err()
                            {
                                break; // client hung up; rx drops, publish prunes tx
                            }
                            let _ = stream.flush();
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if stream.write_all(b": ping\n\n").is_err() {
                                break;
                            }
                            let _ = stream.flush();
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                return;
            }
            if !path.starts_with("/metrics") {
                match path {
                    // the human view: a zero-JS dashboard (meta-refresh)
                    // over the same live sampling the APIs do
                    "/" => {
                        let containers = refresh_container_snapshot();
                        let body = {
                            let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                            dashboard_html(platform.as_ref(), &containers)
                        };
                        respond(&mut stream, "200 OK", "text/html; charset=utf-8", &body);
                    }
                    _ => respond(&mut stream, "404 Not Found", "text/plain", "not found\n"),
                }
                return;
            }
            let fds = {
                let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                if fds_enabled {
                    platform.fd_counts()
                } else {
                    None
                }
            };
            // bump before rendering so the current scrape counts itself
            SCRAPES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let started = std::time::Instant::now();
            let body = {
                let platform = platform.lock().unwrap_or_else(|e| e.into_inner());
                scrape(
                    platform.as_ref(),
                    fds.as_ref(),
                    &mut trends().lock().unwrap_or_else(|e| e.into_inner()),
                )
            };
            LAST_SCRAPE_MICROS.store(
                started.elapsed().as_micros() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            respond(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            );
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_addr_defaults_host_and_rejects_garbage() {
        assert_eq!(parse_addr("9100").as_deref(), Some("127.0.0.1:9100"));
        assert_eq!(parse_addr(":9100").as_deref(), Some(":9100"));
        assert_eq!(
            parse_addr("0.0.0.0:9100").as_deref(),
            Some("0.0.0.0:9100")
        );
        assert_eq!(parse_addr(""), None);
        assert_eq!(parse_addr("no-colon"), None);
        assert_eq!(parse_addr("host:"), None);
    }

    #[test]
    fn label_escape_follows_prometheus_rules() {
        assert_eq!(label_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn event_hub_fans_out_and_prunes_hung_up_subs() {
        let hub = EventHub::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let (gone_tx, gone_rx) = std::sync::mpsc::channel();
        drop(gone_rx); // this subscriber already hung up
        hub.subs.lock().unwrap().push(tx);
        hub.subs.lock().unwrap().push(gone_tx);
        let e = crate::history::TuiEvent {
            at_unix: 1,
            kind: "started".into(),
            pid: 1,
            name: "n".into(),
            detail: String::new(),
        };
        hub.publish(std::slice::from_ref(&e));
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap(),
            e
        );
        // the dead subscriber's sender was pruned by that same publish
        assert_eq!(hub.subs.lock().unwrap().len(), 1);
        hub.publish(std::slice::from_ref(&e));
        assert_eq!(rx.try_recv().unwrap(), e);
        assert_eq!(hub.subs.lock().unwrap().len(), 1);
    }

    #[test]
    fn bearer_token_reads_the_header_case_insensitively() {
        let req = "GET /metrics HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer s3cret\r\n\r\n";
        assert_eq!(bearer_token(req).as_deref(), Some("s3cret"));
        let lower = "GET /metrics HTTP/1.1\r\nauthorization:Bearer  padded  \r\n\r\n";
        assert_eq!(bearer_token(lower).as_deref(), Some("padded"));
        // no header, wrong scheme, or a bare GET all read as unauthorized
        assert_eq!(bearer_token("GET /metrics HTTP/1.1\r\nHost: h\r\n\r\n"), None);
        assert_eq!(
            bearer_token("GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"),
            None
        );
        assert_eq!(bearer_token(""), None);
    }

    #[test]
    fn top_query_defaults_ignores_unknown_and_clamps_n() {
        assert_eq!(parse_top_query(""), ("cpu".into(), 10));
        assert_eq!(parse_top_query("metric=age"), ("age".into(), 10));
        assert_eq!(parse_top_query("metric=io-rate&n=25"), ("io-rate".into(), 25));
        assert_eq!(parse_top_query("n=9999"), ("cpu".into(), 500));
        assert_eq!(parse_top_query("n=0"), ("cpu".into(), 1));
        assert_eq!(parse_top_query("n=bad&metric=mem"), ("mem".into(), 10));
        assert_eq!(parse_top_query("foo=bar"), ("cpu".into(), 10));
    }

    #[test]
    fn export_set_is_the_union_of_both_tops() {
        let p = |pid: i32, cpu: Option<f64>, kb: Option<u64>| crate::model::Process {
            pid,
            cpu,
            mem_kb: kb,
            name: format!("p{pid}"),
            ..Default::default()
        };
        // 3 cpu-heavy, 3 mem-heavy, 1 idle-small — tops overlap at none
        let procs = vec![
            p(1, Some(90.0), Some(100)),
            p(2, Some(50.0), Some(200)),
            p(3, Some(10.0), Some(300)),
            p(4, None, Some(400)),
            p(5, Some(1.0), None),
        ];
        let set = export_set(&procs, 2);
        let pids: Vec<i32> = set.iter().map(|p| p.pid).collect();
        // top-2 cpu = {1,2}; top-2 mem = {4,3}; pid 5 neither
        assert_eq!(pids, vec![1, 2, 3, 4]);
    }

    #[test]
    fn scrape_exports_eta_gauges_only_once_the_trend_is_trusted() {
        struct QuietPlatform;
        impl crate::platform::Platform for QuietPlatform {
            fn name(&self) -> &'static str {
                "test"
            }
            fn capabilities(&self) -> crate::platform::Capabilities {
                crate::platform::Capabilities { file_lookup: false, env: false }
            }
            fn list_processes(&self) -> crate::platform::PlatResult<Vec<Process>> {
                Ok(Vec::new())
            }
            fn detail(&self, brief: &Process, _want_env: bool) -> Process {
                brief.clone()
            }
            fn port_to_sockets(&self, _port: u16) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
                Ok(Vec::new())
            }
            fn list_sockets(&self) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
                Ok(Vec::new())
            }
            fn file_to_pids(&self, _path: &str) -> crate::platform::PlatResult<Vec<i32>> {
                Ok(Vec::new())
            }
            fn container_of(&self, _pid: i32) -> Option<crate::model::Source> {
                None
            }
            fn service_source(&self, _procs: &[Process]) -> Option<crate::model::Source> {
                None
            }
            fn system_stats(&self) -> Option<crate::platform::SystemStats> {
                Some(crate::platform::SystemStats {
                    mem_avail_mb: Some(2_000),
                    ..Default::default()
                })
            }
            fn mount_usage(&self) -> Vec<crate::platform::MountUsage> {
                vec![crate::platform::MountUsage {
                    target: "/data".into(),
                    total_mb: 10_000,
                    used_mb: 4_000,
                    inodes_used: Some(400_000),
                    inodes_total: Some(500_000),
                }]
            }
        }
        let now = crate::util::now_unix() as f64;
        // fresh state: no window yet → no prediction gauges, whatever the
        // platform reads
        let mut trends = crate::history::SysAlertState::default();
        let out = scrape(&QuietPlatform, None, &mut trends);
        assert!(!out.contains("witr_machine_disk_eta_hours"), "{out}");
        assert!(!out.contains("witr_machine_mem_eta_hours"), "{out}");
        // seed a steep disk trend for /data and a steep memory leak: the
        // gauges appear, naming the mount and the horizon in hours
        trends.disk_eta_hist.insert(
            "/data".into(),
            (0..41)
                .map(|i| {
                    let t = now - (41 - i) as f64 * 30.0;
                    (t, (6_000.0 - (i as f64 / 40.0) * 2_000.0) as u64)
                })
                .collect(),
        );
        trends.mem_eta_hist = (0..41)
            .map(|i| {
                let t = now - (41 - i) as f64 * 30.0;
                (t, (4_000.0 - (i as f64 / 40.0) * 3_000.0) as u64)
            })
            .collect();
        let out = scrape(&QuietPlatform, None, &mut trends);
        assert!(out.contains("witr_machine_disk_eta_hours{mount=\"/data\"}"), "{out}");
        assert!(out.contains("witr_machine_mem_eta_hours "), "{out}");
        // the horizon reads sane: 6GB→4GB disk (~5h) and the steeper memory
        // trend (~0.4h) both under their naive windows
        let eta_line = out
            .lines()
            .find(|l| l.starts_with("witr_machine_disk_eta_hours{"))
            .unwrap();
        let v: f64 = eta_line.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(v > 0.0 && v < 24.0, "{eta_line}");
        let mem_line = out
            .lines()
            .find(|l| l.starts_with("witr_machine_mem_eta_hours "))
            .unwrap();
        let v: f64 = mem_line.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(v > 0.0 && v < 2.0, "{mem_line}");
    }

    #[test]
    fn scrape_exports_service_cgroup_series_when_readable() {
        let platform = crate::platform::get();
        let out = scrape(platform.as_ref(), None, &mut crate::history::SysAlertState::default());
        // the series family appears exactly when the platform can read
        // service cgroups (Linux systemd) — elsewhere it's absent, not zero
        let readable = crate::platform::enumerate_services()
            .iter()
            .any(|s| s.mem_current.is_some());
        assert_eq!(out.contains("witr_service_memory_bytes"), readable);
        assert_eq!(out.contains("witr_service_cpu_time_seconds_total"), readable);
        if readable {
            assert!(out.contains("# TYPE witr_service_memory_bytes gauge"), "{out}");
            assert!(
                out.contains("# TYPE witr_service_cpu_time_seconds_total counter"),
                "{out}"
            );
        }
    }

    #[test]
    fn scrape_includes_machine_gauges_when_measurable() {
        let platform = crate::platform::get();
        let out = scrape(platform.as_ref(), None, &mut crate::history::SysAlertState::default());
        assert!(out.contains("witr_process_count "));
        // the waterlines ride the process table every platform lists, so
        // they emit unconditionally — armed sentinel or not. The counts
        // parse as non-negative integers but aren't bounded: a loaded CI
        // runner carries transient zombies from its own processes, and
        // this test used to race exactly that window.
        let gauge = |name: &str| {
            out.lines()
                .find_map(|l| {
                    l.strip_prefix(name)
                        .map(|v| v.trim().parse::<u64>().ok())
                })
                .flatten()
        };
        assert!(gauge("witr_machine_zombie_count ").is_some(), "{out}");
        // the D-state waterline likewise (D on Linux, U on macOS)
        assert!(gauge("witr_machine_dstate_count ").is_some(), "{out}");
        // net counters ship as a matched rx/tx pair, labeled per interface
        let has_rx = out.contains("witr_machine_net_rx_bytes_total ");
        let has_tx = out.contains("witr_machine_net_tx_bytes_total ");
        assert_eq!(has_rx, has_tx, "rx and tx counters ship together");
        if has_rx {
            assert!(out.contains("nic=\""), "per-interface label present");
        }
        // on a platform with system_stats, the always-known fields emit
        if platform.system_stats().is_some() {
            let has_mem = out.contains("witr_machine_mem_used_bytes ")
                || out.contains("witr_machine_mem_total_bytes ");
            assert!(has_mem, "memory gauges emit whenever the platform measures");
        }
        // a platform with mounts sweeps them into the fs gauges; oom kills
        // ride system_stats like the other counters (Linux has both)
        if !platform.mount_usage().is_empty() {
            assert!(
                out.contains("witr_machine_fs_used_percent{mount=\""),
                "fs gauges emit alongside the mount sweep"
            );
            assert!(out.contains("witr_machine_fs_total_bytes{mount=\""));
        }
        if platform.system_stats().map(|s| s.oom_kills).is_some() {
            assert!(
                out.contains("witr_machine_oom_kills_total "),
                "host oom counter emits with vmstat"
            );
        }
    }

    /// A tiny deterministic platform for the dashboard render.
    struct DashPlatform;
    impl Platform for DashPlatform {
        fn name(&self) -> &'static str {
            "test"
        }
        fn capabilities(&self) -> crate::platform::Capabilities {
            crate::platform::Capabilities { file_lookup: false, env: false }
        }
        fn list_processes(&self) -> crate::platform::PlatResult<Vec<Process>> {
            Ok(vec![Process {
                pid: 7,
                name: "<script>".into(),
                user: Some("bob".into()),
                cpu: Some(90.0),
                mem_kb: Some(2_048_000),
                cmdline: vec!["nginx".into(), "-g".into(), "daemon off;".into()],
                ..Default::default()
            }])
        }
        fn detail(&self, brief: &Process, _want_env: bool) -> Process {
            brief.clone()
        }
        fn port_to_sockets(&self, _port: u16) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
            Ok(Vec::new())
        }
        fn list_sockets(&self) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
            Ok(vec![crate::model::Socket {
                proto: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                local_port: 8080,
                peer_addr: None,
                peer_port: None,
                state: "LISTEN".into(),
                pid: Some(7),
            }])
        }
        fn file_to_pids(&self, _path: &str) -> crate::platform::PlatResult<Vec<i32>> {
            Ok(Vec::new())
        }
        fn container_of(&self, _pid: i32) -> Option<crate::model::Source> {
            None
        }
        fn service_source(&self, _procs: &[Process]) -> Option<crate::model::Source> {
            None
        }
        fn system_stats(&self) -> Option<crate::platform::SystemStats> {
            Some(crate::platform::SystemStats {
                cpu_percent: Some(12.5),
                mem_used_mb: Some(1000),
                mem_total_mb: Some(4000),
                load1: Some(0.10),
                disks: vec![
                    crate::platform::DiskIoSample {
                        device: "vda".into(),
                        busy_pct: Some(87.4),
                        in_flight: 3,
                        read_iops: Some(120.0),
                        write_iops: Some(45.0),
                    },
                    crate::platform::DiskIoSample {
                        device: "vdb".into(),
                        busy_pct: None,
                        in_flight: 0,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
        }
    }

    #[test]
    fn dashboard_is_zero_js_and_escapes() {
        let mut web = crate::model::Container {
            runtime: "docker".into(),
            id: "abc".into(),
            name: "web".into(),
            image: "nginx".into(),
            command: String::new(),
            state: "running".into(),
            status: "Up".into(),
            ports: String::new(),
            pod: None,
            restarts: None,
            cpu_pct: Some(4.2),
            mem_used_mb: Some(64),
            mem_total_mb: Some(512),
            compose: None,
            service: None,
            io_read_bytes: None,
            io_write_bytes: None,
            throttled_usec: None,
            oom_kills: Some(1),
            io_by_device: None,
        };
        let html = dashboard_html(&DashPlatform, &[web.clone()]);
        assert!(html.contains("http-equiv=\"refresh\""), "auto-refresh meta tag");
        assert!(!html.to_lowercase().contains("<script"), "zero JS: no script tags");
        assert!(!html.contains("<script>"), "process name is escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("12.5"), "cpu gauge renders");
        assert!(html.contains("top cpu"), "top table section");
        assert!(html.contains("top memory"));
        // the disk io section: busiest device first, the never-diffed
        // device showing a dash, hot past 80% busy
        assert!(html.contains("disk io"), "disk io section present");
        let io = html.find("disk io").unwrap();
        let vda = html.find(">vda<").unwrap();
        let vdb = html.find(">vdb<").unwrap();
        assert!(vda < vdb, "busiest device sorts first:\n{html}");
        assert!(html[io..].contains("87"), "busy pct renders: {html}");
        assert!(html[io..].contains("hot"), "80%+ busy paints hot");
        let vdb_row = &html[vdb..html[vdb..].find("</table>").map(|i| vdb + i).unwrap_or(html.len())];
        assert!(vdb_row.contains("–"), "un-diffed busy shows a dash: {vdb_row}");
        assert!(html.contains("listeners"));
        assert!(html.contains(">8080<"), "listener port in its table");
        assert!(html.contains("internet"), "wildcard bind is flagged");
        assert!(html.contains("/api/ps"), "API index still reachable from the page");
        // the container table: name, live cpu/mem and a red non-zero OOM
        assert!(html.contains("containers"), "container section present");
        assert!(html.contains(">web<"), "container name in its table");
        assert!(html.contains(">4.2<"), "container cpu renders");
        assert!(!html.to_lowercase().contains("warning"), "no stray warnings");
        // a container that never OOMed shows a plain 0
        web.oom_kills = Some(0);
        let html = dashboard_html(&DashPlatform, &[web]);
        assert!(html.contains("<td>0</td>"), "zero oom stays plain: {html}");
        // cold server: cpu is a delta between requests, dashes are fine
        struct Cold;
        impl Platform for Cold {
            fn name(&self) -> &'static str {
                "test"
            }
            fn capabilities(&self) -> crate::platform::Capabilities {
                crate::platform::Capabilities { file_lookup: false, env: false }
            }
            fn list_processes(&self) -> crate::platform::PlatResult<Vec<Process>> {
                Ok(Vec::new())
            }
            fn detail(&self, brief: &Process, _want_env: bool) -> Process {
                brief.clone()
            }
            fn port_to_sockets(&self, _port: u16) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
                Ok(Vec::new())
            }
            fn list_sockets(&self) -> crate::platform::PlatResult<Vec<crate::model::Socket>> {
                Ok(Vec::new())
            }
            fn file_to_pids(&self, _path: &str) -> crate::platform::PlatResult<Vec<i32>> {
                Ok(Vec::new())
            }
            fn container_of(&self, _pid: i32) -> Option<crate::model::Source> {
                None
            }
            fn service_source(&self, _procs: &[Process]) -> Option<crate::model::Source> {
                None
            }
        }
        let html = dashboard_html(&Cold, &[]);
        assert!(html.contains("–"), "missing gauges render a dash");
        assert!(html.contains("0 process(es)"));
    }

#[test]
    fn container_metrics_match_ids_and_carry_pressure() {
        let c = |id: &str, name: &str| crate::model::Container {
            runtime: "docker".into(),
            id: id.into(),
            name: name.into(),
            image: "alpine".into(),
            command: String::new(),
            state: "running".into(),
            status: "Up".into(),
            ports: String::new(),
            pod: None,
            restarts: None,
            cpu_pct: None,
            mem_used_mb: None,
            mem_total_mb: None,
            compose: None,
            service: None,
            io_read_bytes: None,
            io_write_bytes: None,
            throttled_usec: None,
            oom_kills: None,
            io_by_device: None,
        };
        let mut web = c("abc123def456fullid", "web");
        // quadlet-style attribution rides the info series as a label
        web.service = Some("web.service".into());
        // everything the sweeps merged in: stats + cgroup pressure
        web.cpu_pct = Some(12.5);
        web.mem_used_mb = Some(1);
        web.mem_total_mb = Some(100);
        web.throttled_usec = Some(2_500_000);
        web.oom_kills = Some(2);
        web.io_read_bytes = Some(4096);
        web.io_write_bytes = Some(8192);
        let containers = vec![web, c("ffffffffffffnostat", "idle")];
        let mut out = String::new();
        render_container_metrics(&mut out, &containers);
        // the info series carries the owning-unit label; the lean
        // cpu/mem gauges keep their identity
        assert!(out.contains("service=\"web.service\"} 1"), "{out}");
        assert!(
            out.contains("witr_container_cpu_percent{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 12.50"),
            "{out}"
        );
        assert!(
            out.contains("witr_container_mem_used_bytes{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 1048576"),
            "{out}"
        );
        // the pressure counters ride the same labels; throttle time lands
        // in seconds (rate()-able like any counter)
        assert!(out
            .contains("witr_container_throttled_seconds_total{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 2.500000"), "{out}");
        assert!(out.contains("witr_container_oom_kills_total{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 2"));
        assert!(out.contains("witr_container_io_read_bytes_total{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 4096"));
        assert!(out.contains("witr_container_io_write_bytes_total{runtime=\"docker\",id=\"abc123def456fullid\",name=\"web\"} 8192"));
        // one HELP/TYPE block per family despite many series
        assert_eq!(out.matches("# TYPE witr_container_cpu_percent").count(), 1);
        assert_eq!(out.matches("# TYPE witr_container_throttled_seconds_total").count(), 1);
        // info series: every container, one each
        assert_eq!(out.matches("witr_container_info{").count(), 2);
        assert!(
            out.contains("name=\"idle\",image=\"alpine\",state=\"running\",service=\"\"} 1"),
            "{out}"
        );
        // no sample → no cpu/mem series for that container
        assert!(!out.contains("name=\"idle\"} 12"), "{out}");
        // pressure fields absent → their series and HELP blocks stay absent
        let mut out = String::new();
        render_container_metrics(&mut out, &[c("ffffffffffffnostat", "idle")]);
        assert_eq!(out.matches("witr_container_info{").count(), 1);
        assert!(!out.contains("witr_container_cpu_percent"), "{out}");
        assert!(!out.contains("witr_container_throttled_seconds_total"), "{out}");
        assert!(!out.contains("witr_container_oom_kills_total"), "{out}");
    }
}
