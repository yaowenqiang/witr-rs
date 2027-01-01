use clap::{Parser, ValueEnum};
use std::sync::atomic::{AtomicBool, Ordering};

// --- UI language -----------------------------------------------------------------
// Help text is bilingual: Chinese by default, English under `--en`. Every
// string below is resolved while the clap Command is being built, and
// `init_language()` runs at the very top of main() — before the parse — so
// `--help`, the `--man` page and the `--completions` scripts all come out in
// the chosen language. clap's own scaffolding ("Usage:", "Options:", parse
// errors) stays English either way; clap has no i18n layer to hook.

static ENGLISH: AtomicBool = AtomicBool::new(false);

/// Pick between the Chinese (default) and English variant of a help string.
pub fn t<'a>(zh: &'a str, en: &'a str) -> &'a str {
    if ENGLISH.load(Ordering::Relaxed) {
        en
    } else {
        zh
    }
}

/// Pre-scan the raw argv for `--en` before the clap parse — the language has
/// to be known while the Command (and every help string in it) is built.
pub fn init_language() {
    if std::env::args_os().any(|a| a == "--en") {
        ENGLISH.store(true, Ordering::Relaxed);
    }
}

// Shell for `--completions`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

// Metric for `--top`.
#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
pub enum TopMetric {
    #[value(help = t("进程生命周期内的平均 CPU 占用率", "Lifetime average CPU percent"))]
    Cpu,
    #[value(help = t("常驻内存大小（RSS）", "Resident set size"))]
    Mem,
    #[value(help = t(
        "打开的描述符数（Linux 开销小；macOS 一次 lsof 扫描；Windows 一次 PowerShell 句柄扫描）",
        "Open descriptor count (Linux cheap; one lsof scan on macOS; one PowerShell handle sweep on Windows)"
    ))]
    Fd,
    #[value(help = t("累计磁盘 I/O 字节数（读 + 写；Linux /proc）", "Cumulative disk I/O bytes (read + write; Linux /proc)"))]
    Io,
    #[value(help = t(
        "磁盘 I/O 速率（字节/秒，读 + 写；需要相隔一秒的两次采样——或一次正在运行的 --watch——才能做差分）",
        "Disk I/O rate in bytes/s (read + write; needs two samples one second apart — or a running --watch — to take the delta)"
    ))]
    IoRate,
    #[value(help = t(
        "启动至今的时长——最旧的在前（“开机以来一直跑着的是什么”）",
        "Time since start — oldest first (\"what has been running since boot\")"
    ))]
    Age,
    #[value(help = t(
        "GPU SM 占用率（NVIDIA，需要 nvidia-smi；无 GPU 或非 NVIDIA 时没有该指标）",
        "GPU SM utilization (NVIDIA, needs nvidia-smi; absent without an NVIDIA GPU)"
    ))]
    Gpu,
    #[value(help = t(
        "内核线程数（三平台随整表携带：Linux /proc stat、Windows 线程快照、macOS ps nlwp）——线程泄漏的进程榜",
        "Kernel thread count (carried with the table on all three platforms: Linux /proc stat, the Windows thread snapshot, macOS ps nlwp) — the thread-leak ranking"
    ))]
    Threads,
    #[value(help = t(
        "ESTABLISHED 连接数（--alert-conn 的排行版——谁攥着最多的活动连接）",
        "ESTABLISHED connection count (the ranking twin of --alert-conn — who holds the most live connections)"
    ))]
    Conn,
    #[value(help = t(
        "TCP 吞吐速率（字节/秒，发 + 收；两次 ss(8) 采样差分——或一次正在运行的 --watch；Linux 且 PATH 上有 ss 时可用）——谁在吃网卡的进程榜",
        "TCP throughput in bytes/s (sent + received; diffed from two ss(8) sweeps — or a running --watch; Linux with ss(8) on PATH) — who is eating the NIC"
    ))]
    Net,
    #[value(help = t(
        "GPU 显存占用（NVIDIA，需要 nvidia-smi）——显存吃最多的进程榜",
        "GPU dedicated memory (NVIDIA, needs nvidia-smi) — the VRAM ranking"
    ))]
    GpuMem,
    #[value(help = t(
        "进程被换出到 swap 的内存（Linux VmSwap）——内存吃紧时“谁蹲在 swap 里”的进程榜",
        "Memory swapped out per process (Linux VmSwap) — who is sitting in swap when the machine runs tight"
    ))]
    Swap,
}

impl TopMetric {
    pub fn header(&self) -> &'static str {
        match self {
            TopMetric::Cpu => "CPU%",
            TopMetric::Mem => "RSS",
            TopMetric::Fd => "FDS",
            TopMetric::Io => "IO",
            TopMetric::IoRate => "IO/S",
            TopMetric::Age => "AGE",
            TopMetric::Gpu => "GPU%",
            TopMetric::Threads => "THR",
            TopMetric::Conn => "CONNS",
            TopMetric::Net => "NET",
            TopMetric::GpuMem => "VRAM",
            TopMetric::Swap => "SWAP",
        }
    }
}

// Worked examples at the bottom of --help — kept out of the attribute so the
// bilingual block stays readable.
const EXAMPLES_ZH: &str = "示例：
  witr-rs                  列出所有进程
  witr-rs --tree           完整进程树
  witr-rs nginx            nginx 为什么在运行？
  witr-rs --pid 1234       检查一个 pid
  witr-rs --port 8080      谁占着这个端口？
  witr-rs --file /var/log/x.log   谁打开着这个文件？
  witr-rs -c web           容器 \"web\" 为什么在运行？
  witr-rs nginx --warnings 只看告警
  witr-rs nginx --env      打印进程命令行与环境变量
  witr-rs nginx --tree     完整祖先树
  witr-rs -i --port 8080   在 TUI 中打开该端口
  witr-rs --top cpu        最忙的 15 个进程，不进 TUI
  witr-rs --top age        什么进程跑得最久
  witr-rs --top cpu --watch 5   每 5 秒刷新排行
  witr-rs --top mem -n 30 --csv   内存前 30 名，CSV 格式
  witr-rs --watch 5 --record load.csv   每 5 秒记录一行 csv 样本
  witr-rs --watch 5 --record samples.jsonl   ……每帧一条 json 信封
  witr-rs --watch 5 --alert-cpu 90 --alert-exec 'curl -s $HOOK -d \"$WITR_ALERT_NAME\"'   无头看门狗
  witr-rs --watch 5 --times 12   有界 watch：采样一分钟，打印摘要后退出
  witr-rs --snap           自动快照（自动轮换，保留 10 份）
  witr-rs --snap=now.json --sockets   同时记录 LISTEN 端口，供之后 --diff
  witr-rs --diff last      距上次自动快照有什么变化
  witr-rs --diff last --json   ……JSON 格式
  witr-rs --report-html status.html   自包含 HTML 报告
  witr-rs --audit 'make build'   运行命令并报告其子树的资源足迹
  witr-rs node --kill            杀掉所有匹配的进程
  witr-rs node --kill-tree --signal KILL   ……连同所有后代
  witr-rs --watch 2 --alert-port 9090        :9090 出现新监听时告警
  witr-rs --watch 2 --alert-port '!8080' --alert-repeat 60   ……:8080 一直不在就反复催
  witr-rs --top io-rate          按磁盘 I/O 速率排最忙
  witr-rs nginx --logs --grep error   最近 100 行日志，过滤后
  witr-rs --ports          所有监听端口及其归属进程，一张表
  witr-rs --ports --watch 2   端口表常驻刷新（Ctrl-C 退出）
  witr-rs --by-name        按程序身份聚合：几个实例、共吃多少 CPU/内存
  witr-rs --port 8080 --wait          阻塞到有人监听 :8080（wait-for-deploy）
  witr-rs --pid 1234 --wait gone --timeout 60   阻塞到 1234 退出，最多等一分钟
  witr-rs nginx --pids-only | xargs kill   只打印匹配 pid，接管道
  witr-rs --watch 5 --alert-load 8 --alert-mem-pct 90   整机看门狗
  witr-rs --watch 30 --diff-auto 30   每 30 秒打印一次进程表漂移
  witr-rs --serve :9100    在 :9100 暴露 Prometheus 指标（curl :9100/api/ps 取 JSON）
  witr-rs --sys            整机仪表盘：CPU/内存/负载/磁盘/网卡/温度/PSI（--watch 2 常驻）
  witr-rs --top threads    线程数最多的进程（--top conn 看谁攥着最多连接）
  witr-rs --watch 10 --alert-container   无头容器哨兵：容器退出/OOM/crash loop 即喊
  witr-rs --watch 5 --alert-deviation 10   自基线哨兵：安静进程突然持续繁忙即喊
  witr-rs --agg day.csv --schema   这份录制带什么、能判哪些哨兵
  witr-rs --agg day.csv --check --alert-fd 500   把句柄阈值放到昨晚的录制上
  witr-rs --events-digest logs/*.jsonl --by-day   哪天最吵、哪天安静
  witr-rs --events-digest this.jsonl --compare last.jsonl   哪个哨兵变吵了
  witr-rs --plot load.csv load-after.csv   自包含 html 曲线图,多文件叠加
  witr-rs --samples load.csv   在 TUI 里逐时刻走查录制的机器曲线
  witr-rs --watch 5 --record day.csv --record-fds   采一晚,白天复盘
  witr-rs --watch 5 --alert-user-cpu 'www=200' --install-service   每用户看门狗
  witr-rs --man witr-rs.1  写出 man 手册页";

const EXAMPLES_EN: &str = "Examples:
  witr-rs                  list all processes
  witr-rs --tree           full process tree
  witr-rs nginx            why is nginx running?
  witr-rs --pid 1234       inspect one pid
  witr-rs --port 8080      who owns this port?
  witr-rs --file /var/log/x.log   who holds this file open?
  witr-rs -c web           why is container \"web\" running?
  witr-rs nginx --warnings show only the warnings
  witr-rs nginx --env      print the process environment
  witr-rs nginx --tree     full ancestry tree
  witr-rs -i --port 8080   TUI opened on this port
  witr-rs --top cpu        hottest 15 processes, no TUI
  witr-rs --top age        what has been running the longest
  witr-rs --top cpu --watch 5   refresh the top ranking every 5s
  witr-rs --top mem -n 30 --csv   top-30 memory as CSV
  witr-rs --watch 5 --record load.csv   record a csv sample every 5s
  witr-rs --watch 5 --record samples.jsonl   ...as one json envelope per tick
  witr-rs --watch 5 --alert-cpu 90 --alert-exec 'curl -s $HOOK -d \"$WITR_ALERT_NAME\"'   headless watchdog
  witr-rs --watch 5 --times 12   bounded watch: sample a minute, print the digest, exit
  witr-rs --snap           auto snapshot (rotates, keeps 10)
  witr-rs --snap=now.json --sockets   also record LISTEN ports for a later --diff
  witr-rs --diff last      what changed since the last auto snapshot
  witr-rs --diff last --json   ...as JSON
  witr-rs --report-html status.html   self-contained html report
  witr-rs --audit 'make build'   run a command, report its subtree resource footprint
  witr-rs node --kill            kill every matching process
  witr-rs node --kill-tree --signal KILL   ...and every descendant
  witr-rs --watch 2 --alert-port 9090        alert when something starts listening on :9090
  witr-rs --watch 2 --alert-port '!8080' --alert-repeat 60   ...and keep nagging while :8080 is down
  witr-rs --top io-rate          hottest processes by disk-I/O rate
  witr-rs nginx --logs --grep error   last 100 log lines, filtered
  witr-rs --ports          every listening port and its owner, one table
  witr-rs --ports --watch 2   keep the port table refreshed (Ctrl-C to stop)
  witr-rs --by-name        aggregate by identity: how many instances, total cpu/memory
  witr-rs --port 8080 --wait          block until something listens on :8080 (wait-for-deploy)
  witr-rs --pid 1234 --wait gone --timeout 60   block until 1234 exits, at most a minute
  witr-rs nginx --pids-only | xargs kill   print matching pids only, feed a pipe
  witr-rs --watch 5 --alert-load 8 --alert-mem-pct 90   machine-wide watchdog
  witr-rs --watch 30 --diff-auto 30   print process-table drift every 30s
  witr-rs --serve :9100    expose Prometheus metrics on :9100 (curl :9100/api/ps for JSON)
  witr-rs --sys            the machine dashboard: cpu/mem/load/disk/nic/temp/psi (--watch 2 to keep it live)
  witr-rs --top threads    most-threaded processes (--top conn for who holds the most connections)
  witr-rs --watch 10 --alert-container   headless container sentinel: exit/OOM/crash loop shouts
  witr-rs --watch 5 --alert-deviation 10   self-baseline sentinel: a quiet process suddenly staying busy shouts
  witr-rs --agg day.csv --schema   what does this recording carry, what can it judge
  witr-rs --agg day.csv --check --alert-fd 500   replay last night against the fd threshold
  witr-rs --events-digest logs/*.jsonl --by-day   which day was the noisy one
  witr-rs --events-digest this.jsonl --compare last.jsonl   which sentinel got louder
  witr-rs --plot load.csv load-after.csv   self-contained html charts, curves overlaid
  witr-rs --samples load.csv   walk the recording's machine curves in the TUI
  witr-rs --watch 5 --record day.csv --record-fds   record a night, replay it in the morning
  witr-rs --watch 5 --alert-user-cpu 'www=200' --install-service   the per-user watchdog
  witr-rs --man witr-rs.1  write the man page";

fn examples() -> &'static str {
    if ENGLISH.load(Ordering::Relaxed) {
        EXAMPLES_EN
    } else {
        EXAMPLES_ZH
    }
}

impl Cli {
    /// Fold the user config under the CLI flags: the file holds defaults,
    /// an explicit flag wins. Applied once right after load so every
    /// downstream consumer (validation, watch loop, TUI seeds) sees the
    /// resolved value. Only the alert knobs participate — the TUI keys
    /// (refresh_secs/sort/notify/paused/watch/notes) are read at their own
    /// use sites.
    pub fn apply_config(&mut self, cfg: &crate::config::Config) {
        self.alert_cpu = self.alert_cpu.or(cfg.alert_cpu);
        self.alert_mem = self.alert_mem.or(cfg.alert_mem);
        self.alert_fd = self.alert_fd.or(cfg.alert_fd);
        self.alert_io = self.alert_io.or(cfg.alert_io);
        self.alert_conn = self.alert_conn.or(cfg.alert_conn);
        self.alert_threads = self.alert_threads.or(cfg.alert_threads);
        self.alert_container = self.alert_container || cfg.alert_container.unwrap_or(false);
        self.alert_container_cpu = self.alert_container_cpu.or(cfg.alert_container_cpu);
        self.alert_container_mem_pct = self.alert_container_mem_pct.or(cfg.alert_container_mem_pct);
        self.alert_load = self.alert_load.or(cfg.alert_load);
        self.alert_mem_pct = self.alert_mem_pct.or(cfg.alert_mem_pct);
        self.alert_count = self.alert_count.or(cfg.alert_count);
        self.alert_disk = self.alert_disk.or(cfg.alert_disk);
        self.alert_disk_eta = self.alert_disk_eta.or(cfg.alert_disk_eta);
        self.alert_inodes = self.alert_inodes.or(cfg.alert_inodes);
        self.alert_gpu_mem_pct = self.alert_gpu_mem_pct.or(cfg.alert_gpu_mem_pct);
        self.alert_deleted_gb = self.alert_deleted_gb.or(cfg.alert_deleted_gb);
        self.alert_exe_changed = self.alert_exe_changed || cfg.alert_exe_changed.unwrap_or(false);
        self.alert_new_remote = self.alert_new_remote || cfg.alert_new_remote.unwrap_or(false);
        self.alert_timers_stale = self.alert_timers_stale.or(cfg.alert_timers_stale);
        self.alert_leak = self.alert_leak.or(cfg.alert_leak);
        self.alert_fd_leak = self.alert_fd_leak.or(cfg.alert_fd_leak);
        self.alert_thr_leak = self.alert_thr_leak.or(cfg.alert_thr_leak);
        self.alert_mem_eta = self.alert_mem_eta.or(cfg.alert_mem_eta);
        self.alert_disk_busy = self.alert_disk_busy.or(cfg.alert_disk_busy);
        self.alert_temp = self.alert_temp.or(cfg.alert_temp);
        self.alert_zombies = self.alert_zombies.or(cfg.alert_zombies);
        self.alert_dstate = self.alert_dstate.or(cfg.alert_dstate);
        self.alert_failed_units = self.alert_failed_units.or(cfg.alert_failed_units);
        self.alert_net = self.alert_net.or(cfg.alert_net);
        self.alert_psi = self.alert_psi.or(cfg.alert_psi);
        self.alert_mem_avail_mb = self.alert_mem_avail_mb.or(cfg.alert_mem_avail_mb);
        self.alert_swap_pct = self.alert_swap_pct.or(cfg.alert_swap_pct);
        self.alert_retrans = self.alert_retrans.or(cfg.alert_retrans);
        self.alert_nic_drop = self.alert_nic_drop.or(cfg.alert_nic_drop);
        self.alert_oom = self.alert_oom.or(cfg.alert_oom);
        self.alert_net_per_proc = self.alert_net_per_proc.or(cfg.alert_net_per_proc);
        self.alert_service_mem = self.alert_service_mem.or(cfg.alert_service_mem);
        self.alert_service_cpu = self.alert_service_cpu.or(cfg.alert_service_cpu);
        self.alert_service_io = self.alert_service_io.or(cfg.alert_service_io);
        self.alert_listen_change = self.alert_listen_change || cfg.alert_listen_change.unwrap_or(false);
        self.alert_service_conns = self.alert_service_conns.or(cfg.alert_service_conns);
        self.alert_deviation = self.alert_deviation.or(cfg.alert_deviation);
        self.record_max_mb = self.record_max_mb.or(cfg.record_max_mb);
        self.record_fds = self.record_fds || cfg.record_fds.unwrap_or(false);
        self.record_conns = self.record_conns || cfg.record_conns.unwrap_or(false);
        self.record_net = self.record_net || cfg.record_net.unwrap_or(false);
        self.alert_repeat = self.alert_repeat.or(cfg.alert_repeat);
        if self.alert_exec.is_none() {
            self.alert_exec = cfg.alert_exec.clone();
        }
        if self.alert_webhook.is_none() {
            self.alert_webhook = cfg.alert_webhook.clone();
        }
        if self.serve_token.is_none() {
            self.serve_token = cfg.serve_token.clone();
        }
        if self.alert_silence.is_empty() {
            self.alert_silence = cfg.alert_silence.clone();
        }
        if self.alert_user_procs.is_empty() {
            self.alert_user_procs = cfg.alert_user_procs.clone();
        }
        if self.alert_user_cpu.is_empty() {
            self.alert_user_cpu = cfg.alert_user_cpu.clone();
        }
        if self.alert_user_mem.is_empty() {
            self.alert_user_mem = cfg.alert_user_mem.clone();
        }
        if self.alert_new_proc.is_empty() {
            self.alert_new_proc = cfg.alert_new_proc.clone();
        }
    }
}

// witr-rs 的命令行定义。帮助文本双语：默认中文，`--en` 切换英文——每个
// 帮助串都经 t() 在 Command 构建时定稿，语言由 init_language() 预扫描决定。
#[derive(Parser, Debug, Clone)]
#[command(
    name = "witr-rs",
    version,
    about = t(
        "Why is this running? —— 给出进程名、PID、端口或文件，一路追溯它是被谁、以何种方式拉起来的。pranshuparmar/witr 的 Rust 重写版",
        "Why is this running? — trace processes, ports and files back to what started them. A Rust rewrite inspired by pranshuparmar/witr"
    ),
    after_help = examples()
)]
pub struct Cli {
    #[arg(
        value_name = "NAMES",
        help = t(
            "要溯源的进程名，可给多个（子串匹配；配合 --exact 精确匹配）。完全不带目标时，witr-rs 列出所有进程",
            "Process name(s) to trace (substring match; combine with --exact). With no target at all, witr-rs lists every process"
        )
    )]
    pub names: Vec<String>,

    #[arg(
        short = 'p',
        long = "pid",
        value_name = "PID",
        help = t("按 PID 溯源（可重复）", "Trace by pid (repeatable)")
    )]
    pub pids: Vec<i32>,

    #[arg(
        long = "port",
        value_name = "PORT",
        help = t("按本地端口溯源（可重复）", "Trace by local port (repeatable)")
    )]
    pub ports: Vec<u16>,

    #[arg(
        short = 'f',
        long = "file",
        value_name = "PATH",
        help = t(
            "按打开的文件路径溯源（可重复；支持 /var/log/*.log 这类通配符，匹配所有已存在的文件）",
            "Trace by open file path (repeatable; globs like /var/log/*.log match every existing file)"
        )
    )]
    pub files: Vec<String>,

    #[arg(
        short = 'c',
        long = "container",
        value_name = "QUERY",
        help = t(
            "按容器溯源（名称、镜像、ID 前缀；可重复）",
            "Trace by container (name, image, id prefix; repeatable)"
        )
    )]
    pub containers: Vec<String>,

    #[arg(
        short = 'x',
        long,
        help = t("进程名按精确匹配，而非子串匹配", "Match names exactly instead of by substring")
    )]
    pub exact: bool,

    #[arg(
        short = 't',
        long,
        help = t("把祖先链显示为进程树", "Show the ancestry as a tree")
    )]
    pub tree: bool,

    #[arg(
        short = 's',
        long,
        help = t("每个匹配结果只输出一行（便于脚本处理）", "Single-line output per match (for scripts)")
    )]
    pub short: bool,

    #[arg(
        short = 'u',
        long = "unit",
        value_name = "UNIT",
        help = t(
            "systemd 单元报告:状态行(Load/Active/Sub)、主 pid、重启计数、开机自启与否、上次退出码/信号,--logs 附 journal 尾巴(--grep 过滤)——失败单元为什么挂,一条命令说完。发现 failed 退出码 1,干净 0,不存在 2",
            "A systemd unit report: the status line (Load/Active/Sub), main pid, restart count, enablement, last exit code/signal, with --logs appending a journal tail (--grep filters) — why a unit is failed, one command. Exit 1 when failed, 0 clean, 2 when missing"
        )
    )]
    pub unit: Option<String>,

    #[arg(
        long,
        help = t(
            "过滤 --services 只看失败的单元(Linux:systemctl 的 failed 清单;macOS:launchctl 的崩溃标签;Windows:SCM 的 Stopped+ExitCode)——巡检探针,无失败退出码 0",
            "Filters --services down to failed units (Linux: the systemctl failed list; macOS: launchctl's crashed labels; Windows: the SCM's Stopped+ExitCode set) — a patrol probe, exit 0 when nothing failed"
        )
    )]
    pub failed: bool,

    #[arg(
        long = "conns-by-unit",
        help = t(
            "搭配 --services：把连接表按属主单元折叠成服务×连接矩阵——列 UNIT / CONNS / TOP PEERS（按连接数排的对端 top 3，\"这个服务在和谁说话\"的服务级出网审计；属主经 cgroup 路径归到 systemd 单元，无人认领的归 \"-\" 行）。--csv / --markdown / --json 同样支持",
            "Pairs with --services: fold the connection table by owning unit into a services×connections matrix — columns UNIT / CONNS / TOP PEERS (the top-3 peers by connection count; the service-level egress audit for \"who is this service talking to\"; owners attribute through their cgroup paths to systemd units, unclaimed sockets land on the \"-\" row). --csv / --markdown / --json work too"
        )
    )]
    pub services_conns: bool,

    #[arg(
        long,
        help = t(
            "环境自检:逐项探测每个可选能力(systemd / journalctl / ss / nvidia-smi / 容器运行时 / kubectl / git / 权限 / cgroup v2 / 服务 cgroup 三计数器 / socket 归因)——可用的打勾、缺失的说明原因并列出因此沉默的旗标。信息性命令,退出码恒 0;--json 出机读版。\"GPU 列为什么是空的\"这类问题一条命令见分晓",
            "The environment self-check: probes every optional capability live (systemd / journalctl / ss / nvidia-smi / container runtimes / kubectl / git / privileges / cgroup v2 / service cgroup counters / socket attribution) — available ones ticked, missing ones explained with the flags that go silent without them. Informational, exit 0 always; --json emits the machine-readable version. \"Why is the GPU column empty\" — one command answers"
        )
    )]
    pub doctor: bool,

    #[arg(
        long,
        help = t(
            "systemd timers 巡检清单:每个计时器的下次/上次触发(原生 systemd 措辞)、已过时长与激活的服务——\"该跑没跑\",从未触发的计时器黄色标出 never fired。--json / --csv / --markdown 同样支持",
            "The systemd timers patrol list: next/last trigger (raw systemd phrasing), elapsed since, and the activated service per timer — \"did it run when it should\"; a timer that never fired is flagged yellow as never fired. --json / --csv / --markdown work too"
        )
    )]
    pub timers: bool,

    #[arg(
        long = "baseline-save",
        value_name = "FILE",
        help = t(
            "保存安全基线:进程身份集(name|exe|user 三元,跨重启可比)+ 监听端口集 + 服务单元名存为 JSON——配 --sockets 一并记录端口;--baseline FILE 的常态参照。退出码恒 0",
            "Save a security baseline: the process identity set (name|exe|user triples, comparable across reboots) + the listener set + service unit names as JSON — pair with --sockets to record ports; the norm --baseline FILE judges against. Exit 0 always"
        )
    )]
    pub baseline_save: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = t(
            "对照安全基线体检:新出现的进程身份、消失的身份、新/消失的监听端口、新服务与失败的服务逐行点名——\"不在基线里的东西,默认按入侵者处理\"。任何漂移退出码 1,干净 0;--json 出机读版。配 --sockets 保存的基线才含端口对比",
            "Check live state against a security baseline: new process identities, vanished ones, new/vanished listeners, new and failed services named line by line — anything not in the baseline is an intruder until proven otherwise. Exit 1 on any drift, 0 clean; --json emits the machine-readable version. Baselines saved with --sockets include the port comparison"
        )
    )]
    pub baseline: Option<String>,

    #[arg(
        long = "alert-baseline",
        value_name = "FILE",
        help = t(
            "基线漂移哨兵:--watch 下逐拍对照基线,新出现的进程身份或新监听端口即触发(每身份/端口一次)——常态之外皆为信号。消失不报(退出事件已另有其账);基线文件随 --baseline-save 生成。TUI 和 --watch",
            "The baseline-drift sentinel: while --watch runs, each tick is judged against the baseline — a new process identity or a new listening port fires once (per identity/port). Vanishing doesn't fire (exit events have their own bookkeeping); the baseline file comes from --baseline-save. TUI and --watch"
        )
    )]
    pub alert_baseline: Option<String>,

    #[arg(
        long,
        help = t(
            "列出已删除但仍被进程攥着的文件(尺寸降序,总计可回收量)——\"df 满、du 不满\"的经典谜题一条命令解:日志轮转失败、未卸载数据库临时文件都躲在这。发现即退出码 1,干净则 0;--csv / --markdown / --json 同样支持",
            "List open-but-deleted files still held by processes (size desc, with the reclaimable total) — the classic \"df full, du disagrees\" puzzle in one command: failed log rotations and unlinked database temp files all hide here. Exit 1 when any exist, 0 clean; --csv / --markdown / --json work too"
        )
    )]
    pub deleted: bool,

    #[arg(
        long,
        value_name = "Z",
        num_args = 0..=1,
        default_missing_value = "3.5",
        help = t(
            "舰队离群检测:对每台 --remote 主机的各指标(load / cpu / 内存 / swap / 磁盘占用 / 磁盘忙 / 已删除占用 / GPU 显存)计算相对舰队中位数的稳健 z-score(Iglewicz–Hoaglin,MAD 抗离群自身污染),|z| ≥ 阈值(默认 3.5)即点名——\"20 台同角色机器,哪台不对劲\";单机阈值永远抓不到配置漂移与静默失控。少于 3 台上报的指标跳过。发现离群退出码 1",
            "Fleet outlier detection: computes each --remote host's robust z-score against the fleet median per metric (load / cpu / memory / swap / disk usage / disk busy / deleted hold / GPU memory — Iglewicz–Hoaglin, MAD resists pollution by the outlier itself), naming hosts at or over the threshold (default 3.5) — \"twenty identical machines: which one is off\"; per-machine thresholds never catch config drift or silent runaway. Metrics with fewer than three reporters skip. Exit 1 when any outlier"
        )
    )]
    pub outliers: Option<f64>,

    #[arg(
        long = "alert-deleted-gb",
        value_name = "GB",
        help = t(
            "已删除占用哨兵:被攥着的已删除文件总量(GB)连续 5 次采样超过该值即触发,详情点名最大的几个——日志轮转失败的累积信号,df 已经在疼而 du 找不到凶手。Linux。TUI 和 --watch",
            "Deleted-hold sentinel: fires when the total held-deleted space exceeds this many GB for 5 consecutive samples, the detail naming the biggest holders — the accumulating signature of a failed log rotation; df already hurts while du can't find the culprit. Linux. TUI and --watch"
        )
    )]
    pub alert_deleted_gb: Option<f64>,

    #[arg(
        long,
        help = t(
            "二进制替换哨兵:同一 exe 路径的内容(sha256)变化即触发,详情点名路径与新旧哈希前缀——挖矿木马替换二进制、持久化后门覆盖合法服务的第一现场。首见路径静默建基线,之后每拍只 stat(mtime 未变零成本);unreadable 跳过。TUI 和 --watch",
            "Binary-replacement sentinel: fires when an exe path's content (sha256) changes, the detail naming the path and both hash prefixes — the first scene of a miner swapping binaries or a backdoor overwriting a legit service. First-seen paths arm silently; afterwards each tick is just a stat (zero cost while mtime holds); unreadable skips. TUI and --watch"
        )
    )]
    pub alert_exe_changed: bool,

    #[arg(
        long,
        help = t(
            "新外联哨兵:进程首次连出某个新远程地址即触发,详情点名地址——数据外传与 C2 回连的第一现场。首轮静默建基线(已连接的都是常态);回环地址不计;每 pid 基线上限 512 个地址(浏览器型进程诚实封顶)。armed 时每拍付一次 ss 扫描(--alert-net-per-proc 的先例)。TUI 和 --watch",
            "New-remote sentinel: fires the first time a process connects to a remote address it has never used — the first scene of data exfiltration or C2 callback. The first sweep builds the baseline silently (already-connected is the norm); loopback never counts; each pid's baseline caps at 512 addresses (browser-class processes cap honestly). An armed run pays one ss sweep per tick (the --alert-net-per-proc precedent). TUI and --watch"
        )
    )]
    pub alert_new_remote: bool,

    #[arg(
        long = "alert-timers-stale",
        value_name = "FACTOR",
        help = t(
            "计时器失拍哨兵:OnUnitActiveSec 型计时器的上次触发距今超过 FACTOR 个周期即触发,详情点名最严重的计时器与其超出倍数——\"该跑没跑\":每分钟采集的计时器若 3 小时没跑,16 倍失拍一目了然。OnCalendar 型计时器无法从 systemd 读出周期,如实跳过。TUI 和 --watch",
            "Timer-staleness sentinel: fires when an OnUnitActiveSec-type timer's last trigger is older than FACTOR multiples of its period, the detail naming the worst offender and its overrun — a per-minute collection timer going 3 hours without running is a 16× miss visible at a glance. OnCalendar-type timers' periods aren't readable from systemd; they honestly sit out. TUI and --watch"
        )
    )]
    pub alert_timers_stale: Option<f64>,

    #[arg(
        long = "state-file",
        value_name = "FILE",
        help = t(
            "哨兵状态持久化:eta 趋势窗口、exe 替换基线与 OOM 计数锚点每拍原子写入该文件,启动时读回——months-long watchdog 重启不再丢十分钟的趋势积累、不再重哈希全表、不再因 OOM 锚点丢失产生假尖峰。pid 键控的状态(泄漏闩锁、外联基线)不持久——pid 跨重启无意义,安全哨兵在重启后从零重新武装是诚实行为",
            "Sentinel state persistence: the eta trend windows, the exe-replacement baseline and the OOM counter anchor are atomically written to this file each tick and read back on start — a months-long watchdog restart no longer loses ten minutes of trend accrual, no longer re-hashes the whole binary table, no longer false-spikes from a lost OOM anchor. pid-keyed state (leak latches, remote baselines) deliberately doesn't persist — pids churn across restarts, and the security sentinels re-arming from zero is the honest behavior"
        )
    )]
    pub state_file: Option<String>,

    #[arg(short = 'j', long, help = t("输出机器可读的 JSON", "Machine-readable JSON"))]
    pub json: bool,

    #[arg(
        long = "warnings",
        help = t("只显示为匹配进程采集到的告警", "Show only the collected warnings for the matched process(es)")
    )]
    pub warnings: bool,

    #[arg(
        long = "env",
        help = t(
            "只打印进程的命令行与环境变量，不输出其他内容",
            "Print the process command and environment variables, nothing else"
        )
    )]
    pub env: bool,

    #[arg(
        long = "no-color",
        help = t(
            "关闭彩色输出（同时遵循 NO_COLOR 环境变量）",
            "Disable colored output (also honors the NO_COLOR environment variable)"
        )
    )]
    pub no_color: bool,

    #[arg(
        long = "list",
        help = t(
            "即使在终端下也强制输出静态进程列表（无参数时默认进 TUI）",
            "Force the static process listing even on a terminal (no args = TUI)"
        )
    )]
    pub list: bool,

    #[arg(
        long = "ports",
        help = t(
            "列出所有 LISTEN 套接字及其归属进程——一次性表格版的端口总览（端口、协议、暴露范围、归属进程；SCOPE：internet=0.0.0.0/:: 通配绑定、外网可达，loopback=仅本机，iface=具体地址）。可搭配 --csv / --json。属于无目标操作：不能与目标同时使用",
            "List every LISTEN socket with its owning processes — the Ports overview as a one-shot table (port, proto, exposure scope, owners; SCOPE: internet = wildcard 0.0.0.0/:: bind, reachable from anywhere; loopback = this host only; iface = specific addresses). Pairs with --csv / --json. A no-target operation: cannot be combined with targets"
        )
    )]
    pub ports_list: bool,

    #[arg(
        short = 'i',
        long = "interactive",
        help = t(
            "即使带了目标也打开交互式 TUI，并直接定位到目标（每类目标限一个：进程名、PID、端口、文件、容器）",
            "Open the interactive TUI even with targets, seeded from them (one target per type: name, pid, port, file, container)"
        )
    )]
    pub interactive: bool,

    #[arg(
        long = "export",
        help = t(
            "输出纯文本诊断报告（进程身份、来源、祖先链、环境变量取值、打开的文件）——可与任意目标搭配",
            "Plain-text diagnostic report (identity, source, chain, env values, open files) — combine with any target"
        )
    )]
    pub export: bool,

    #[arg(
        long = "pids-only",
        help = t(
            "只打印目标匹配到的 pid（空格分隔一行）——`witr-rs nginx --pids-only | xargs kill` 的管道用法；无匹配退出码 2",
            "Print only the pids the targets matched (space-separated, one line) — the `witr-rs nginx --pids-only | xargs kill` pipe; exit 2 when nothing matched"
        )
    )]
    pub pids_only: bool,

    #[arg(
        long = "recent",
        value_name = "DURATION",
        help = t(
            "只列出在该时间窗内启动的进程（30、30s、5m、2h、1d、1h30m）。过滤列表输出；不能与目标同时使用",
            "Only list processes started within this window (30, 30s, 5m, 2h, 1d, 1h30m). Filters the listing; cannot be combined with targets"
        )
    )]
    pub recent: Option<String>,

    #[arg(
        long = "top",
        value_name = "METRIC",
        help = t(
            "按该指标输出前 N 名进程，代替完整列表（默认 N = 15，可用 --count 覆盖）。属于无目标操作：不能与目标同时使用",
            "Print the top N processes by this metric instead of a full listing (default N = 15, override with --count). A no-target operation: cannot be combined with targets"
        )
    )]
    pub top: Option<TopMetric>,

    #[arg(
        short = 'n',
        long = "count",
        value_name = "N",
        help = t("--top 的行数（默认 15）", "Row count for --top (default 15)")
    )]
    pub count: Option<usize>,

    #[arg(
        long,
        help = t(
            "把 --top 榜按用户聚合：每个用户一行（该用户全部进程的指标求和；Age 这类非可加指标取最大），按值排名——多租户机器上“哪个用户在吃这台机器”一目了然。列 USER / 值 / PROCS / 最大贡献进程；--remote 舰队按 (主机, 用户) 聚合。搭配 --top 使用；--agg FILE --by-user 则把录制按用户上卷（逐拍求和，RSS 读作同时驻留足迹）",
            "Aggregate the --top board by user: one row per user (the metric summed over their processes; non-additive metrics like age take the max), ranked by value — which user is eating the box on a shared host. Columns USER / value / PROCS / top contributor; --remote fleets aggregate per (host, user). Pairs with --top; --agg FILE --by-user rolls a recording up by owner instead (per-tick sums, RSS read as the simultaneous footprint)"
        )
    )]
    pub by_user: bool,

    #[arg(
        long = "by-name",
        help = t(
            "按程序身份（名字 + 用户）聚合整张进程表：实例数 / ΣCPU / Σ内存 / Σ累计 CPU 时间——回答“8 个 node 进程一共吃了多少”。属于无目标操作；可搭配 --csv / --markdown / --json / --watch",
            "Aggregate the whole table by program identity (name + user): instance count / ΣCPU / Σmemory / Σlifetime CPU time — \"what do the 8 node processes cost together\". A no-target operation; pairs with --csv / --markdown / --json / --watch"
        )
    )]
    pub by_name: bool,

    #[arg(
        long,
        help = t(
            "列出全部僵尸进程（state Z）及其父进程——谁的锅一眼可见。发现僵尸退出码 1，干净则 0，脚本可直接判断。属于无目标操作；--csv / --markdown / --json 同样支持",
            "List every zombie process (state Z) with its parent — whose fault it is, at a glance. Exit 1 when any zombie exists, 0 when clean, so scripts can branch. A no-target operation; --csv / --markdown / --json work too"
        )
    )]
    pub zombies: bool,

    #[arg(
        long,
        help = t(
            "列出卡在 uninterruptible wait（Linux state D / macOS state U）的进程——存储或 NFS 挂起时 CPU 空闲而 load 顶天，成排 D 态就是现场；--alert-dstate 盯水位，这个列名单。发现即退出码 1，干净则 0。属于无目标操作；--csv / --markdown / --json 同样支持",
            "List every process stuck in uninterruptible wait (Linux state D / macOS state U) — when storage or NFS hangs, CPU looks idle while load pegs and processes pile up in D; --alert-dstate watches the waterline, this one lists the names. Exit 1 when any exist, 0 when clean. A no-target operation; --csv / --markdown / --json work too"
        )
    )]
    pub dstate: bool,

    #[arg(
        long,
        help = t(
            "列出全系统当前持有的文件锁（持锁进程 / 模式 / 文件路径）——“哪个进程锁着这个文件”一条命令。属于无目标操作；--csv / --markdown / --json 同样支持",
            "List every file lock currently held system-wide (holder / mode / file path) — \"which process locks this file\" in one command. A no-target operation; --csv / --markdown / --json work too"
        )
    )]
    pub locks: bool,

    #[arg(
        long,
        help = t(
            "列出服务管理器当前的单元（Linux systemd / macOS launchd / Windows SCM 服务）：管理器 / 名称 / 状态 / 主 pid / 连接数 / 内存 / CPU-time / 描述——连接数与内存·CPU 来自单元 cgroup（Linux systemd 独有，其余平台为 \"-\"）。Services 页（6）的 CLI 孪生。属于无目标操作；--csv / --markdown / --json 同样支持。--remote 舰队形态合并各 peer 的单元表（多主机时 HOST 列点名归属；CONNS 随快照点亮；--failed 对照各主机快照里的失败清单；--watch 刷新文本板）",
            "List the service manager's current units (Linux systemd / macOS launchd / Windows SCM services): manager / name / state / main pid / connections / memory / CPU-time / description — connections and memory·CPU come from the unit cgroup (Linux systemd only, \"-\" elsewhere). The Services tab's (6) CLI twin. A no-target operation; --csv / --markdown / --json work too. Over --remote the peers' unit tables merge into one fleet board (HOST column when more than one peer answers; CONNS lights from the snapshot; --failed intersects each host's own failed-unit list; --watch refreshes the text board)"
        )
    )]
    pub services: bool,

    #[arg(
        long = "schema",
        help = t(
            "搭配 --agg：换一块板——录制的自描述（这份文件带什么、能判什么）：来源与样本/拍数、窗口起止与采样间距、身份数、逐列读数计数（cpu/rss/io/fd/threads/conn/net 与机器行）、可回放哨兵清单（按列在场推得）、缺列哨兵点名采集旗标、结构性不可回放清单——拿到一份录制先看它是什么再问它问题；其余 agg 板旗标组合按名拒绝",
            "Pairs with --agg: a different board — the recording's self-description (what this file carries, what it can judge): source and sample/tick counts, window bounds and tick spacing, identity count, per-column reading tallies (cpu/rss/io/fd/threads/conn/net and the machine rows), the replayable-sentinel list (derived from column presence), the missing columns named with their recording flags, and the structurally-never list — look at what a recording IS before asking it questions; other agg-board flags refuse by name"
        )
    )]
    pub schema: bool,

    #[arg(
        long = "sys",
        help = t(
            "整机仪表盘：CPU 占用（含每核）、内存/swap、load average、磁盘挂载点用量、网卡速率、温度与 PSI 压力（平台支持时）——系统资源页（y）的 CLI 孪生。属于无目标操作；--json / --csv / --markdown 一次性输出，--watch 常驻刷新",
            "The machine dashboard: CPU usage (per-core included), memory/swap, load average, disk mount usage, NIC rates, temperature and PSI pressure (where the platform reports them) — the system page's (y) CLI twin. A no-target operation; --json / --csv / --markdown are one-shot, --watch keeps it refreshed"
        )
    )]
    pub sys: bool,

    #[arg(
        long,
        help = t(
            "列出全机的网络连接（LISTEN 之外的所有状态：ESTABLISHED / TIME_WAIT / …）——本地地址 / 对端 / 状态 / 属主进程；回环对端自动归因到本机另一端的进程。--ports 的镜像面。属于无目标操作；--csv / --markdown / --json / --watch 同样支持",
            "List the machine's network connections (every state except LISTEN: ESTABLISHED / TIME_WAIT / ...) — local / peer / state / owning process; loopback peers are attributed to the local process on the other end. The mirror of --ports. A no-target operation; --csv / --markdown / --json / --watch work too"
        )
    )]
    pub conns: bool,

    #[arg(
        long = "by-peer",
        requires = "conns",
        help = t(
            "把 --conns 的连接按远端地址聚合（本地属主）：每个对端一行，连接数 / ESTABLISHED 数 / 其余状态 / 本地属主列表——回答“这台机器在和谁说话”。可搭配 --csv / --markdown / --json / --watch",
            "Aggregate --conns by remote address: one row per peer with connection count / ESTABLISHED count / remaining states / local owners — \"who is this machine talking to\". Pairs with --csv / --markdown / --json / --watch"
        )
    )]
    pub by_peer: bool,

    #[arg(
        long,
        help = t(
            "把列表 / --top 行输出为 CSV（一行表头 + 每个进程一行）。属于无目标格式：不能与目标同时使用——目标查询请用 --json",
            "Emit the listing / --top rows as CSV (one header row + one row per process). A no-target format: cannot be combined with targets — use --json there"
        )
    )]
    pub csv: bool,

    #[arg(
        long,
        help = t(
            "把列表 / --top 行输出为 Markdown 表格（可直接粘贴到 issue 和 PR）。规则与 --csv 相同",
            "Emit the listing / --top rows as a Markdown table (pastes into issues and PRs). Same rules as --csv"
        )
    )]
    pub markdown: bool,

    #[arg(
        long = "record",
        value_name = "FILE",
        help = t(
            "配合 --watch（无目标——记录整个进程表）：每刷新一次，把每个可见进程追加一行 CSV 到该文件（timestamp、pid、user、name、cpu_pct、rss_mb，平台支持时还有每秒 io 读/写字节）。不影响控制台输出",
            "With --watch (no targets — it records the whole table): append one CSV row per visible process per refresh tick to this file (timestamp, pid, user, name, cpu_pct, rss_mb, io read/write bytes-per-second where the platform reports them). Leaves the console output untouched"
        )
    )]
    pub record: Option<String>,

    #[arg(
        long = "record-max-mb",
        value_name = "MB",
        help = t(
            "录制与事件日志的长跑卫生：--record / --events-log 的文件超过该大小（MB）时滚动为 <文件>.1（上一代 .1 丢弃）并重新开始——watchdog 跑几个月磁盘占用也有上界（2×上限）。默认不限",
            "Long-run hygiene for recordings and event logs: when the --record / --events-log file passes this size (MB) it rotates to <file>.1 (the previous .1 is dropped) and starts fresh — a months-long watchdog's disk use stays bounded (2× the cap). Unlimited by default"
        )
    )]
    pub record_max_mb: Option<u64>,

    #[arg(
        long = "record-fds",
        help = t(
            "配合 --record：每拍统计每个进程的打开描述符数写进 fd_count 列（每进程一次目录扫描——不便宜，按需开启；线程数一列始终免费携带）。让哨兵回放能判 --alert-fd：`witr-rs --watch 5 --record day.csv --record-fds` 采一晚，白天 `--agg day.csv --check --alert-fd 500` 复盘谁在漏句柄",
            "With --record: tally each process's open descriptors into the fd_count column every tick (one directory scan per process — not cheap, opt in; the threads column always rides free). Lets the sentinel replay judge --alert-fd: record a night with `witr-rs --watch 5 --record day.csv --record-fds`, replay it in the morning with `--agg day.csv --check --alert-fd 500`"
        )
    )]
    pub record_fds: bool,

    #[arg(
        long = "record-conns",
        help = t(
            "配合 --record：每拍统计每个进程的已建立连接数写进 conn_count 列（每拍一次全表 socket 扫描——不便宜，按需开启）。让哨兵回放能判 --alert-conn：`witr-rs --watch 5 --record day.csv --record-conns` 采一晚，白天 `--agg day.csv --check --alert-conn 50` 复盘哪个服务在堆连接",
            "With --record: tally each process's established connections into the conn_count column every tick (one full socket sweep per tick — not cheap, opt in). Lets the sentinel replay judge --alert-conn: record a night with `witr-rs --watch 5 --record day.csv --record-conns`, replay it in the morning with `--agg day.csv --check --alert-conn 50` to see which service was stacking connections"
        )
    )]
    pub record_conns: bool,

    #[arg(
        long = "record-net",
        help = t(
            "配合 --record：每拍跑一次 ss(8) 扫描，把每个进程的 发+收 速率（bytes/s）写进 net_bps 列（每拍一个子进程——不便宜，按需开启；Linux 且 PATH 上有 ss 时可用）。让哨兵回放能判 --alert-net-per-proc：`witr-rs --watch 5 --record day.csv --record-net` 采一晚，白天 `--agg day.csv --check --alert-net-per-proc 5` 复盘谁在偷偷外传",
            "With --record: run one ss(8) sweep per tick, writing each process's sent+received rate (bytes/s) into the net_bps column (one subprocess per tick — not cheap, opt in; Linux with ss(8) on PATH). Lets the sentinel replay judge --alert-net-per-proc: record a night with `witr-rs --watch 5 --record day.csv --record-net`, replay it in the morning with `--agg day.csv --check --alert-net-per-proc 5` to see who was quietly exfiltrating"
        )
    )]
    pub record_net: bool,

    #[arg(
        long = "export-grafana",
        value_name = "FILE",
        help = t(
            "写出一份现成的 Grafana 仪表盘 JSON（witr-rs overview：整机 cpu/内存/swap/load/PSI/网络/重传/丢包 + 容器 cpu/内存/限流/OOM/磁盘 + top 进程板）——/metrics 的全部语汇一条命令变成面板；Grafana Import 选好 Prometheus 数据源即可。无目标独立操作",
            "Write a ready-made Grafana dashboard JSON (witr-rs overview: machine cpu/memory/swap/load/PSI/network/retransmit/drops + container cpu/memory/throttle/OOM/disk + top-process boards) — the whole /metrics vocabulary becomes panels with one command; pick the Prometheus datasource on import. A no-target operation"
        )
    )]
    pub export_grafana: Option<String>,

    #[arg(
        long = "export-alert-rules",
        value_name = "FILE",
        help = t(
            "写出一份现成的 Prometheus 告警规则 YAML（witr-rs /metrics 语汇：CPU/负载/内存/可用内存下限/swap/PSI 停顿/TCP 重传/网卡丢包/进程数 + 容器限流/OOM 击杀 + 进程重启信号）——--export-grafana 的姊妹篇：面板管\"看见\"，规则管\"喊人\"，Prometheus 侧的配置同样一条命令清零；阈值是取整默认值，按部署自己调。无目标独立操作",
            "Write a ready-made Prometheus alerting-rules YAML over the witr-rs /metrics vocabulary (machine cpu/load/memory/memory-floor/swap/PSI stalls/TCP retransmit/NIC drops/process count + container throttle/OOM kills + process restarts) — the --export-grafana sibling: panels handle \"seeing\", rules handle \"shouting\"; the Prometheus side of the setup retires in one command too. Thresholds are round defaults; tune per deployment. A no-target operation"
        )
    )]
    pub export_alert_rules: Option<String>,

    #[arg(
        long = "check",
        help = t(
            "一次性体检：单次采样评估全部已武装的 --alert-* 阈值（速率类采样两次、间隔 1s），逐行打印违规，有违规退出码 1、干净退出 0——cron+邮件体检、发布前置检查用得上整个告警语汇，不用常驻；配 --remote 变舰队体检（每台主机独立判定，违规点名主机）；趋势/基线类哨兵（--alert-disk-eta、--alert-deviation 等）需要历史，仍是 --watch 的领地。无目标独立操作",
            "One-shot health check: sample once (rates take two samples 1s apart) and evaluate every armed --alert-* threshold, print each violation, exit 1 when anything is over its line and 0 when clean — cron+mail checks and pre-deploy gates get the whole alert vocabulary with no resident watcher; --remote turns it into a fleet check (each host judged independently, violations name the host); trend/baseline sentinels (--alert-disk-eta, --alert-deviation, …) need history and stay --watch's territory. A no-target operation"
        )
    )]
    pub check: bool,

    #[arg(
        long = "watch",
        value_name = "SECONDS",
        num_args = 0..=1,
        default_missing_value = "2",
        help = t(
            "每 N 秒重新执行一次当前查询（默认 2），直到 Ctrl-C。可用于目标查询、普通列表和 --recent",
            "Re-run the current query every N seconds (default 2) until Ctrl-C. Works with targets, the plain listing and --recent"
        )
    )]
    pub watch: Option<u64>,

    #[arg(
        long = "times",
        value_name = "N",
        help = t(
            "--watch 达到该刷新次数后停止并退出（给 CI 和 cron 的时长上限：`--watch 5 --times 12` 采样一分钟，打印摘要后退出）。需要 --watch",
            "Stop --watch after this many refresh ticks and exit (a duration bound for CI and cron: `--watch 5 --times 12` samples for a minute, then prints the summary and exits). Needs --watch"
        )
    )]
    pub times: Option<u64>,

    #[arg(
        long = "quiet",
        help = t(
            "静默版 --watch：完全跳过每次刷新的表格重绘——只打印告警、follow 提示和钩子输出，无头看门狗可以连跑几天而不撑爆回滚缓冲或管道。需要 --watch",
            "Quiet --watch: skip the per-tick table redraw entirely — only alerts, follow notes and hook output are printed, so a headless watchdog can run for days without filling the scrollback or a pipeline. Needs --watch"
        )
    )]
    pub quiet: bool,

    #[arg(
        long = "wait",
        value_name = "WHAT",
        num_args = 0..=1,
        default_missing_value = "here",
        help = t(
            "阻塞等待目标出现（--wait 或 --wait here）或消失（--wait gone）：每秒轮询一次，条件满足即退出——here 打印正常溯源结果，gone 打印一行 gone: 确认，两者退出码都是 0。配 --timeout 限时（超时退出码 124，GNU timeout 惯例）。需要目标",
            "Block until the target appears (--wait or --wait here) or disappears (--wait gone): poll once a second; when the condition holds, exit 0 — `here` prints the normal trace, `gone` prints a one-line gone: confirmation. Add --timeout to bound it (exit 124 on timeout, the GNU timeout convention). Needs a target"
        )
    )]
    pub wait: Option<String>,

    #[arg(
        long = "timeout",
        value_name = "SECONDS",
        help = t(
            "--wait 的时间上界（秒）：超时以 124 退出。0 或缺省 = 一直等",
            "Time bound for --wait in seconds: timeout exits 124. 0 or unset = wait forever"
        )
    )]
    pub timeout: Option<u64>,

    #[arg(
        long = "logs",
        value_name = "N",
        num_args = 0..=1,
        default_missing_value = "100",
        help = t(
            "打印匹配进程的最后 N 行日志（默认 100）：归属到容器时取容器日志，否则取 journald（Linux）或统一日志（macOS）。加 --grep PATTERN 只保留匹配行",
            "Print the last N log lines (default 100) of the matched process: container logs when attributed to one, else journald (Linux) or the unified log (macOS). Add --grep PATTERN to keep only matching lines"
        )
    )]
    pub logs: Option<u64>,

    #[arg(
        long = "grep",
        value_name = "PATTERN",
        help = t("配合 --logs：只保留包含该子串的日志行", "With --logs: keep only log lines containing this substring")
    )]
    pub grep: Option<String>,

    #[arg(
        long = "events-log",
        value_name = "FILE",
        help = t(
            "把每个事件（出现/退出/重启）以 JSON lines 追加到该文件——持久记录，之后可用 --replay 回放。无目标时也能在 `--watch` 下无头运行（阈值告警写入同一数据流）；TUI 下则记录采样器",
            "Append every event (started/exited/restarted) as JSON lines to this file — a durable record you can --replay later. Without targets this works headless under `--watch` too (threshold alerts land in the same stream); with the TUI it records the sampler"
        )
    )]
    pub events_log: Option<String>,

    #[arg(
        long = "replay",
        value_name = "FILE",
        help = t(
            "打开 TUI 的 Events 页，回放 --events-log 录制的文件；在导入的历史之上继续实时采样。加 --follow 持续跟随文件末尾——录制侧追加的事件实时流入（把 TUI 变成另一台机器/另一个会话的直播窗口）",
            "Open the TUI on the Events tab replaying a recorded --events-log file; live sampling continues on top of the imported history. Add --follow to keep tailing the file — events the recording side appends stream in live (turns the TUI into a live window onto another session or machine)"
        )
    )]
    pub replay: Option<String>,

    #[arg(
        long = "since",
        value_name = "DURATION",
        help = t(
            "会话摘要时间窗（30、30s、5m、2h、1d）：配合 --replay FILE，打印已录事件的“发生了什么”摘要后退出；TUI 下则设定 'S' 摘要页的时间窗",
            "Session digest window (30, 30s, 5m, 2h, 1d): with --replay FILE, print a \"what happened\" digest of the recorded events and exit; with the TUI it sets the 'S' summary-page window"
        )
    )]
    pub since: Option<String>,

    #[arg(
        long = "notify",
        help = t(
            "进程重启或反复退出（崩溃循环）时发桌面通知：macOS osascript / Linux notify-send。仅 TUI；'!' 键可实时开关",
            "Desktop notifications when a process restarts, or exits repeatedly (crash loop): macOS osascript / Linux notify-send. TUI only; the '!' key toggles it live"
        )
    )]
    pub notify: bool,

    #[arg(
        long = "alert-cpu",
        value_name = "PCT",
        help = t(
            "进程 CPU 占用率连续 5 次采样（约 15s）超过该百分比时告警：桌面通知 + Events 页记录 + 红色行高亮。一次超标只告警一次——回落后重新武装。TUI 和 --watch 下均可用",
            "Alert when a process exceeds this CPU% for 5 consecutive samples (~15s): desktop notification + Events-tab record + red row highlight. One alert per excursion — re-arms when usage drops back under. Works in the TUI and under --watch"
        )
    )]
    pub alert_cpu: Option<f64>,

    #[arg(
        long = "alert-mem",
        value_name = "MB",
        help = t(
            "进程 RSS 连续 5 次采样（约 15s）超过该 MB 数时告警——行为与 --alert-cpu 相同。TUI 和 --watch",
            "Alert when a process exceeds this RSS in MB for 5 consecutive samples (~15s) — same behavior as --alert-cpu. TUI and --watch"
        )
    )]
    pub alert_mem: Option<u64>,

    #[arg(
        long = "alert-fd",
        value_name = "N",
        help = t(
            "进程打开的描述符数连续 5 次采样（约 15s）超过该值时告警——--alert-cpu/--alert-mem 的阈值告警姊妹版，用于 fd 泄漏。每次刷新多一次 fd 扫描（Linux 开销小，macOS 一次 lsof，Windows 一次 PowerShell 扫描）。TUI 和 --watch",
            "Alert when a process exceeds this open-descriptor count for 5 consecutive samples (~15s) — the threshold-alert twin of --alert-cpu/--alert-mem, for fd leaks. Costs one fd sweep per refresh (cheap on Linux, one lsof scan on macOS, one PowerShell sweep on Windows). TUI and --watch"
        )
    )]
    pub alert_fd: Option<u64>,

    #[arg(
        long = "alert-io",
        value_name = "MB/S",
        help = t(
            "进程磁盘 I/O 速率连续 5 次采样（约 15s）超过该 MB/s（读 + 写合计）时告警。TUI 和 --watch",
            "Alert when a process exceeds this disk-I/O rate in MB/s (read + write combined) for 5 consecutive samples (~15s). TUI and --watch"
        )
    )]
    pub alert_io: Option<f64>,

    #[arg(
        long = "alert-conn",
        value_name = "N",
        help = t(
            "进程持有的 ESTABLISHED 连接数连续 5 次采样（约 15s）超过该值时告警——--alert-fd 的网络版，用于连接泄漏。TUI 和 --watch",
            "Alert when a process holds more than this many ESTABLISHED connections for 5 consecutive samples (~15s) — the network twin of --alert-fd, for connection leaks. TUI and --watch"
        )
    )]
    pub alert_conn: Option<u64>,

    #[arg(
        long = "alert-threads",
        value_name = "N",
        help = t(
            "进程内核线程数连续 5 次采样（约 15s）超过该值时告警——内存/fd 泄漏哨兵的线程版：线程只增不减的服务（每次请求 spawn 线程却不回收）在这里现形。TUI 和 --watch",
            "Alert when a process exceeds this kernel thread count for 5 consecutive samples (~15s) — the thread twin of the memory/fd leak sentinels: services that spawn threads per request and never reap them surface here. TUI and --watch"
        )
    )]
    pub alert_threads: Option<u64>,

    #[arg(
        long = "alert-container",
        help = t(
            "配合 --watch 的容器与 Pod 边缘哨兵：运行中的容器退出时取死因（OOMKilled 点名 OOM）、RestartCount 攀升提示 crash loop；集群可达时 Pod 的 CrashLoopBackOff / 回退 Pending / Failed / 重启数攀升各报一条。边缘触发、只报一次——⚠ 行、--alert-exec / --alert-webhook / --events-log 照常生效（TUI 的 Containers 页无需此旗标即已盯边缘）",
            "Container & pod edge sentinel for a headless --watch: a running container exiting names its cause of death (OOMKilled calls out OOM), a climbing RestartCount flags a crash loop; with a reachable cluster, pod CrashLoopBackOff / back-to-Pending / Failed / restart climbs each report once. Edge-triggered, one alert per edge — the ⚠ line, --alert-exec / --alert-webhook / --events-log all apply (the TUI's Containers page watches these edges without the flag)"
        )
    )]
    pub alert_container: bool,

    #[arg(
        long = "alert-container-cpu",
        value_name = "PCT",
        help = t(
            "容器 CPU 哨兵：任一运行中容器的 CPU% 连续 5 次采样超该值即触发（stats 扫描的瞬时值——TUI 约 10 秒一采、watch 随枚举节奏，触发约需一分钟）——THR 限流看的是被 cgroup 压住的量，这个看吃满配额的量。TUI 和 --watch",
            "Container CPU sentinel: fires when any running container's CPU% exceeds this for 5 consecutive samples (instantaneous stats-sweep readings — ~10s per sample in the TUI, the enumeration cadence in watch mode, so a fire costs about a minute) — THR shows what the cgroup throttled, this shows what's eating the quota. TUI and --watch"
        )
    )]
    pub alert_container_cpu: Option<f64>,

    #[arg(
        long = "alert-container-mem-pct",
        value_name = "PCT",
        help = t(
            "容器内存哨兵：任一运行中容器相对自身内存限额的占比连续 5 次采样超该值即触发——OOM kill 之前喊；限额没设的容器无法判定、不参与（绝对 MB 线对一个 64MB sidecar 和一个 64GB 数据库不是一回事）。TUI 和 --watch",
            "Container memory sentinel: fires when any running container's share of its own memory limit exceeds this for 5 consecutive samples — a shout before the OOM kill; containers without a limit can't be judged and sit out (an absolute MB line means different things to a 64MB sidecar and a 64GB database). TUI and --watch"
        )
    )]
    pub alert_container_mem_pct: Option<u64>,

    #[arg(
        long = "alert-load",
        value_name = "N",
        help = t(
            "整机告警：1 分钟负载均值连续 5 次采样（约 15s）超过该值时触发。与按进程的 --alert-* 阈值不同，它盯着整台机器——失控进程、内存颠簸、超载主机。TUI 和 --watch",
            "Machine-wide alert: fire when the 1-minute load average exceeds this value for 5 consecutive samples (~15s). Unlike the per-process --alert-* thresholds this watches the whole machine — runaways, thrashing, an overloaded box. TUI and --watch"
        )
    )]
    pub alert_load: Option<f64>,

    #[arg(
        long = "alert-mem-pct",
        value_name = "PCT",
        help = t(
            "整机告警：已用内存占物理内存的百分比连续 5 次采样（约 15s）超过该值时触发。TUI 和 --watch",
            "Machine-wide alert: fire when used RAM exceeds this percent of physical memory for 5 consecutive samples (~15s). TUI and --watch"
        )
    )]
    pub alert_mem_pct: Option<u64>,

    #[arg(
        long = "alert-count",
        value_name = "N",
        help = t(
            "整机告警：可见进程数连续 5 次采样（约 15s）超过该值时触发——fork 炸弹、失控任务生成器把进程表撑爆的哨兵。TUI 和 --watch",
            "Machine-wide alert: fire when the visible process count exceeds this value for 5 consecutive samples (~15s) — a sentinel for table explosions (fork bombs, runaway task spawners). TUI and --watch"
        )
    )]
    pub alert_count: Option<u32>,

    #[arg(
        long = "alert-disk",
        value_name = "PCT",
        help = t(
            "整机告警：任一本地磁盘的已用百分比连续 5 次采样（约 15s）超过该值时触发——磁盘写满之前喊一嗓子，详情列出最满的挂载点。TUI 和 --watch",
            "Machine-wide alert: fire when any local disk's used percent exceeds this value for 5 consecutive samples (~15s) — a shout before the disk fills; the detail names the fullest mounts. TUI and --watch"
        )
    )]
    pub alert_disk: Option<u64>,

    #[arg(
        long = "alert-disk-eta",
        value_name = "HOURS",
        help = t(
            "磁盘填满倒计时：按每个挂载点最近 1 小时可用空间的趋势（最小二乘斜率，趋势需统计显著）外推，预计填满时间短于该小时数时触发——百分比阈值只会喊\"已经 90%\"，趋势哨兵喊的是\"按当前速率 4 小时后满\"；至少要有 ~10 分钟的采样才开始外推。TUI 和 --watch",
            "Disk time-to-full countdown: extrapolate each mount's trailing 1h available-space trend (least-squares slope, statistically significant only) and fire when its predicted time-to-full drops under this many hours — percentage thresholds shout \"already 90%\"; a trend shouts \"full in 4 hours at the rate you're actually filling\". Needs ~10 minutes of samples before it predicts. TUI and --watch"
        )
    )]
    pub alert_disk_eta: Option<f64>,

    #[arg(
        long = "alert-inodes",
        value_name = "PCT",
        help = t(
            "inode 耗尽哨兵:任一挂载点的 inode 使用占比连续 5 次采样超过该值即触发,详情点名挂载点——海量小文件写满 inode 表而 df 看着才 60% 的经典事故,空间哨兵对它视而不见。df -i 随挂载点扫描一并支付。TUI 和 --watch",
            "Inode-exhaustion sentinel: fires when any mount's inode usage exceeds this percent for 5 consecutive samples, the detail naming the mount — the classic flood-of-tiny-files failure where df shows a comfortable 60% while writes fail everywhere; the space sentinels can't see it. The df -i sweep rides the mount sweep. TUI and --watch"
        )
    )]
    pub alert_inodes: Option<u64>,

    #[arg(
        long = "alert-gpu-mem-pct",
        value_name = "PCT",
        help = t(
            "GPU 显存哨兵:任一 GPU 的显存占用占自身容量的比例连续 5 次采样超过该值即触发,详情点名 GPU 与占比——设备侧 OOM(CUDA 分配失败)在宿主机内存还宽裕时就先爆;nvidia-smi 缺席时哨兵无声。TUI 和 --watch",
            "GPU memory sentinel: fires when any GPU's memory usage exceeds this percent of its own capacity for 5 consecutive samples, the detail naming the GPU and the share — a device-side OOM (CUDA alloc failure) hits long before the host's RAM cares; silent without nvidia-smi. TUI and --watch"
        )
    )]
    pub alert_gpu_mem_pct: Option<u64>,

    #[arg(
        long = "alert-leak",
        value_name = "MB",
        help = t(
            "内存泄漏哨兵:任一进程的 RSS 在近 10 分钟窗口内增长超过该 MB 数且 ≥70% 的采样段单调上升,连续 5 次判定成立即触发,详情点名进程与增长量——deviation 哨兵抓\"突然繁忙\",这个抓\"慢慢吃光\";详情页的泄漏疑点提示同一套判定,阈值默认 20MB。TUI 和 --watch",
            "Memory-leak sentinel: fires when any process's RSS grew over this many MB across the trailing ~10-minute window while rising in ≥70% of the sample pairs, held for 5 consecutive verdicts — the detail names the process and the growth; the detail page's leak-suspicion hint is the same detector at its 20 MB default. TUI and --watch"
        )
    )]
    pub alert_leak: Option<f64>,

    #[arg(
        long = "alert-fd-leak",
        value_name = "N",
        help = t(
            "fd 泄漏哨兵:任一进程的打开 fd 数在近窗口内增长超过该数目且 ≥70% 采样段单调上升,连续 5 次判定成立即触发,详情点名进程与增长数——socket-per-request 不关闭的服务现形;armed 时每拍付一次全表 fd 扫描(--alert-fd 的先例)。TUI 和 --watch",
            "fd-leak sentinel: fires when any process's open-fd count grew over this many across the trailing window while rising in ≥70% of the sample pairs, held for 5 consecutive verdicts — the socket-per-request service that never closes them surfaces; an armed run pays the full-table fd sweep each tick (the --alert-fd precedent). TUI and --watch"
        )
    )]
    pub alert_fd_leak: Option<f64>,

    #[arg(
        long = "alert-thr-leak",
        value_name = "N",
        help = t(
            "线程泄漏哨兵:任一进程的内核线程数在近窗口内增长超过该数目且 ≥70% 采样段单调上升,连续 5 次判定成立即触发——spawning-per-request 不回收的服务现形;线程数随表携带,零额外扫描。TUI 和 --watch",
            "thread-leak sentinel: fires when any process's kernel thread count grew over this many across the trailing window while rising in ≥70% of the sample pairs — the spawn-per-request service without reaping surfaces; thread counts ride the listing, zero extra sweeps. TUI and --watch"
        )
    )]
    pub alert_thr_leak: Option<f64>,

    #[arg(
        long = "alert-mem-eta",
        value_name = "HOURS",
        help = t(
            "内存耗尽倒计时哨兵:按 MemAvailable 最近 1 小时的趋势外推(最小二乘斜率,趋势需统计显著、噪声不配预测),预计耗尽时间短于该小时数即触发——floor 哨兵(--alert-mem-avail-mb)只会喊\"已经只剩 200MB\",趋势哨兵喊的是\"按当前速率 43 分钟后见底\",OOM 前兆比地板更早。需要约 10 分钟采样开始外推,与 --alert-disk-eta 同一套趋势机器。TUI 和 --watch",
            "Memory-exhaustion countdown: extrapolate the trailing 1h trend of MemAvailable (least-squares slope, statistically significant only — noise doesn't get to predict) and fire when its predicted time-to-empty drops under this many hours — the floor sentinel (--alert-mem-avail-mb) shouts \"already down to 200MB\", a trend shouts \"exhausted in 43 minutes at the rate you're actually leaking\"; the OOM omen arrives before the floor does. Needs ~10 minutes of samples before it predicts; the same trend machinery as --alert-disk-eta. TUI and --watch"
        )
    )]
    pub alert_mem_eta: Option<f64>,

    #[arg(
        long = "alert-disk-busy",
        value_name = "PCT",
        help = t(
            "磁盘饱和哨兵：任一块物理盘在刷新间隔内带 IO 在飞的时间占比（iostat %util 的孪生，Linux /proc/diskstats 差分）连续 5 次采样超过该值即触发，详情点名最忙的设备——空间哨兵（--alert-disk/--alert-disk-eta）管\"快满了\"，每进程 io-rate 管\"谁在写\"，这块管\"哪块盘是瓶颈\"。TUI 和 --watch",
            "Disk-saturation sentinel: fire when any block device spends over this share of the refresh interval with IO in flight (the iostat %util twin, diffed from Linux /proc/diskstats) for 5 consecutive samples; the detail names the busiest devices — the space sentinels (--alert-disk/--alert-disk-eta) handle \"nearly full\" and per-process io-rate handles \"who writes\", this one answers \"which disk is the bottleneck\". TUI and --watch"
        )
    )]
    pub alert_disk_busy: Option<f64>,

    #[arg(
        long = "alert-temp",
        value_name = "C",
        help = t(
            "温度哨兵：最热的可读传感器连续 5 次采样超过该摄氏度即触发，详情点名传感器——机房没有 IPMI 告警或不想配置时，一个旗标顶上。TUI 和 --watch",
            "Thermal sentinel: fire when the hottest readable sensor exceeds this many degrees Celsius for 5 consecutive samples; the detail names the sensor — one flag instead of an IPMI alert setup. TUI and --watch"
        )
    )]
    pub alert_temp: Option<f64>,

    #[arg(
        long = "alert-zombies",
        value_name = "N",
        help = t(
            "僵尸进程计数哨兵：defunct（state Z）进程数连续 5 次采样超过该值即触发——尸体堆积说明有人停止收割子进程（init 未接管、父进程卡死或已失控）；--zombies 列名单，这个管总量水位。TUI 和 --watch",
            "Zombie-count sentinel: fire when more than this many processes sit defunct (state Z) for 5 consecutive samples — a corpse pile means something stopped reaping its children (init hasn't collected them, the parent is stuck or run away); --zombies lists the names, this one watches the waterline. TUI and --watch"
        )
    )]
    pub alert_zombies: Option<u64>,

    #[arg(
        long = "alert-dstate",
        value_name = "N",
        help = t(
            "不可中断等待哨兵：卡在 uninterruptible sleep（Linux state D / macOS state U——等 IO 等到调度都排不进）的进程数连续 5 次采样超过该值即触发——存储或 NFS 挂起时 CPU 看着空闲、load 却顶天，进程成排 D 态就是现场；--dstate 列名单，这个管水位。TUI 和 --watch",
            "D-state sentinel: fire when more than this many processes sit in uninterruptible sleep (Linux state D / macOS state U — waiting on IO so hard they can't even be scheduled out) for 5 consecutive samples — when storage or NFS hangs, CPU looks idle while load pegs and processes pile up in D; --dstate lists the names, this one watches the waterline. TUI and --watch"
        )
    )]
    pub alert_dstate: Option<u64>,

    #[arg(
        long = "alert-failed-units",
        value_name = "N",
        help = t(
            "systemd 失败单元哨兵：处于 failed 状态的单元数连续 5 次采样超过该值即触发，详情点名单元（systemctl --failed 的清单）——失败的单元会一直挂着直到有人 reset-failed，静默的机器也值得扫一眼。本机哨兵（舰队模式不带——单元在远端主机上）。TUI 和 --watch",
            "Failed-units sentinel: fire when more than this many systemd units sit in failed state for 5 consecutive samples, the detail naming them (the systemctl --failed list) — a failed unit stays failed until someone runs reset-failed, so even quiet machines owe this a glance. Local sentinel (fleet mode doesn't carry it — the units live on the far host). TUI and --watch"
        )
    )]
    pub alert_failed_units: Option<u64>,

    #[arg(
        long = "alert-service-mem",
        value_name = "MB",
        help = t(
            "服务内存哨兵：任一 systemd 服务的 cgroup 内存（memory.current）连续 5 次采样超过该 MB 数即触发，详情按占用点名单元——进程阈值（--alert-mem）盯单个进程，服务级把一个单元的全部进程算在一起，内存泄漏的服务在这里现形。Linux systemd 独有（服务 cgroup 不可读的平台不武装）。TUI、--watch 和 --check",
            "Service-memory sentinel: fire when any systemd service's cgroup memory (memory.current) exceeds this many MB for 5 consecutive samples, the detail naming units by usage — process thresholds (--alert-mem) watch single processes, the service level sums a unit's whole tree, so a leaking service surfaces here. Linux systemd only (platforms that can't read service cgroups leave it disarmed). TUI, --watch and --check"
        )
    )]
    pub alert_service_mem: Option<u64>,

    #[arg(
        long = "alert-service-cpu",
        value_name = "PCT",
        help = t(
            "服务 CPU 哨兵：任一 systemd 服务的 cgroup CPU 占用（cpu.stat usage_usec 差分成百分比，100% = 一个核）连续 5 次采样超过该值即触发，详情按占用点名单元——多核机器上一个失控服务可以一路吃满全部核；内存哨兵盯吃多少，这个盯烧多快。Linux systemd 独有；--check 用隔 1 秒双采样差分判定。TUI、--watch 和 --check",
            "Service-CPU sentinel: fire when any systemd service's cgroup CPU usage (cpu.stat usage_usec diffed into a percent, 100% = one core) exceeds this value for 5 consecutive samples, the detail naming units by usage — on a many-core box one runaway service can eat every core; the memory sentinel watches how much, this one how fast. Linux systemd only; --check judges from two samples one second apart. TUI, --watch and --check"
        )
    )]
    pub alert_service_cpu: Option<f64>,

    #[arg(
        long = "alert-service-io",
        value_name = "MB/S",
        help = t(
            "服务磁盘哨兵：任一 systemd 服务的 cgroup 磁盘吞吐（io.stat 差分，读 + 写 MB/s）连续 5 次采样超过该值即触发，详情按吞吐点名单元——disk-busy 喊\"vda 87% busy\"，这个接着答\"是哪个服务在打盘\"；CPU/内存哨兵的磁盘孪生。Linux systemd 独有；--check 用隔 1 秒双采样差分判定。TUI、--watch 和 --check",
            "Service-disk sentinel: fire when any systemd service's cgroup disk throughput (io.stat diffed, read + write MB/s) exceeds this value for 5 consecutive samples, the detail naming units by throughput — disk-busy shouts \"vda 87% busy\", this one answers \"which service is hammering the disk\"; the disk twin of the cpu/memory service sentinels. Linux systemd only; --check judges from two samples one second apart. TUI, --watch and --check"
        )
    )]
    pub alert_service_io: Option<f64>,

    #[arg(
        long = "alert-listen-change",
        help = t(
            "监听变化哨兵（安全）：任一 (协议, 端口) 出现本会话未见过的 LISTEN 即立刻告警（边缘触发，不等 5 拍），详情点名端口与属主——\"没开过的端口开了\"是矿机、后门、误启动服务的第一信号；--snap --diff 的实时孪生。首拍只建基线。TUI、--watch 和 --check；舰队形态走快照里的监听集（逐主机判）",
            "The listening-change sentinel (security): the moment a (proto, port) pair starts LISTENing that this session hasn't seen, alert — edge-triggered, no 5-sample wait, the detail naming the port and its owners. \"A port that was never open just opened\" is the first signal of a miner, a backdoor or a service that shouldn't be running — the live twin of --snap --diff. The first tick only builds the baseline. TUI, --watch and --check; the fleet form judges per host from the snapshot's listener set"
        )
    )]
    pub alert_listen_change: bool,

    #[arg(
        long = "alert-service-conns",
        value_name = "N",
        help = t(
            "服务连接哨兵：任一 systemd 服务的非 LISTEN 连接数连续 5 次采样超过该值即触发，详情按连接数点名单元——数据库连接池失控、服务突然变成扫描器、爬虫把出口占满，服务级先把名字报出来。舰队形态走快照（远端 serve 把每单元连接数塞进机器快照）。--check 双抓取间差分水位。TUI、--watch 和 --check",
            "The service-connections sentinel: fire when any systemd service's non-LISTEN connection count exceeds this value for 5 consecutive samples, the detail naming units by count — a runaway database pool, a service that suddenly looks like a scanner, a crawler saturating the egress; the service level names it first. The fleet form rides the snapshot (the far serve puts per-unit connection counts into the machine snapshot). --check reads the waterline across its two fetches. TUI, --watch and --check"
        )
    )]
    pub alert_service_conns: Option<u64>,

    #[arg(
        long,
        value_name = "FILE",
        num_args = 1..,
        help = t(
            "哨兵体检：从一个或多个 --events-log 的 JSONL 统计告警频率（shell 展开通配即一周聚合：--events-digest logs/*.jsonl）——每个哨兵响几次、平均多久恢复（fire→配对的 recovered）、最近一次何时、最后一条详情，按响的次数降序——\"哨兵装了一堆之后哪个在空转、哪个太吵该调阈值\"的元报告。机器哨兵按签名分类（load / 内存 / 服务四件套 / 新监听 / 容器边缘…），进程阈值按指标族归行。--since N 只看最近 N 秒，--count 截行，--csv / --markdown / --json 同样支持。属于无目标操作",
            "The sentinel health check: tally the alert frequency across one or more --events-log JSONLs (shell-expand a glob for a week in one board: --events-digest logs/*.jsonl) — how many times each sentinel fired, its mean time to recovery (fire paired with the matching recovered), when it last fired and its last detail, ranked by fire count — the meta-report for \"which of my sentinels idles and which is too noisy to keep\". Machine sentinels classify by signature (load / memory / the service quartet / new listener / container edges…), per-process thresholds group by metric family. --since N limits the window, --count caps rows, --csv / --markdown / --json work too; `--since 6h` slices all five boards (aggregate / user rollup / compare / sentinel replay / machine window) to the recent window — an overnight recording aggregates just the part that matters. A no-target operation"
        )
    )]
    pub events_digest: Vec<String>,

    #[arg(
        long = "host",
        value_name = "HOST",
        help = t(
            "搭配 --events-digest：按主机子串过滤体检行——\"只看 edge-1 的哨兵表现\"(fleet 事件携带完整 base,子串匹配即命中,如 --host edge-1)",
            "Pairs with --events-digest: filter the digest rows by host substring -- \"only edge-1's sentinel record\" (fleet events carry the full base, a substring matches, e.g. --host edge-1)"
        )
    )]
    pub host: Option<String>,

    #[arg(
        long = "open-only",
        help = t(
            "搭配 --events-digest：只看仍未恢复的哨兵(open > 0 的行)——\"现在还有什么坏着\"的分诊视角,与 --host 切片可叠加",
            "Pairs with --events-digest: keep only the sentinels that are still open (open > 0 rows) — the triage view of \"what is still broken right now\", stackable with --host"
        )
    )]
    pub open_only: bool,

    #[arg(
        long = "by-day",
        help = t(
            "搭配 --events-digest：换一块板——告警按 UTC 天分桶排成直方图（天与天之间的安静日补 0，不在日志里消失），一列按天条形——\"这周哪天最吵、哪天安静\"一屏答完；与 --since / --host / --count 叠加，与 --compare / --open-only 组合按名拒绝",
            "Pairs with --events-digest: a different board — alerts bucketed per UTC day as a histogram (quiet days between events fill with zeros, they don't vanish from the log), one bar column per day — \"which day this week was the noisy one\" in one screen; stacks with --since / --host / --count, refused by name with --compare / --open-only"
        )
    )]
    pub by_day: bool,

    #[arg(
        long = "by-hour",
        help = t(
            "搭配 --events-digest：换一块板——告警按 UTC 小时（0-23）跨窗聚合排成直方图，24 行全展示（安静小时也占一行）——\"告警是不是总集中在凌晨三点\"（cron/备份窗口的相关性）一屏答完；与 --since / --host 叠加；与 --by-day / --compare / --open-only / --count 组合按名拒绝",
            "Pairs with --events-digest: a different board — alerts aggregated per UTC hour-of-day (0-23) across the window, all 24 rows shown (quiet hours keep their row) — \"do the alerts cluster at 3am\" (the cron/backup-window correlation) in one screen; stacks with --since / --host; refused by name with --by-day / --compare / --open-only / --count"
        )
    )]
    pub by_hour: bool,

    #[arg(
        long,
        value_name = "FILE",
        help = t(
            "从显式配置文件读哨兵与运行参数（与用户全局配置同一个 flat-TOML 子集：key = value，# 注释，键名用下划线）——一份可版本控制、可逐主机调阈值的看门狗画像：alert_load = 4 / alert_service_cpu = 80 / alert_listen_change = true / alert_repeat = 300 / alert_exec = \"systemctl restart foo\" …。优先级：命令行旗标 > --config 文件 > 用户全局配置；未知键与类型错按名报错退出 4（显式文件里的拼错哨兵不该被静默跳过——全局用户配置文件保持宽松告警）。覆盖与全局配置同款语汇（含 service 三件套与 listen-change）",
            "Read sentinel and run knobs from an explicit config file (the same flat-TOML subset as the user-global one: key = value with # comments, underscore key names) — a versionable, per-host-tunable watchdog profile: alert_load = 4 / alert_service_cpu = 80 / alert_listen_change = true / alert_repeat = 300 / alert_exec = \"systemctl restart foo\" …. Precedence: CLI flags > --config file > the user-global config; unknown keys and type errors exit 4 by name (a misspelled sentinel in an explicit file must not be silently skipped — the global user config keeps its forgiving warnings). Covers the same vocabulary as the global config, including the service trio and listen-change"
        )
    )]
    pub config: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = t(
            "写一份带注释的起步画像并退出：全部可配置键的菜单（默认全部注释——取消注释即武装），按哨兵家族分组附一句注释。与 --config 是同一语汇，且锁步测试保证模板里的每个键与示例值都过解析器——加新哨兵忘了模板会直接编译失败。无目标独立操作；写到不存在的目录时自动补父目录",
            "Write a commented starter profile and exit: a menu of every configurable key (all commented out — uncomment to arm), grouped by sentinel family with a one-line comment each. Same vocabulary as --config, and a lockstep test feeds the template through the parser expecting zero warnings — adding a sentinel without the template breaks the build. A no-target standalone; missing parent directories are created"
        )
    )]
    pub config_template: Option<String>,

    #[arg(
        long = "alert-net",
        value_name = "MB/S",
        help = t(
            "整机告警：全部非回环网卡的收发合计速率连续 5 次采样（约 15s）超过该值（MB/s）时触发——流量打满出口、进程偷偷外传数据的哨兵。TUI 和 --watch",
            "Machine-wide alert: fire when the combined rx+tx rate across all non-loopback NICs exceeds this value (MB/s) for 5 consecutive samples (~15s) — a sentinel for saturated uplinks and processes quietly exfiltrating data. TUI and --watch"
        )
    )]
    pub alert_net: Option<u64>,

    #[arg(
        long = "alert-psi",
        value_name = "PCT",
        help = t(
            "整机告警：任一资源的 PSI full 停滞（10 秒窗）连续 5 次采样（约 15s）超过该百分比时触发——所有任务都卡在 cpu/memory/io 上的“机器喘不过气”信号（Linux，内核需开 PSI）。TUI 和 --watch",
            "Machine-wide alert: fire when any resource's PSI full stall (10s window) exceeds this percent for 5 consecutive samples (~15s) — every task stuck on cpu/memory/io at once, the machine-gasping signal (Linux, kernel PSI required). TUI and --watch"
        )
    )]
    pub alert_psi: Option<f64>,

    #[arg(
        long = "alert-mem-avail-mb",
        value_name = "MB",
        help = t(
            "整机告警：可回收内存（MemAvailable）连续 5 次采样（约 15s）低于该绝对下限（MB）时触发——OOM 前的最后一道哨兵。百分比阈值在大内存机器上失真，“还剩多少 MB”不会；平台不报告 MemAvailable 时静默不设防。TUI 和 --watch",
            "Machine-wide alert: fire when reclaimable memory (MemAvailable) falls below this absolute floor (MB) for 5 consecutive samples (~15s) — the last sentinel before the OOM killer. Percentage thresholds lie on big-RAM machines; \"MB left\" doesn't. Silently disarmed where the platform reports no MemAvailable. TUI and --watch"
        )
    )]
    pub alert_mem_avail_mb: Option<u64>,

    #[arg(
        long = "alert-swap-pct",
        value_name = "PCT",
        help = t(
            "整机告警：swap 已用百分比连续 5 次采样（约 15s）超过该百分比时触发——内存压力外溢到磁盘的哨兵（无 swap 或平台不报告时静默不设防）。TUI 和 --watch",
            "Machine-wide alert: fire when swap used percent exceeds this for 5 consecutive samples (~15s) — memory pressure spilling onto disk (silently disarmed with no swap or where the platform doesn't report it). TUI and --watch"
        )
    )]
    pub alert_swap_pct: Option<u64>,

    #[arg(
        long = "alert-retrans",
        value_name = "SEG/S",
        help = t(
            "整机告警：TCP 重传段速率连续 5 次采样（约 15s）超过该值（段/秒）时触发——“网络变慢”的头号元凶，load 和 PSI 都看不见它；计数器来自 /proc/net/snmp 的差分。TUI 和 --watch",
            "Machine-wide alert: fire when the TCP retransmit rate exceeds this (segments/s) for 5 consecutive samples (~15s) — the top cause of \"the network got slow\", invisible to load and PSI; counters diffed from Linux /proc/net/snmp. TUI and --watch"
        )
    )]
    pub alert_retrans: Option<u64>,

    #[arg(
        long = "alert-nic-drop",
        value_name = "PKT/S",
        help = t(
            "整机告警：全部非回环网卡的收发丢包/错误合计速率连续 5 次采样（约 15s）超过该值（包/秒）时触发——吞吐量看着正常但包根本没送达的哨兵（Linux /proc/net/dev 计数器）。TUI 和 --watch",
            "Machine-wide alert: fire when combined rx+tx drop/error counters across non-loopback NICs exceed this rate (packets/s) for 5 consecutive samples (~15s) — throughput can look fine while packets never arrive (Linux /proc/net/dev counters). TUI and --watch"
        )
    )]
    pub alert_nic_drop: Option<u64>,

    #[arg(
        long = "alert-oom",
        value_name = "N",
        help = t(
            "整机告警：宿主机内核 OOM killer 的击杀计数（Linux /proc/vmstat 的 oom_kill，含各 cgroup）在 5 次采样的滑动窗口（约 15s）内新增 ≥N 次即触发——容器级 oom_kills 早有监视，裸机/宿主上的击杀此前完全不可见；一次击杀就值得喊，N 填 1。触发约滞后一个窗口，窗口排空后报恢复。TUI 和 --watch",
            "Machine-wide alert: fire when the host kernel's OOM kill counter (Linux /proc/vmstat oom_kill, cgroup kills folded in) gains ≥N kills inside the 5-sample sliding window (~15s) — container oom_kills were watched all along, but kills on the bare host were invisible; one kill is worth shouting about, pass 1. Fires ~one window after the kill, recovers when the window drains. TUI and --watch"
        )
    )]
    pub alert_oom: Option<u64>,

    #[arg(
        long = "alert-net-per-proc",
        value_name = "MB/S",
        help = t(
            "进程 TCP 吞吐阈值：每进程 发+收 速率（ss(8) 差分）连续 5 次采样（约 15s）超过该值（MB/s）时告警——--top net 的哨兵孪生：谁在偷偷外传数据、哪个服务把出口打满，点名到 pid。Linux 且 PATH 上有 ss 时可用。TUI 和 --watch",
            "Per-process TCP throughput threshold: fire when a process's sent+received rate (diffed from ss(8) sweeps) exceeds this value (MB/s) for 5 consecutive samples (~15s) — the sentinel twin of --top net: who is quietly exfiltrating, which service saturates the uplink, named by pid. Linux with ss(8) on PATH. TUI and --watch"
        )
    )]
    pub alert_net_per_proc: Option<u64>,

    #[arg(
        long = "alert-deviation",
        value_name = "X",
        help = t(
            "自基线偏离告警：进程瞬时 CPU 连续 5 次采样（约 15s）超过自身近 2 分钟中位数的 X 倍、且绝对值不低于 5% 时告警——“一直安静的任务突然持续繁忙”不需要预先写阈值（基线约 36s 历史后武装）。TUI 和 --watch",
            "Self-baseline deviation alert: fire when a process's instantaneous CPU exceeds its own trailing ~2-minute median by X times (and clears the absolute 5% floor) for 5 consecutive samples (~15s) — \"the quiet daemon suddenly busy\" needs no per-process threshold to exist (the baseline arms after ~36s of history). TUI and --watch"
        )
    )]
    pub alert_deviation: Option<f64>,

    #[arg(
        long = "alert-port",
        value_name = "PORT|!PORT",
        help = t(
            "监听金丝雀，可重复：有进程开始 LISTEN 该端口时告警（只报边沿——启动时就已绑定的端口属于现状，不算事件）。加 ! 前缀反转：`--alert-port '!8080'` 在原本存在的监听消失时告警。TUI 和 --watch",
            "Listener canary, repeatable: alert when something starts LISTENing on this port (an edge — a port already bound at startup is the status quo, not an event). Prefix with ! to invert: `--alert-port '!8080'` alerts when a listener that was up disappears. TUI and --watch"
        )
    )]
    pub alert_port: Vec<String>,

    #[arg(
        long = "alert-user-procs",
        value_name = "USER=N",
        help = t(
            "每用户进程数阈值，可重复：某用户的可见进程数连续 5 次采样（约 15s）超过 N 时告警——共享主机上的 fork 爆炸/失控 CI runner 点名到属主（机器总数没爆、某用户翻倍的场景只有按人看才见）。录制带 user 列——哨兵回放可判。TUI 和 --watch",
            "Per-user process-count threshold, repeatable: alert when a user's visible process count exceeds N for 5 consecutive samples (~15s) — fork bombs and runaway CI runners named by owner on shared hosts (the machine total looks fine; only the per-user view doubles). Recordings carry the user column — the sentinel replay judges it. TUI and --watch"
        )
    )]
    pub alert_user_procs: Vec<String>,

    #[arg(
        long = "alert-user-cpu",
        value_name = "USER=N",
        help = t(
            "每用户 CPU% 阈值，可重复：某用户的进程 CPU% 之和连续 5 次采样（约 15s）超过 N 时告警——共享主机上\"谁的进程在吃满两颗核\"点名到属主（--top --by-user 的哨兵孪生）。录制带 user+cpu 列——哨兵回放可判。TUI 和 --watch",
            "Per-user CPU% threshold, repeatable: alert when a user's processes' CPU% sum exceeds N for 5 consecutive samples (~15s) — \"whose processes are eating two whole cores\" named by owner on shared hosts (the sentinel twin of --top --by-user). Recordings carry the user+cpu columns — the sentinel replay judges it. TUI and --watch"
        )
    )]
    pub alert_user_cpu: Vec<String>,

    #[arg(
        long = "alert-user-mem",
        value_name = "USER=N",
        help = t(
            "每用户驻留内存阈值（MB），可重复：某用户的进程 RSS 之和连续 5 次采样（约 15s）超过 N MB 时告警——与 --top --by-user 的同时足迹同一语义（逐拍求和）。录制带 user+rss 列——哨兵回放可判。TUI 和 --watch",
            "Per-user resident-memory threshold (MB), repeatable: alert when a user's processes' RSS sum exceeds N MB for 5 consecutive samples (~15s) — the same simultaneous-footprint semantics as --top --by-user (per-tick sums). Recordings carry the user+rss columns — the sentinel replay judges it. TUI and --watch"
        )
    )]
    pub alert_user_mem: Vec<String>,

    #[arg(
        long = "alert-repeat",
        value_name = "SECONDS",
        help = t(
            "阈值告警持续命中时，改为约每 N 秒重发一次而不是每次超标只报一次——适合一直催到有人来看的看门狗。需要某个 --alert-* 阈值",
            "While a threshold alert keeps firing, re-send it about every N seconds instead of once per excursion — a watchdog that nags until someone looks. Needs one of the --alert-* thresholds"
        )
    )]
    pub alert_repeat: Option<u64>,

    #[arg(
        long = "alert-exec",
        value_name = "CMD",
        help = t(
            "每次阈值告警触发时执行该 shell 命令（需要 --alert-cpu/--alert-mem/--alert-fd/--alert-io/--alert-conn/--alert-port/--alert-load/--alert-mem-pct 之一；每次超标执行一次）。告警上下文以 WITR_ALERT_PID / WITR_ALERT_NAME / WITR_ALERT_DETAIL 导出——例如 `--alert-exec 'curl -s $SLACK_HOOK -d \"$WITR_ALERT_NAME: $WITR_ALERT_DETAIL\"'`。TUI 和 --watch",
            "Run this shell command each time a threshold alert fires (needs one of --alert-cpu/--alert-mem/--alert-fd/--alert-io/--alert-conn/--alert-port/--alert-load/--alert-mem-pct; one run per excursion). The alert context is exported as WITR_ALERT_PID / WITR_ALERT_NAME / WITR_ALERT_DETAIL — e.g. `--alert-exec 'curl -s $SLACK_HOOK -d \"$WITR_ALERT_NAME: $WITR_ALERT_DETAIL\"'`. TUI and --watch"
        )
    )]
    pub alert_exec: Option<String>,

    #[arg(
        long = "alert-webhook",
        value_name = "URL",
        help = t(
            "每次阈值告警触发时向该 URL POST 一条 JSON 告警（与 --events-log 信封同构；仅支持 http://——标准库无 TLS，https:// 会被拒绝并提示）。发送在后台线程进行（3 秒超时），失败只打一行 stderr，绝不拖慢采样。TUI 和 --watch",
            "POST one JSON alert to this URL each time a threshold alert fires (same shape as the --events-log envelope; http:// only — std has no TLS, https:// is refused with a note). Sending runs on a background thread (3s timeout); failures print one stderr line and never stall the sampler. TUI and --watch"
        )
    )]
    pub alert_webhook: Option<String>,

    #[arg(
        long = "alert-silence",
        value_name = "NAME[=DUR]",
        num_args = 1..,
        help = t(
            "告警静默窗口：名字包含 NAME 的进程不再触发告警（维护窗口）。NAME=30m 只静默 30 分钟（从会话开始计），不带 =DUR 则整个会话静默；!NAME 反选（只静默名字不含 NAME 的）。可重复/可一次给多个，如 --alert-silence backup=30m db=1h。TUI 和 --watch",
            "Alert silence window: processes whose name contains NAME stop raising alerts (a maintenance window). NAME=30m silences for 30 minutes from session start; without =DUR the whole session is silenced; !NAME inverts (silence names NOT matching). Repeatable / several at once: --alert-silence backup=30m db=1h. TUI and --watch"
        )
    )]
    pub alert_silence: Vec<String>,

    #[arg(
        long = "alert-new-proc",
        value_name = "NAME",
        num_args = 1..,
        help = t(
            "首见进程告警：会话内第一次出现名字包含 NAME 的进程就告警（挖矿/后门检测）。!NAME 反选为白名单模式——只对名字不含任何模式的进程告警；两种形态不能混用。每个名字每次会话只报一次。可一次给多个：--alert-new-proc xmrig miner。TUI 和 --watch",
            "First-sighting alerts: fire once the first time a process whose name contains NAME appears in the session (miner/backdoor detection). !NAME switches to whitelist mode — alert only on names matching NO pattern; the two forms can't be mixed. Once per name per session. Several at once: --alert-new-proc xmrig miner. TUI and --watch"
        )
    )]
    pub alert_new_proc: Vec<String>,

    #[arg(
        long = "install-service",
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = "",
        help = t(
            "把当前这组 watch/alert 参数固化成系统服务并注册：Linux 写 systemd 用户单元（~/.config/systemd/user/witr-rs.service 并 enable --now），macOS 写 launchd plist（~/Library/LaunchAgents 并 launchctl load），Windows 写 schtasks XML 并提示注册命令。可给自定义路径 --install-service /tmp/w.service。至少要给一个 --watch 或 --alert-* 参数",
            "Bake the current watch/alert flags into a system service and register it: Linux writes a systemd user unit (~/.config/systemd/user/witr-rs.service, enabled --now), macOS a launchd plist (~/Library/LaunchAgents, launchctl load), Windows a schtasks XML plus the registration command. Custom path: --install-service /tmp/w.service. Needs at least one --watch or --alert-* flag"
        )
    )]
    pub install_service: Option<String>,

    #[arg(
        long,
        help = t(
            "卸载默认路径的看门狗服务(--install-service 的对称面):Linux 停止并 disable 后删除用户单元并 daemon-reload,macOS launchctl unload 后删除 plist,Windows 提示 schtasks /Delete 命令。自定义路径安装的服务请手动删除该文件",
            "The symmetric face of --install-service: remove the default-path watchdog service — Linux stops and disables the unit, deletes it and daemon-reloads; macOS launchctl unloads and deletes the plist; Windows prints the schtasks /Delete command. Services installed at a custom path: delete that file manually"
        )
    )]
    pub uninstall_service: bool,

    #[arg(
        long = "service-name",
        value_name = "NAME",
        default_value = "witr-rs",
        help = t(
            "看门狗服务名(--install-service / --uninstall-service 使用):单元文件/launchd 标签/schtasks 任务名都随名派生——装多个看门狗(不同画像各盯各的)互不覆盖,如 --service-name edge-watch --config edge.toml --install-service",
            "The watchdog service name (used by --install-service / --uninstall-service): the unit file, launchd label and schtasks task derive from it — install several watchdogs (different profiles watching different things) without clobbering, e.g. --service-name edge-watch --config edge.toml --install-service"
        )
    )]
    pub service_name: String,

    #[arg(
        long = "audit",
        value_name = "CMD",
        help = t(
            "在 shell 下运行 CMD，只盯它的进程子树，退出时打印审计报告：实际耗时、退出码、派生了多少进程、子树峰值 CPU/RSS、磁盘 I/O 和进程树。加 --json 得到机器可读的信封（CI 可对峰值 RSS、派生进程数等做断言）。独立模式：不能与目标同时使用",
            "Run CMD under a shell, watch only its process subtree, and on exit print the audit report: wall duration, exit code, how many processes it spawned, peak subtree CPU/RSS, disk I/O and the process tree. Add --json for the machine-readable envelope (CI can assert on peak RSS, spawned counts and the like). A standalone mode: cannot be combined with targets"
        )
    )]
    pub audit: Option<String>,

    #[arg(
        long = "kill",
        help = t(
            "杀掉所有匹配目标的进程（进程名、--pid、--port、--file、--container），而不是只做报告。默认发 SIGTERM，除非 --signal 另有指定。需要目标",
            "Kill every process matching the targets (name, --pid, --port, --file, --container) instead of reporting on them. Sends SIGTERM unless --signal says otherwise. Needs targets"
        )
    )]
    pub kill: bool,

    #[arg(
        long = "kill-tree",
        help = t(
            "同 --kill，但还会杀掉每个匹配的所有后代（先杀子进程，再杀匹配本身）。需要目标",
            "Like --kill, but also kills every descendant of each match (children first, then the match). Needs targets"
        )
    )]
    pub kill_tree: bool,

    #[arg(
        long = "dry-run",
        help = t(
            "配合 --kill / --kill-tree：只打印将要击杀的进程清单（含 --kill-tree 的后代收集），不发任何信号、退出码照常——脚本里先看后杀。无匹配仍退出码 2",
            "With --kill / --kill-tree: print the kill plan (including --kill-tree's collected descendants) without signaling anything; exit codes unchanged — inspect first, kill second in scripts. No match still exits 2"
        )
    )]
    pub dry_run: bool,

    #[arg(
        long = "signal",
        value_name = "SIG",
        help = t(
            "--kill/--kill-tree 使用的信号名（默认 TERM；如 KILL、INT、HUP——Unix 下传给 `kill -s`，Windows 下 KILL 映射为 taskkill /F）",
            "Signal name for --kill/--kill-tree (default TERM; e.g. KILL, INT, HUP — passed to `kill -s` on Unix, mapped to taskkill /F for KILL on Windows)"
        )
    )]
    pub signal: Option<String>,

    #[arg(
        long = "report-html",
        value_name = "FILE",
        help = t(
            "把当前进程表生成自包含的 HTML 报告（摘要 + 带 CPU/内存条的完整表格）写入该文件后退出。属于无目标操作：不能与目标同时使用",
            "Self-contained HTML report of the current process table (a summary plus the full table with cpu/mem bars) written to this file, then exit. A no-target operation: cannot be combined with targets"
        )
    )]
    pub report_html: Option<String>,

    #[arg(
        long = "plot",
        value_name = "FILE",
        num_args = 1..,
        help = t(
            "把 --record 产出的样本文件（.csv 或 .jsonl）画成自包含 HTML 时序图（内联 SVG：整机 cpu%、内存%、负载、进程数、网络速率），写入 FILE.html 后退出——无 JS、无外部资源，离线可看。给多个文件则曲线叠加对比（发布前后各录一份，一图看清差异），输出 witr-plot.html。属于无目标操作：不能与目标同时使用",
            "Render a --record sample file (.csv or .jsonl) into a self-contained HTML time-series chart (inline SVG: machine cpu%, memory%, load, process count, network rate), written to FILE.html, then exit — no JS, no external assets, viewable offline. Multiple files overlay their curves for before/after comparison (output witr-plot.html). A no-target operation: cannot be combined with targets"
        )
    )]
    pub plot: Vec<String>,

    #[arg(
        long = "plot-events",
        value_name = "FILE",
        num_args = 1..,
        help = t(
            "把 --events-log 的事件落盘（JSONL）画成自包含 HTML 时间线（甘特图）：每个进程身份一条生命周期条（started→exited，日志结束时还活着的是绿色），重启死亡标橙、结束带红tick，告警黄三角、恢复绿菱形，机器/容器事件落到顶部 system 泳道——\"服务什么时候重启的、前后谁在跑\"一张图；零 JS 零外部资源离线可看。给多个文件则叠加到同一条时间轴，输出 witr-events.html。属于无目标操作：不能与目标同时使用",
            "Render a --events-log JSONL file into a self-contained HTML timeline (a gantt): one lifecycle bar per process identity (started→exited, green when still alive at the log's end), restart deaths orange with a red tick, alerts yellow triangles, recoveries green diamonds, machine/container events on the top system lane — \"when did the service restart and who else was running\" in one chart; no JS, no external assets, viewable offline. Multiple files overlay onto one axis (output witr-events.html). A no-target operation: cannot be combined with targets"
        )
    )]
    pub plot_events: Vec<String>,

    #[arg(
        long = "samples",
        value_name = "FILE",
        help = t(
            "把 --record 产出的样本文件（.csv 或 .jsonl）导入 TUI 的 Samples 页做时序浏览：五条曲线（cpu%/内存%/负载/网络/进程数）sparkline，←→ 移动光标逐时刻读数，实时采样继续。属于无目标操作：不能与目标同时使用",
            "Import a --record sample file (.csv or .jsonl) into the TUI's Samples page for time-series browsing: five sparkline series (cpu%/memory%/load/network/process count), ←→ move the cursor to read individual instants; live sampling continues. A no-target operation: cannot be combined with targets"
        )
    )]
    pub samples: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = t(
            "把 --record 产出的样本文件（.csv 或 .jsonl）聚合成一张窗口榜：每 (pid, 程序身份) 一行——采样数 / CPU 均值与峰值 / 窗口内累计 CPU 时间（按采样间隔积分，中途退出的进程不吃亏）/ RSS 均值与峰值，回答\"这一小时里谁吃了最多的 CPU\"这种回看问题。--top cpu|mem|io 选排名指标（cpu 按累计 CPU 时间、mem 按 RSS 峰值、io 按累计搬运字节——CSV 直接带速率列（新旧列名都认），JSONL 信封的累计计数按身份差分成速率），--count 截行数，--csv / --markdown / --json 同样支持；`--since 6h` 把五块板（聚合 / 用户上卷 / 对比 / 哨兵回放 / 机器画像）的输入统一切到最近窗口——一夜录制只聚该聚的段。属于无目标操作",
            "Aggregate a --record sample file (.csv or .jsonl) into one window board: one row per (pid, program identity) — samples seen / CPU mean and peak / CPU-time integrated over the window (by sample spacing, so a process that exited mid-window loses nothing) / RSS mean and peak — the look-back answer to \"who ate the most CPU over the past hour\". --top cpu|mem|io picks the ranking metric (cpu by integrated CPU-time, mem by peak RSS, io by bytes moved — the CSV carries rate columns under both historical spellings, the JSONL envelope's cumulative counters diff into rates per identity), --count caps rows, --csv / --markdown / --json work too. A no-target operation"
        )
    )]
    pub agg: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = t(
            "与 --agg 搭配对比两个录制窗口：--agg THIS-WEEK.csv --compare LAST-WEEK.csv——逐身份差分（跨窗口 pid 无意义，重启即换，折叠到程序名），列 STATUS（NEW / GONE）/ 三列 基线 → 本窗（CPU-TIME / RSS 峰值 / IO 总量），按 |Δ| 降序——\"这周比上周谁变了\"。--by-user 换成按用户差分，--top cpu|mem|io 选差分指标，--count 截行",
            "Pairs with --agg to compare two recording windows: --agg THIS-WEEK.csv --compare LAST-WEEK.csv — a per-identity diff (pids mean nothing across windows, restarts renumber them, so rows fold by program name), columns STATUS (NEW / GONE) plus three base → this-window cells (CPU-TIME / RSS peak / IO total), ranked by |Δ| — \"who changed since last week\". --by-user diffs by owner instead, --top cpu|mem|io picks the delta metric, --count caps rows"
        )
    )]
    pub compare: Option<String>,

    #[arg(
        long = "on-exit",
        value_name = "CMD",
        help = t(
            "被 watch/follow 的目标消失时执行一次该 shell 命令（仅 watch/follow 模式）——例如 `--on-exit 'say gone'`。--follow 模式下，若程序再也没以新 pid 回来，循环仍以退出码 2 结束",
            "Run this shell command once whenever a watched/followed target disappears (watch/follow mode only) — e.g. `--on-exit 'say gone'`. In --follow mode the loop still exits 2 when the program never comes back under a new pid"
        )
    )]
    pub on_exit: Option<String>,

    #[arg(
        long = "on-start",
        value_name = "CMD",
        help = t(
            "被 watch 的目标出现时执行一次该 shell 命令——若第一个采样点它已在运行也会触发。--on-exit 的镜像版，用于等待部署的脚本：`--watch 2 --on-start 'say up'`。需要目标且搭配 --watch（或 --follow）",
            "Run this shell command once whenever a watched target appears — including on the very first tick if it is already up. The mirror of --on-exit, for wait-for-deploy scripts: `--watch 2 --on-start 'say up'`. Needs a target and --watch (or --follow)"
        )
    )]
    pub on_start: Option<String>,

    #[arg(
        long = "snap",
        value_name = "FILE",
        num_args = 0..=1,
        default_missing_value = "",
        help = t(
            "把所有可见进程写成 JSON 后退出——一份快照，供之后 --diff 对比。不给 FILE 时，快照落入配置目录下的自动轮换目录（保留最近 10 份）并打印所选路径，`--snap` / `--diff last` 无需手工管理文件",
            "Write every visible process as JSON and exit — a snapshot to --diff against later. Without a FILE the snapshot lands in the auto-rotate directory under the config dir (the 10 most recent are kept) and the chosen path is printed, so `--snap` / `--diff last` work without managing files by hand"
        )
    )]
    pub snap: Option<String>,

    #[arg(
        long = "diff",
        value_name = "FILE|last|DURATION",
        help = t(
            "把当前进程表与 --snap 快照文件对比：新增 / 消失 / 重启（同程序换了新 pid）/ 变化（cmdline）。FILE 还可以是 `last`（最新的自动快照）或时长（`1h`——满足该年龄的最新快照）",
            "Compare the current process table against a --snap file: new / gone / restarted (same program, new pid) / changed (cmdline). FILE can also be `last` (the newest auto snapshot) or a duration (`1h` — the newest snapshot at least that old)"
        )
    )]
    pub diff: Option<String>,

    #[arg(
        long = "keep",
        value_name = "N",
        help = t(
            "--snap（不给 FILE）保留多少份自动快照后才删最旧的（默认 10）",
            "How many auto snapshots --snap (without a FILE) keeps before pruning the oldest (default 10)"
        )
    )]
    pub keep: Option<usize>,

    #[arg(
        long = "sockets",
        help = t(
            "配合 --snap：同时记录当前 LISTEN 端口，之后的 --diff 就能报告出现或消失的监听（“有新进程开始在 :8080 上服务”）——意外服务的初级金丝雀",
            "With --snap: also record the current LISTEN ports, so a later --diff can report listeners that appeared or disappeared (\"a new process started serving on :8080\") — a first-pass canary for unexpected services"
        )
    )]
    pub sockets: bool,

    #[arg(
        long = "diff-auto",
        value_name = "SECONDS",
        help = t(
            "配合无目标的 --watch：每 N 秒把实时进程表与上一次检查对比并打印漂移——新增 / 消失 / 重启 / 变化，外加监听边沿事件（每个周期在内存里做快照+对比，不写文件）。--alert-port 金丝雀的进程侧孪生版",
            "With a target-less --watch: every N seconds compare the live table against the previous check and print what drifted — new / gone / restarted / changed, plus listen edges (an in-memory snapshot+diff each interval, no files written). The process-side twin of --alert-port's canary"
        )
    )]
    pub diff_auto: Option<u64>,

    #[arg(
        short = 'o',
        long = "follow",
        help = t(
            "配合单个 --pid 目标：被追踪的 pid 退出后继续——以相同程序身份（名称+exe+user）在新 pid 上重新接续。隐含 --watch；身份连续 3 次刷新都不存在才停止",
            "With one --pid target: when the traced pid exits, keep going — re-acquire the same program (name+exe+user) under its new pid. Implies --watch; stops once the identity stays gone for 3 consecutive refreshes"
        )
    )]
    pub follow: bool,

    #[arg(
        long = "completions",
        value_name = "SHELL",
        help = t(
            "打印指定 shell 的补全脚本后退出：在你的 rc 文件里 source 它，例如 `witr-rs --completions zsh >> ~/.zshrc`",
            "Print the shell completion script for the given shell and exit: source it from your rc file, e.g. `witr-rs --completions zsh >> ~/.zshrc`"
        )
    )]
    pub completions: Option<Shell>,

    #[arg(
        long = "man",
        value_name = "FILE",
        num_args = 0..=1,
        default_missing_value = "",
        help = t(
            "打印 roff man 手册页（供 `man witr-rs` 使用）后退出——给了 FILE 则写入文件，例如 `witr-rs --man ~/.local/share/man/man1/witr-rs.1`",
            "Print a roff man page (for `man witr-rs`) and exit — write it to FILE instead when given, e.g. `witr-rs --man ~/.local/share/man/man1/witr-rs.1`"
        )
    )]
    pub man: Option<String>,

    #[arg(
        long = "serve",
        value_name = "[HOST]:PORT",
        help = t(
            "在该地址上提供 Prometheus 指标（[HOST]:PORT 或裸端口，默认主机 127.0.0.1），直到 Ctrl-C：每个进程的 cpu/rss/fd 指标（Prometheus 文本格式），每次 /metrics 抓取都实时重新采样。属于无目标操作",
            "Serve Prometheus metrics on this address ([HOST]:PORT or bare PORT, default host 127.0.0.1) until Ctrl-C: per-process cpu/rss/fd gauges (Prometheus text format) sampled fresh on every /metrics scrape. A no-target operation"
        )
    )]
    pub serve: Option<String>,

    #[arg(
        long = "serve-token",
        value_name = "TOKEN",
        help = t(
            "给 --serve 端点启用 Bearer 认证：所有请求须带 `Authorization: Bearer TOKEN` 头（Prometheus 的 authorization 凭据配置可直接对接），否则一律 401——指标里带进程名，绑到非回环地址前先用它把门",
            "Require `Authorization: Bearer TOKEN` on every --serve request (Prometheus's authorization credentials plug right in); anything else gets 401 — the metrics name processes, so gate them before binding past localhost"
        )
    )]
    pub serve_token: Option<String>,

    #[arg(
        long = "remote",
        value_name = "URL",
        help = t(
            "查询远端 witr-rs --serve 端点而不是本机：给定 http://host:port（不带 TLS），拉取 /api/ps（--tree 时拉 /api/tree）并按本地同样的表格/JSON/CSV 渲染；配合 --watch 周期重拉。属于无目标操作",
            "Query remote witr-rs --serve endpoints instead of this machine: give http://host:port (no TLS), repeatable for a fleet — each host renders its own section (unreachable hosts report a ⚠ line and don't sink the rest; every host down exits 5). /api/ps is fetched (or /api/tree under --tree) and rendered with the same table/JSON/CSV as local; --watch re-fetches on an interval — and pairs with the machine-wide --alert-* into a fleet watchdog: every tick judges the sentinels per host (each host keeps its own streak/latch state), alerts name the host (⚠ [host] system — …) and ride --events-log/--alert-exec/--alert-webhook as usual; per-process thresholds probe the local machine and stay local-only. --check --remote is the one-shot fleet health check. A no-target operation"
        )
    )]
    pub remote: Vec<String>,

    #[arg(
        long = "en",
        help = t(
            "以英文输出帮助说明（默认中文）",
            "Print the help text in English (Chinese is the default)"
        )
    )]
    pub en: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The man page and completion generators ride the same Command the
    /// CLI builds — a flag whose derive metadata breaks (a renamed value
    /// enum, a bad parser) panics or renders empty here first, in the
    /// test, instead of in a user's rc-file setup.
    #[test]
    fn man_page_and_completions_generate_for_every_shell() {
        use clap::CommandFactory as _;
        use clap_complete::{generate, Shell};
        use clap_mangen::Man;

        let mut cmd = crate::cli::Cli::command();
        let mut page = Vec::new();
        Man::new(cmd.clone()).render(&mut page).expect("man page renders");
        let page = String::from_utf8_lossy(&page).into_owned();
        assert!(page.contains(".TH"), "roff header missing: {page}");
        // flag growth lands in the page — roff escapes hyphens, so
        // assert on the escaped flag bodies
        assert!(page.contains(r"alert\-service\-conns"), "{page}");
        assert!(page.contains(r"events\-digest"), "{page}");

        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let mut buf = Vec::new();
            generate(shell, &mut cmd, "witr-rs", &mut buf);
            let script = String::from_utf8_lossy(&buf).into_owned();
            assert!(!script.trim().is_empty(), "{shell:?} generated nothing");
            // the completions know the binary's name
            assert!(script.contains("witr"), "{shell:?} script misses the name");
        }
    }

mod cli_tests {
    use super::*;

    #[test]
    fn help_language_defaults_to_chinese_and_flips_on_english() {
        ENGLISH.store(false, Ordering::Relaxed);
        assert_eq!(t("中文", "english"), "中文");
        ENGLISH.store(true, Ordering::Relaxed);
        assert_eq!(t("中文", "english"), "english");
        ENGLISH.store(false, Ordering::Relaxed);
    }

        #[test]
    fn apply_config_fills_defaults_flags_win() {
        let (cfg, _) = crate::config::Config::parse(
            "alert_cpu = 80\nalert_webhook = \"http://cfg/hook\"\nalert_exec = cfg-cmd\nalert_silence = [\"backup=30m\"]\nalert_threads = 400\nalert_container = true\n",
        );
        // flag wins over the file, file fills the rest
        let mut cli = Cli::parse_from(["witr-rs", "--alert-cpu", "95"]);
        cli.apply_config(&cfg);
        assert_eq!(cli.alert_cpu, Some(95.0));
        assert_eq!(cli.alert_webhook.as_deref(), Some("http://cfg/hook"));
        assert_eq!(cli.alert_exec.as_deref(), Some("cfg-cmd"));
        assert_eq!(cli.alert_silence, vec!["backup=30m"]);
        assert_eq!(cli.alert_threads, Some(400));
        assert!(cli.alert_container, "file bool folds in");
        // the opt-in recording flags fold from the file too — a
        // config-driven service can record fds/conns/net without the
        // flags on the unit's command line
        let (rcfg, _) = crate::config::Config::parse(
            "record_fds = true\nrecord_conns = true\nrecord_net = true\n",
        );
        let mut rcli = Cli::parse_from(["witr-rs"]);
        rcli.apply_config(&rcfg);
        assert!(rcli.record_fds && rcli.record_conns && rcli.record_net, "{rcli:?}");
        // an explicit CLI flag still wins where it can (bools OR in, but
        // the file can't unset a typed flag — nothing silently ignored)
        let (off, _) = crate::config::Config::parse("record_fds = false\n");
        let mut fcli = Cli::parse_from(["witr-rs", "--record-fds"]);
        fcli.apply_config(&off);
        assert!(fcli.record_fds, "the typed flag survives a false in the file");
        // explicit flags beat the file on every knob, silence included
        let mut cli = Cli::parse_from(["witr-rs", "--alert-silence", "db=1h", "--alert-new-proc", "miner"]);
        cli.apply_config(&cfg);
        assert_eq!(cli.alert_silence, vec!["db=1h"]);
        assert_eq!(cli.alert_new_proc, vec!["miner"]);
        // nothing set anywhere stays unset
        let mut cli = Cli::parse_from(["witr-rs"]);
        cli.apply_config(&crate::config::Config::default());
        assert!(cli.alert_cpu.is_none() && cli.alert_webhook.is_none());
        assert!(cli.alert_silence.is_empty());
        assert!(cli.alert_new_proc.is_empty());
        assert!(!cli.alert_container);
    }
}
}
