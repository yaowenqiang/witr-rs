# witr-rs

[English](README.en.md) | **简体中文**

[维护者运维手册](docs/OPERATIONS.md)——磁盘满恢复、CI 诊断、发布失败恢复与本地验证纪律。

**1.3.1 安全通告扫描**:`tools/osv-scan.py` 用 OSV 数据库(RustSec 落地处)逐锁文件包查询(217 包,零 stdlib 外依赖);CI 步骤常驻——命中即红直到 crate 升级(负测试用 chrono 0.4.19 的两条已知通告验证过扫描器真会喊)。当前全清。

**1.4.x**: 依赖栈再度现代化（sha2 0.11 / clap_mangen 0.3）；解析器全量容忍 BOM 与 CRLF（录制、事件日志、基线、配置文件——Windows 往返与 Excel 痕迹不再丢数据）；运维工具三件套（`tools/` 下 audit 六查 / osv-scan / release_check / release_ladder——tag 漂移事故的工具化闭环）。

**1.3.x（79 个版本）**: 三条弧线——**回看面**（`--agg` 七板：聚合 / 用户上卷 / 哨兵回放 / 自描述 / 机器画像 / 对比 / 机器对比；哨兵回放覆盖机器八件 + 进程十一件 + 每用户三件——"采一晚白天复盘"全量闭环）；**观测面**（digest 四板：体检 / 告警对比 / 按天 / 按小时；`--plot` 热力图家族与长录制抽稀）；**流程面**（审计的六道门、发布阶梯与验证工具、运维手册）——外加每用户哨兵三件套、`--record` 的 fd / conn / net 列、多文件与 stdin 输入、`--service-name` 命名看门狗。

**1.4.0 依赖栈升级**:sha2 0.10 → 0.11(digest 0.11 的 Output 不再实现 LowerHex——exe-change 哨兵的文件哈希改为逐字节 `{:02x}` 手工 hex,输出与旧格式逐位一致),clap_mangen 0.2 → 0.3(man 页生成零改动迁移);OSV 全锁扫描零通告。
**1.3.0 依赖栈升级**:windows crate 0.58 → 0.62(唯一适配:Restart Manager 会话旗标入参从裸 `0` 变 `Option<u32>`——`None` 等价语义)——声明 major 至此全部现代化;另见 1.2.0 的 ratatui 0.30 / crossterm 0.29。
**1.2.0 依赖栈升级**:ratatui 0.29 → 0.30(0 改动迁移),crossterm 0.28 → 0.29 同步(消除树中双终幕库版本——同终端两份 raw-mode 实现是脆弱形态)。

**v1.0.0** —— 从 0.x 的二十五个版本走到这里：进程/端口/文件/套接字溯源、交互式 TUI 七页、**服务画像全维**（内存 / CPU-time / 磁盘 IO / 连接矩阵四维列 + 三哨兵 + 驾驶舱三件套行）、**安全三件套**（二进制替换 / 新外联 / 新监听）、**录制回看五板**（聚合 / 用户上卷 / 两窗对比 / 哨兵回放 / 机器窗口画像，`--since` 切窗）、**舰队六幕**（快照 peer-speaks:内存/CPU/IO/失败单元/监听集/服务累计读数逐主机判定）、四十余个 `--alert-*` 哨兵、零 JS 仪表盘、Prometheus 全语汇（/metrics + 7 JSON 端点 + SSE 事件流）、配置三件套（`--config-template` → `--config` → `--install-service` 引用画像文件）。**1.0 稳定性承诺**：`schema_version` 信封与 `witr_*` 指标名向后兼容；既有旗标语义不再变更，新增能力只增旗标；数据行列格式保持脚本可解析（新增列只追加在尾部）。

**Why is this running?** — 给出进程名、PID、端口或文件，一路追溯它是被谁、以何种方式拉起来的。

Rust 实现的 [pranshuparmar/witr](https://github.com/pranshuparmar/witr)（Go，Apache-2.0）同类工具，平台采集策略与其对齐。

**直接运行 `witr-rs`（无参数）进入交互式 TUI**，布局与原版一致：顶部五个标签页（1. Processes / 2. Ports / 3. Containers / 4. Locks / 5. Events），左侧进程表（PID / User / Name / CPU% / Trend / Mem / GPU / Age），右侧实时显示选中进程的溯源摘要，按 `Enter` 进入全屏**进程详情页**（左 70% 详情 + 右 30% 环境变量，双面板独立滚动），底部快捷键提示，每 3 秒自动刷新。支持鼠标（滚轮滚动、点击标签/行/面板、双击打开详情）。带目标时用 `-i` 也能进 TUI 并直接定位到目标（`witr-rs -i --port 8080` 打开即落在 Ports 页的该端口上）。管道输出时自动退化为静态进程表（`--list` 可强制）。

**Events 事件页（TUI）**：以 3 秒采样记录进程的 出现 / 退出 / 重启 事件流（保留最近 500 条），`/` 可按 事件类型/PID/进程名/详情 过滤，选中事件按 `Enter` 直接跳到对应进程的详情页（已退出则提示）。配合采样历史实现 **崩溃重启检测**：同一进程身份换新 pid 即记一次重启，`Rst` 列显示总次数，5 分钟内 ≥2 次时详情页黄色告警。

**树形视图（`T`，Processes 页）**：一键把平铺进程表变成 父→子 树（`└─` 缩进嵌套，排序键决定同级顺序）；搜索时自动回退平铺视图，再按 `T` 切回。

**CPU 历史大图（详情页）**：详情面板把最近约 10 分钟的瞬时 CPU 采样画成块字符图（按窗口峰值归一化）——突发负载和空闲段一眼可见。

**磁盘 I/O 列（三平台）**：进程表新增 IO 列（由每秒读写字节差分算出的速率），详情页显示累计读写字节数与系统调用次数。数据源：Linux `/proc/<pid>/io`、macOS `proc_pid_rusage`、Windows PowerShell `IO_COUNTERS`（受保护的系统进程取不到时该行留空）。

**内存趋势 + 泄漏嫌疑（详情页）**：详情面板把最近约 10 分钟的 RSS 采样画成绿色块字符图（绝对刻度，标注窗口峰值）；当 RSS 在窗口内增长 ≥20MB 且 ≥70% 的采样段单调上升时，追加黄色"疑似内存泄漏"告警——区分真实泄漏与锯齿状的正常分配回收。

**FD 趋势 + 泄漏嫌疑（详情页）**：同款逻辑盯文件描述符——打开详情页期间每次刷新采样一次 fd 数（Linux 读 `/proc/<pid>/fd`，macOS 走 libproc `proc_pidinfo` 原生查询——微秒级系统调用，无子进程，Windows 退化为全表句柄扫描——同样只在详情页打开时付出），显示 `Open fds (N)` 历史图；窗口内增长 ≥64 个且 ≥70% 单调上升时标黄色"疑似 fd 泄漏"——socket-per-request 却不关闭的服务一眼现形。

**录制聚合榜（`--agg FILE`）**：`--record` 采下的样本文件（.csv 或 .jsonl）聚合成一张窗口榜——每 (pid, 程序身份) 一行，列 SAMPLES（窗口内携带该身份的采样拍数）/ CPU% AVG/PEAK / CPU-TIME（按录制的中位采样间隔把 cpu% 积分成 CPU 秒——中途退出的进程不吃亏，"用 90% 跑了 5 分钟"的进程稳赢"闲置 3% 跑了一小时"的）/ RSS AVG/PEAK——"过去一小时谁吃了最多的 CPU"这种回看问题一条命令答完。`--top cpu|mem|io|fd|threads|conn|net` 选排名指标（cpu 按累计 CPU 时间、mem 按 RSS 峰值、**io 按累计搬运字节**；**fd / threads / conn 按录制峰值——泄漏的高水位就是它的脸；net 同 io 按累计字节**——缺列武装按名拒绝并点名采集旗标 `--record-fds` / `--record-conns` / `--record-net`，`--compare` 的 |Δ| 板同吃七样——fd / threads / conn 按 |Δ峰值| 排名（"哪个服务的句柄数一周之间爆了"一板答完）、net 按 |Δ累计字节|；双侧都没这列的排名按名拒绝（两列全空的差分是一墙零）；by-user 折叠同款（fd/conn 按逐拍求和的高水位——用户的同时足迹语义，与 RSS 一致）——CSV 直接带速率列（新旧列名 io_rbps/io_read_bps 都认），JSONL 信封的累计计数按身份差分成速率、行距精确），板上加 **IO PEAK / IO TOTAL** 两列（峰值瞬时吞吐与窗口累计字节；无读数显示 "-" 而非 0），`--count` 截行数（无 --top 时照常生效——曾被通用门误拦，v1.3.59 同类修复；配定宽板 `--sys` / `--schema` / 机器对比按名拒绝——没有可截的排名），`--csv`（原始数值）/ `--markdown` / `--json`（带窗口起止与拍数）同样支持。**用户上卷（`--agg FILE --by-user`）**：同一份录制按属主折行——列 USER / TICKS（该用户出现的拍数）/ CPU% AVG/PEAK（逐拍把该用户进程求和后的均值与峰值）/ CPU-TIME（全员积分之和）/ RSS AVG/PEAK（逐拍求和——读作"该用户同一时刻的驻留足迹"，不是各进程峰值的加总）+ 录制列五件 FD PEAK / THR PEAK / CONN PEAK / NET TOTAL（fd/conn/thr 为逐拍求和的高水位——与 RSS 同一"同时足迹"语义，net 按累计字节；缺列显示 `-`，排名缺列按名拒绝，与身份榜同规）——"这一小时哪个用户在吃机器"回看一屏答完。无目标独立操作；与目标 / `-i` / `--watch` / TUI 打开器（`--replay` / `--samples`）/ 图表写手（`--plot` / `--report-html`）/ 驻留模式（`--serve`）组合按名拒绝——分支顺序不再决定哪个旗标被无声吞掉。**哨兵回放（`--agg FILE --check --alert-*`）**：把哨兵阈值回放到录制数据上——多文件合并时跨会话的墙钟间隙（>2× 采样间距）把越线拆成两段各算各的（"跨越间隙的连续越界"是不该说的谎——前段开火、后段按自己的拍数重新武装）——机器哨兵逐拍走查 `_system` 行，输出每次越界窗口——`⚠ load — over 03:12:00 → 03:27:40 (92 ticks) · watchdog fires 03:12:40 — peak 5.8`：几点开始、实时看门狗会在第 5 拍（约 15s）响、峰值多少；不足 5 拍的尖峰也列出但标注 never fired（"当时开着看门狗也不会响"——事后分析不把尖峰谎报成告警）。**进程阈值同样可回放（`--alert-cpu` / `--alert-mem` / `--alert-io` / `--alert-leak` / `--alert-deviation`）**：逐身份走查进程行，同款越界窗口带身份标注——`⚠ process cpu · hog (pid 1234) — over … · watchdog fires … — peak 99.0%`（io 的录制速率对照 MB/s 阈值换算、mem 读 MB，与活体判定同一单位语义；`--csv` / `--markdown` 的 identity 列尾随，机器哨兵该列为空）。可回放的哨兵：机器八件 load / mem-pct / count / net / zombies / dstates / failed-units / mem-eta（`_system` 行字段；net 的字节速率对照 MB/s 阈值换算，mem-eta 取更低者更糟）+ 进程十一件 cpu / mem / io / leak / fd-leak / thr-leak / deviation / fds / threads / conns / net（进程行字段；leak 用活体同款算术——尾窗 ≤60 读、≥8 才判、涨幅过阈且 ≥70% 单调上行，健康震荡不误报，峰值即窗内最大涨幅；deviation 同款——尾窗 ≤40 读、≥12 才判、绝对地板 5%，越线 = 现值 ≥ 倍数 × 自身尾窗中位，安静守护进程突然变忙一板揪出，峰值即最狠倍数；**fds / threads / conns 读录制列**——threads 每份录制都带（进程表本就有），fd 只在 `--record-fds` 会话的录制里出现，conn 只在 `--record-conns` 会话的录制里出现（每拍一次全表 socket 扫描不便宜——`--watch 5 --record day.csv --record-conns` 采一晚，白天 `--agg day.csv --check --alert-conn 50` 复盘哪个服务在堆连接），net 只在 `--record-net` 会话的录制里出现（每拍一次 ss(8) 子进程扫描，Linux 专属——采一晚白天 `--agg day.csv --check --alert-net-per-proc 5` 复盘谁在偷偷外传），缺列武装时按名告知判不了；**泄漏三兄弟同算术**——leak（RSS）/ fd-leak（句柄数，需 `--record-fds` 录制）/ thr-leak（线程数，任意录制）各自走同一条尾窗判定（≤60 读、≥8 才判、涨幅过阈且 ≥70% 单调上行），fd/thread 峰值渲染 `+260` / `+26` 计数）；录制里没有列的哨兵（机器侧 disk / inodes / PSI / retrans / OOM / 温度 / GPU / 删除占用，进程侧 baseline / exe-changed / new-remote / container 三件）武装时按名告知判不了。**每用户三件套（可重复）**：`--alert-user-procs USER=N`（fork 爆炸/失控 CI runner 点名到属主）、`--alert-user-cpu USER=N`（进程 CPU% 之和——"谁吃满两颗核"，--top --by-user 的哨兵孪生）、`--alert-user-mem USER=N` MB（RSS 之和——与 --top --by-user 的同时足迹同一语义）——机器总数没爆、某用户翻倍的场景只有按人看才见；录制带 user 列，回放逐拍折属主计数/求和判同一阈值（`⚠ user procs · root — peak 3` / `⚠ user cpu · www — peak 250` / `⚠ user memory · www — peak 2500`），无属主归属或缺列的录制按名告知，不静默吞。越界发现退出码 1、干净 0（与 `--check` 同款巡检约定）；`--count` 截行——按拍数取最长的 N 段、时间序保持（吵闹的录制仍按故事读，只是只讲大头）；`--json` 出逐窗口结构（含 not_judgeable 清单与 identity），`--csv` / `--markdown` 同样支持。**录制自描述板（`--agg FILE --schema`）**：拿到一份录制先看它是什么再问它问题——来源与进程/机器样本数、窗口起止与采样间距、身份数、逐列读数计数（cpu / rss / io / fd / threads / conn / net，零计数标注 `(none)`），**REPLAYABLE HERE** 清单（按列在场推得的可回放哨兵全集）、**MISSING** 段点名缺列与采集旗标（`fds (fd counts (record with --record-fds))`）与无趋势的 mem-eta；`--since` 照常切窗；`--csv`（key,value）/ `--markdown` / `--json` 同样支持；单给按名拒绝、与其它 agg 板组合按名拒绝。**机器窗口画像（`--agg FILE --sys`）**：`_system` 行折成均值 / 峰值 / 积分一板——cpu% / mem% / load1 / procs 的均值与峰值，net 的均值 / 峰值 / **窗口搬运总量**（速率 × 采样间距积分，"这一小时搬了 22 GB"），僵尸 / D 态的水位峰值与出现拍数、失败单元峰值、mem-eta 最差读数（无趋势如实标注）——"这一小时这台机器的整体画像"一屏答完。**机器窗口对比（`--agg THIS.csv --compare LAST.csv --sys`）**：两周机器画像面对面——15 行固定画像序（cpu / mem / load / procs 的均值峰值、网络的均值峰值与窗口总量、僵尸 / D 态 / 失败单元水位、mem-eta 最差读数），列 BASE → THIS → Δ（带符号）——"这周机器比上周累多少"一板答完，不用两板对着看；缺读数的一侧显示 -、Δ 缺席（某窗没算过趋势很正常）；`--csv`（原始数值）/ `--markdown` / `--json` 同样支持，`--by-user` 在此无意义按名拒绝，`--since` 各切各窗。**录制对比（`--agg THIS.csv --compare LAST.csv`）**：两个窗口面对面——跨窗口 pid 无意义（重启即换号），折叠到程序名逐身份差分，列 STATUS（**NEW** / **GONE** 徽章，不用破折号暗示）+ TICKS + 三列 基线 → 本窗（CPU-TIME / RSS 峰值 / IO 总量），按 |Δ| 降序——"这周比上周谁变了"；消失的进程负 Δ 一样参与排名（谁停了和谁开了一样重要）。`--by-user` 换成按用户差分（root: 1.0m → 9.0m 一眼看懂），`--top cpu|mem|io` 选 |Δ| 的度量，`--count` 截行；`--json` 带 `ranked_by_delta_of`，`--csv` 出双侧平铺列。七块板（进程聚合 / 用户上卷 / 哨兵回放 / 自描述 / 机器画像 / 对比 / 机器对比）一次运行只出一块，两两组合按名拒绝（`--by-user` 是 compare 的形状修饰符、`--top` 是指标选择器，不占板位）。七板首行都带**导向行**（暗色样式，事件摘要板同款）——进程聚合 / 用户上卷：来源与样本数（`agg · rec.csv · 120 sample(s)`）；自描述：来源与双样本数（`recording schema · rec.csv · 120 process sample(s) · 40 machine sample(s)`）；哨兵回放：来源、走过拍数与越界数（`sentinel replay · rec.csv · 120 ticks · 2 excursion(s)`）；机器画像：来源、拍数与窗口起止；对比：两侧窗口、排名度量与折叠形状（`compare · this.csv vs last.csv · ranked by cpu-time`，按用户差分写 `compare by user · …`）；机器对比：`machine compare · this.csv vs last.csv`——多文件合并或 `--since` 切窗后"这块板到底覆盖什么"一眼即答

**线程趋势 + 泄漏嫌疑（详情页）**：fd 历史图的同款孪生盯内核线程数。线程数随整表采样（Linux `/proc/<pid>/stat` 的 nlwp、Windows ToolHelp 线程快照、macOS 一条 `ps -axo pid=,nlwp=` 扫描——三平台齐备），详情页显示 `Threads (N)` 历史图；窗口内增长 ≥16 个且 ≥70% 采样段单调上升时标黄色"疑似线程泄漏"——每次请求 spawn 线程却不回收的服务在这里现形。配套 **`--top threads`** 榜与 **`--alert-threads N`** 阈值告警、`thr>N` 数值过滤。

**详情页磁盘 I/O 历史图**：读/写速率两条块字符图（各标注窗口峰值速率），来自与 IO 列同一套跨平台累计字节差值（Linux `/proc/<pid>/io`、macOS `proc_pid_rusage`、Windows PowerShell `IO_COUNTERS`）。

**快照 diff（`--snap` / `--diff`）**：`witr-rs --snap before.json` 把整张进程表落成 JSON；之后 `witr-rs --diff before.json` 报告变化——**new**（新出现）、**gone**（消失）、**restarted**（同一程序身份换了新 pid 回来，与 TUI 崩溃重启检测同一套身份判定；含"重启后恰好复用原 pid"——同 pid 同身份但启动时间变了也识别为 restarted）、**changed**（同 pid 同身份但命令行变了）。pid 被无关进程复用时不再误报为 changed：旧进程报 gone（标注 pid taken over）、新进程报 new（标注 pid reused）。快照加 **`--sockets`** 还会记录当前 LISTEN 端口，`--diff` 据此报告 **listen-new / listen-gone**——"快照之后有新进程开始监听 ：8080"这类意外服务的第一道金丝雀（已有端口只是换属主不算变化）。有变化时退出码 1，无变化 0，适合脚本。不带路径的 `witr-rs --snap` 走**自动轮转**：快照存到配置目录旁的 `snapshots/`，默认保留 10 份（`--keep N` 可调）；`--diff last` 直接对比最近一份自动快照，`--diff 30m` 对比"半小时前"那一份——"这半小时机器上多了什么、少了什么"一条命令。`--diff` 配 `--json` 输出带版本信封的机器可读结果（`summary: {new, gone, restarted, changed, listen_new, listen_gone, total}` + `entries`，jq 直接取数）；TUI 里按 `D` 看同一份对比——最新自动快照 vs 实时表，着色分组行（listen 变化青/品红色），`j/k` 选中、`Enter` 跳进该进程详情页、`r` 重算。

**排行榜（`--top`）**：`witr-rs --top cpu -n 30` 不进 TUI，直接打印按 CPU / 内存 / fd 数 / 磁盘 I/O / 存活时长 / **磁盘 I/O 速率** / **GPU SM 占用**（`--top gpu`，装有 NVIDIA 驱动时）/ **内核线程数**（`--top threads`——线程泄漏榜，三平台随整表携带：Linux `/proc stat`、Windows 线程快照、macOS `ps nlwp`）/ **GPU 显存**（`--top gpu-mem`——`nvidia-smi` 已采的 VRAM 数据直接出榜）/ **ESTABLISHED 连接数**（`--top conn`——`--alert-conn` 的排行孪生，谁攥着最多的活动连接）/ **TCP 吞吐速率**（`--top net`——`--alert-net-per-proc` 的排行孪生，发+收字节/秒，两次 `ss(8)` 采样差分，谁在吃网卡一目了然）排名的前 N 个进程（`--top fd` 在 Linux 直读 `/proc/<pid>/fd`、macOS 用 libproc 原生全表扫描（每 pid 一次 `proc_pidinfo` 查询，无子进程）、Windows 用 PowerShell `Get-Process` 句柄数；`--top io` 与 `--top io-rate` 三平台可用——io-rate 按读+写 MB/s 排行，一次性模式隔 1 秒采两帧差分，`--watch` 下用持续采样历史；`--top age` 最老优先——pid 1 永远榜首，末列改显进程状态）。配 `--watch N` 常驻刷新：`--top cpu --watch 5` 每 5 秒重新采样、重排、重绘，Ctrl-C 退出。回答"现在最忙的是谁"不用开界面。榜单本身也吃表格输出：`--top cpu --csv` / `--top cpu --markdown` 把榜单直接交给脚本与文档（`--json` 本就支持；`--top` 与 `--report-html` 组合仍被拒绝）。**用户聚合（`--top … --by-user`）**：把任意一张榜按属主上卷——每个用户一行，该用户全部可测进程的指标求和（`--top age` 这类非可加指标取最老进程而非无意义的和），列 USER / 值 / PROCS / TOP PROC（最大贡献进程点名）——多租户机器上"哪个用户在吃这台机器"一屏答完；`--json` / `--csv` / `--markdown` 同样支持（csv 的 value 为原始数值——字节或字节每秒，排序交给消费者），`--remote` 舰队按 (主机, 用户) 聚合。榜单文本里的 RSS / SWAP 值按字节渲染（表内的 `mem_kb` KB 数进板前换算——此前整列虚小 1024 倍，机器可读格式的 `mem_kb` / `swap_kb` 字段单位不变）。

**按名聚合（`--by-name`）**：`witr-rs --by-name` 把整张进程表按 (名字, 用户) 折叠——列 NAME / USER / N（实例数）/ ΣCPU% / ΣRSS MB / ΣCPUTIME / AGE(OLDEST)，默认按 ΣRSS 降序。"几百个进程里那 34 个渲染进程加起来到底吃了多少"一屏答完。配 `--csv` / `--markdown` / `--json`（版本化信封：`group_count` + `groups`）交给脚本与文档；`--watch N` 常驻刷新。ΣCPU% 是平台给的生命周期均值之和（与表格列同口径），ΣCPUTIME 是累计 CPU 时间——更诚实的"它总共跑了多少"。

**表格输出（`--csv` / `--markdown`）**：进程表的机器可读形式——`--csv` 按 RFC-4180 转义（命令行里的逗号、引号、换行都安全），`--markdown` 直接贴 issue / 文档；两列都含 NAME 与完整命令行，脚本与报表一等公民。

**CSV 时间序列（`--watch` + `--record`）**：`witr-rs --watch 5 --record load.csv` 每 5 秒把整张进程表按进程追加进 CSV——timestamp / pid / user / name / cpu_pct / rss_mb / io 读写速率 / gpu_sm（平台没有的指标留空列），外加整机八列 `sys_load1` / `sys_mem_pct` / `sys_procs` / `sys_net_bps` / `sys_zombies` / `sys_dstates` / `sys_failed_units` / `sys_mem_eta_hours`（记录在一条 `pid=_system` 的汇总行上）与进程侧尾列 `fd_count` / `threads` / `conn_count`（线程数免费携带——进程表本就有；**fd 计数按需开启（`--record-fds`）**：每拍每进程一次目录扫描不便宜，武装后哨兵回放才能判 `--alert-fd`——`--watch 5 --record day.csv --record-fds` 采一晚，白天 `--agg day.csv --check --alert-fd 500` 复盘谁在漏句柄；**连接计数同款按需（`--record-conns`）**：每拍一次全表 socket 扫描，武装后回放判 `--alert-conn`；**TCP 速率同款（`--record-net`）**：每拍一次 ss(8) 子进程（Linux 专属），速率落 `net_bps` 列、回放判 `--alert-net-per-proc`——load、内存占用百分比、进程数、全网卡收发合计字节/秒，加上三条状态水位与内存耗尽预测小时数——预测由录制器自己的趋势窗口给出，显著性门槛信任后出现，哨兵喊的数被写下来供离线回放；失败单元计数仅 Linux 拉取；与进程行同文件同节奏）。收工后用 Excel / pandas / SQLite 回放负载走势，控制台输出不受影响；**Excel 转存过的文件也能直接读**——UTF-8 BOM 前缀与 CRLF 行尾（Windows 往返的两种痕迹）解析器照常吞下，末列不再因 \r 静默丢失。存成 `.jsonl` 后缀则切换为 **NDJSON 模式**：每个 tick 追加一行版本化 JSON 信封（`{schema_version, generated_at, process_count, processes}`），每进程额外带 ppid / state / age_secs，`jq '.processes[] | select(.rss_mb > 500)'` 直接取数；整机快照在同信封的 `system` 键（`load1` / `cpu_pct` / `mem_used_mb` / `mem_pct` / `proc_count` / `net_bps`，平台测不到时为 null）。**长跑卫生（`--record-max-mb MB`）**：`--record` 与 `--events-log` 的文件超过该大小时滚动为 `<文件>.1`（上一代 .1 丢弃）并重新开始——CSV 模式重转后自动补写表头，`--plot` / `--samples` 无需特殊处理；磁盘占用从此有上界（2×上限），watchdog 跑几个月不再写满盘。该键也可写进配置文件（`record_max_mb = 200`），三个录制选通旗标同样有配置键——`record_fds` / `record_conns` / `record_net`（true/false）：配置驱动的服务不用在单元命令行上挂旗标也能采 fd / 连接 / 速率列。

**时序图（`--plot`）**（`-` 读 stdin——`cat rec.csv | witr-rs --plot -`,输出名回退默认 witr-plot.html;`--plot-events -` 同款):：`witr-rs --plot load.csv` 把 `--record` 产出的样本文件（.csv / .jsonl 都认）画成自包含 HTML 时序图，写入 `load.csv.html` 后退出——内联 SVG 五张图（整机 cpu% / 内存% / 1 分钟负载 / 网络速率 MB/s / 进程数），零 JS 零外部资源，离线双击可看；**长录制自动抽稀**——按点数预算分桶保留桶内最值（毛刺不丢），月级录制也能秒开（输出体积有上界）。**进程热力图**：文件里有进程行时追加第六张——top-12 进程（按文件内 CPU 总量排序）× 时间的 cpu% 色块阵，暗→蓝→黄→红一套色标，burst 的发源进程一眼可见（机器曲线只喊"什么时候尖了"，热力图喊"是谁"）；**文件带 rss / fd / threads / conn / net 列时各再追加一张对应热力图**（峰值排名、按列峰值着色——`--record-fds` 采一晚，白天 `--plot day.csv` 直接看谁在漏句柄、谁在堆连接；resident MB 一张每份录制都有——`谁整夜占着最多内存` 一眼可见）。给**多个文件**则曲线叠加对比——`--plot before.jsonl after.jsonl` 发布前后各录一份，一图看清差异（输出 `witr-plot.html`）。"录制回来看看负载曲线"不用再开 Excel。

**事件时间线（`--plot-events`）**：`witr-rs --plot-events events.jsonl` 把 `--events-log` 的事件落盘画成自包含 HTML 甘特图，写入 `events.jsonl.html` 后退出——每个进程身份一条生命周期条（started→exited，日志结束时还活着的是绿色），重启死亡标橙、结束带红 tick，告警黄三角、恢复绿菱形，机器/容器事件落到顶部 system 泳道，贪婪子泳道让同名多实例（master + workers）不互相覆盖——"服务什么时候重启的、前后谁在跑、重启前后有没有告警"一张图；零 JS 零外部资源，离线双击可看。给多个文件则叠加到同一条时间轴（输出 `witr-events.html`）。

**Grafana 仪表盘导出（`--export-grafana FILE`）**：写出一份现成的 Grafana 仪表盘 JSON——16 块面板把 `/metrics` 的全部语汇铺成一屏：整机 cpu / 内存 / swap / load / 进程数、PSI 停顿、网卡吞吐与丢包、TCP 重传速率、容器 cpu / 内存 / 限流速率 / OOM 计数 / 磁盘、top CPU / top RSS 进程板（`topk(5, …)`）；PromQL 全部预填，导入 Grafana 选好数据源即用——建面板是导出之后剩下的唯一苦活，一条命令清零。

**Prometheus 告警规则导出（`--export-alert-rules FILE`）**：`--export-grafana` 的姊妹篇——面板管"看见"，规则管"喊人"。写出一份现成的告警规则 YAML（26 条，覆盖 `/metrics` 全部哨兵语汇：CPU / 负载 / 内存 / 可用内存下限 / swap / PSI 停顿 / TCP 重传 / 网卡丢包 / 磁盘 IO 饱和 / 温度 / GPU / GPU / 文件系统占用 / inode 耗尽 / 已删除占用 / 填满与耗尽预测 / 僵尸进程 / D 态堆积 / systemd 失败单元 / 宿主 OOM 击杀 / 进程数 + 容器限流 / 容器 OOM 击杀 / 容器 CPU / 容器内存逼近限额 + 进程重启信号），`expr` / `for` / `severity` / `annotations` 全部预填，扔进 `rule_files` 重载 Prometheus 即用（有 promtool 就先 `promtool check rules` 一把）；阈值取的是取整默认值，按部署自己调——Prometheus 侧的配置同样一条命令清零。

**一次性体检（`--check`）**：告警语汇不用常驻也能用——`witr-rs --check --alert-cpu 90 --alert-load 4 --alert-disk 90` 单次采样评估全部已武装阈值，逐行打印违规（`⚠ 进程名 (pid N) — CPU 95% above 90%`），有违规退出码 1、干净退出 0（`✔ all armed checks clean`）；速率类阈值采样两次、间隔 1s（`--top io-rate` 的老技巧），整机计数器同样两遍差分。`--json` 出机读版（违规列表 + schema_version，退出码照常）——cron + 邮件体检、发布前置检查、systemd `OnFailure` 挂钩都拿它当探针；趋势 / 基线类哨兵（`--alert-disk-eta`、`--alert-deviation`、`--alert-new-proc` 等）需要历史窗口，仍是 `--watch` 的领地。

**HTML 报告（`--report-html`）**：`witr-rs --report-html status.html` 生成自包含的单文件报告（零 JS 零依赖）：每进程 CPU / 内存占用条、Top CPU / Top 内存榜单、全进程九列明细表，HTML 转义齐全——贴工单、存档、发同事都行。

**树杀（`K`）**：操作栏新增 `K`——沿 ppid 做 BFS 收集选中进程的全部后代（含孙辈，父进程中途被收割也不漏），提示 `kill pid N + M descendant(s)? y 确认`，确认后对整棵树发 SIGTERM。杀 worker 池、清用户会话树不用再逐个查 pid。

**无头击杀（`--kill` / `--kill-tree`）**：`witr-rs runaway --kill` 按常规目标匹配找到进程直接发信号，不进界面——`--signal KILL`（`SIGKILL` 同义，默认 `TERM`）换信号，`--kill-tree` 沿 ppid BFS 先杀全部后代再杀匹配进程（与 TUI 的 `K` 同一套收集逻辑）。与 `-i`/`--watch`/`--follow` 互斥；无匹配退出码 2，有目标击杀失败退出码 1，脚本里可直接判断结果。逐行打印 `killed 名字 (pid N) [SIGKILL]`。**`--dry-run`** 只打印击杀计划（`would kill …`，含 `--kill-tree` 收集的后代，顺序与真实执行一致）不发任何信号、退出码照常——脚本里先看后杀。

**脚本原语（`--pids-only` / `--wait`）**：`witr-rs nginx --pids-only` 只打印空格分隔的匹配 pid（无匹配退出码 2）——`witr-rs nginx --pids-only | xargs kill` 一行完成击杀。`witr-rs --port 8080 --wait` 阻塞等目标出现（`--wait gone` 反过来等消失），每秒轮询一次，条件满足即打印结果并退出 0；**`--timeout N`** 给等待一个上界，超时退出码 124（GNU timeout 惯例），SIGINT 打断为 130——`--pid 1234 --wait gone --timeout 60` 就是"等部署脚本把旧进程退干净"的原语。

**进程备注（`N`）**：Processes 页选中行按 `N` 输入备注（Enter 保存、Esc 放弃、清空即删除），按身份持久化到配置文件 `notes` 键——进程重启换 pid 备注跟着程序走；表格行尾显示 ✎ 标记，详情页有 Note 一节。给"这个 python 到底是干嘛的"留下答案。

**帮助页（`?`）**：任意页面按 `?` 弹出当前标签页的完整键速查（全局键 + 每页专属键分组），`j/k` 滚动；Esc / q / Backspace / 再按 `?` 返回**打开时的页面**（从详情页打开就回详情页，不会落回列表）。全部按键不用背。

**JSON schema**：`--json` 输出升级为带版本信封 `{schema_version, generated_at, process_count, processes}`，下游解析可以校验版本再取数；`--tree --json` 把无目标列表变成**嵌套森林**（子进程挂在父进程的 `children` 下，与 `--tree` 文本同规则：孤儿与 ppid 环升级为根，pid 升序）；`--diff --json` 同款信封外加 `summary` 计数。

**跨重启跟踪（`--follow`）**：`witr-rs --pid 1234 --follow` 在目标死后继续追——进程表里重找同名同程序身份（name+exe+user），切到新 pid 继续溯源（隐含 `--watch`；身份连续 3 个刷新周期找不到才放弃）。多个同名实例并存时取最新启动的那个。

**`--watch [秒]`**：常驻观察模式——带目标时每 N 秒重跑一次溯源管线并重绘（默认 2 秒），不带目标时刷新进程表；配合 `--recent`/`--json` 等原有选项工作。**`--times N`** 给循环一个时长上界（CI/cron 友好）——`--watch 5 --times 12` 采满一分钟自动退出（退出码 0；被 SIGINT 打断则 130）。无目标 watch 的收尾**摘要**：Ctrl-C（unix）或 `--times` 退出时打印本次运行的"发生了什么"（活动计数 + 重启链，和 TUI 的 `S` 同一份数据；`--json` 时以 JSON 信封收尾，带 `ticks` / `interrupted` / `summary`）。无目标 watch 的三种形态：默认重绘整表；**`--quiet`** 跳过重绘只出告警/钩子行（无头 watchdog 跑几天不糊屏）；**`--watch --json`** 每个 tick 往 stdout 吐一行 JSON 信封（告警走 stderr，`| jq` 管道不被污染）。

**事件钩子（`--on-start` / `--on-exit`）**：watch/follow 目标时在出现/消失的边缘各执行一次命令——`--watch 2 --on-start 'say up'` 是 wait-for-deploy 脚本（首次 tick 已在跑也触发），`--follow --on-exit 'say gone'` 是离场哨兵。命令经 `sh -c` 执行，退出码不影响 watch 循环。

**命令审计（`--audit CMD`）**：`witr-rs --audit 'cargo build --release'` 包装运行一条命令，期间每 500ms 采样它的子进程树，命令退出后打印报告——墙钟时长、退出码、派生进程数与峰值存活数、子树峰值 CPU / 峰值 RSS、累计磁盘读写，外加完整进程树（每个成员按最后现身渲染）。两个有意的近似（都写在代码注释里）：中途退出的子进程贡献不丢（累计 I/O 与身份在最后现身时记档）；父进程先退导致 reparent 的子进程按上一帧成员关系追认一代（更深的 reparent 链仍可能溜走——构建树里很少见，因为链条总是根先死）。构建、部署、脚本"这次到底吃了多少资源、拉了多少进程"一条命令；进程退出码原样透传，可直接接 CI。配 **`--json`** 输出同源的版本化信封（`duration_secs` / `exit_code` / `killed_by_signal` / `spawned` / `peak_alive` / `peak_cpu_pct` / `peak_rss_bytes` / `io_read_bytes` / `io_write_bytes` + `tree`），CI 里 jq 直接取数。

**死目标提示**：溯源扑空时给下一步建议——`--pid 999999` 找不到时提示"`--follow` 可跨重启继续追"；名字拼错时按编辑距离给出最接近的三个候选（`witr-rs nginxx` → `closest: nginx, ...`），减少"目标写错白查一轮"。

**对端归因（TUI 详情页）**：进程的每条 ESTABLISHED 连接会反查对端套接字的属主，在详情页显示 `talking to: 进程名 (pid N) — k 条连接`；对端不在本机时显示远端地址。

**控制终端归因（tty）**：每个进程标注它的控制终端（`ttys004` / `pts/3`）；无控制终端的守护进程与 nohup 进程显示 **detached（`-`）**——"这个进程是谁的终端拉起来的，还是没人管的自走进程"一眼可辨。CLI 身份块（detached 时灰显 `detached (no controlling terminal)`）、`--export` 报告与 TUI 详情页都有这一行；`--json` 带可空的 `tty` 字段。同一身份块还有 **进程组与会话**（`pgid` / `sid`，Linux `/proc/<pid>/stat`、macOS `ps`）——判断信号该发给组长还是整组、进程属于哪个会话，不用再 `ps -o pgid -o sid`。

**cgroup 资源面板（Linux 详情页）**：Linux 上打开进程详情时，从 `/proc/<pid>/cgroup` 的 `0::` 行取 cgroup v2 路径，回读 `/sys/fs/cgroup` 下该组的 `memory.current` 与 `cpu.stat` 的 `usage_usec`——CLI 详情块、`--export` 与 TUI 详情页都显示 `cgroup <路径> · mem <用量> · cpu <累计秒>`。这是容器/服务的组级视图：RSS 只回答"这个进程吃了多少"，cgroup 回答"它所在的容器/服务整体吃了多少"。根 cgroup（整台机器）不显示。路径同时做**归属分类**：docker / containerd / podman / kubepods / lxc / colima 识别为容器（标注容器 id，k8s 场景再经 kubectl 反查所属 Pod——`kubernetes pod ns/name · container <id12>`），`*.service` / `*.socket` / `*.timer` 等 `.slice` 下的叶子识别为 systemd 单元（系统级或 `user@` 用户级）——Started by 归因从"进程的父进程是谁"上探到"它是被哪个服务单元/容器运行时拉起来的"。

**Ports 总览页（`o`，Ports 页）**：把逐 socket 的明细表切换成按 (端口, 属主进程) 聚合的总览——列 Port / Proto(s) / Process / PID / User / Addrs（该端口绑定的地址数，tcp+tcp6 合并显示为一行），默认按端口排序，`/` 搜索照常生效，`Enter` 直接跳到属主进程的详情页。表格下方是**监听历史环**（暗色行）：Ports 页打开期间的 LISTEN 边缘——`▲ new` 新监听、`▼ gone` 消失的监听（带时刻与"曾属主"）——"五分钟前谁占过 :8080"答案就在下面；首轮扫描静默建基线（打开页面时就已在监听的不算事件，与 `--alert-port` 金丝雀同一规则），环内最近 30 条，选中光标永不落在历史行上。"这台机器上谁在对外服务"一屏可见。

**退出即取证（crash forensics）**：进程退出事件发生的瞬间自动后台抓取它最后的日志行（macOS 统一日志按进程名 / Linux journald 按 `_PID=`，最多 25 行，缓存最近 50 个），Events 页选中 exited/restarted 事件按 `l` **立即**显示"最后的话"——不用再和日志轮转赛跑，crash 现场定格在退出那一刻。

**桌面通知（`--notify` / `!`）**：TUI 里目标进程重启即弹系统通知；同名进程本会话内重启 ≥2 次后，其普通退出也通知（crash loop 提示）。macOS 走 `osascript`、Linux 走 `notify-send`、Windows 走 PowerShell 原生 WinRT toast（无需额外模块），后台线程发送不卡采样；`--notify` 预开启，TUI 内 `!` 随时开关（页脚有指示）。

**暂停采样（`P`）**：一键冻结 TUI 采样——不刷新、不产生事件、不发通知，页脚显示 `⏸ paused`；再按恢复。看清单、拷贝现场时数据不再从眼前流走。

**会话摘要（`--since` / `S`）**：`witr-rs --replay ev.jsonl --since 1h` 不进界面——直接打印这段录制时间"发生了什么"：出现 / 退出 / 重启计数，加上重启链（哪个程序重启了几次），管道里也能用。TUI 里按 `S` 打开同样的摘要页：活动计数、重启链，外加两张榜——**CPU 尖峰榜**（窗口内瞬时占用峰值最高的进程）与**内存爬升榜**（RSS 增长最快的进程）；`--since` 预设窗口（30、30s、5m、2h、1d，默认整个会话），`r` 重算。回答"刚这半小时机器上忙的是什么"。

**阈值告警（`--alert-cpu` / `--alert-mem` / `--alert-fd` / `--alert-io` / `--alert-conn` / `--alert-threads`）**：`witr-rs --alert-cpu 90 --alert-mem 2048`——进程连续 5 个采样（约 15 秒）超过阈值时：弹桌面通知、Events 页记一条 alert、进程表红色行高亮。每次越界只报一次，占用回落即记一条 **恢复事件**（`✔ recovered: 名字 (pid) — detail`，kind=recovered）——告警的完整生命周期（触发→恢复）在 Events 页、`--events-log` 与无头 watch 的 stdout 里都有留痕，回落后自动重新武装。TUI 里 `M` 一键全局静音：告警判定照常运行但不再触发副作用，被静音的条目以 kind=silenced 进事件环（"这段时间为什么没响"有账可查）。`--alert-fd 4096` 盯打开文件数（Linux 直读 `/proc`，macOS 每周期单次 `lsof` 扫全表——只在告警开启时才扫）；`--alert-io 100` 盯磁盘 I/O 速率（读+写 MB/s，Linux `/proc/<pid>/io` 差分）；`--alert-conn 200` 盯每进程 ESTABLISHED 连接数；`--alert-threads 400` 盯内核线程数（Linux `/proc stat` 与 Windows 线程快照随整表携带——线程只增不减的服务现形）；`--alert-net-per-proc 5` 盯每进程 TCP 吞吐（发+收 MB/s，`ss(8)` 差分——数据偷偷外传、服务打满出口，点名到 pid；Linux 且 PATH 上有 ss 时可用）；`--alert-deviation 10` 盯**自基线偏离**——瞬时 CPU 连续 5 采样超过自身近 2 分钟中位数的 X 倍且不低于 5% 绝对下限即告警："一直安静的任务突然持续繁忙"不需要预先写阈值，基线随进程自适应（约 36s 历史后武装；中位数不会被突发自己拖走，除非半个窗口都翻过去）。机器级哨兵与安全哨兵：机器级阈值二十五条（load / 内存百分比 / 可回收下限 / swap / 进程数 / 磁盘空间 / inode / 磁盘填满与内存耗尽倒计时 / 磁盘 busy / 温度 / GPU 显存 / 网卡吞吐与丢包 / TCP 重传 / PSI / OOM / 僵尸 / D 态 / 失败单元 / 已删除占用 / 服务内存·CPU·磁盘·连接四件套）加**新监听哨兵**（边缘触发）与**安全哨兵**（exe 换身 / 新外联，进程级）：**`--alert-load N`**（1 分钟 load average 连续 5 采样超 N）、**`--alert-mem-pct PCT`**（整机内存占用百分比连续 5 采样超 PCT）、**`--alert-count N`**（可见进程数连续 5 采样超 N——fork 炸弹、失控任务生成器把进程表撑爆的哨兵）、**`--alert-disk PCT`**（任一本地磁盘已用百分比连续 5 采样超 PCT——写满之前喊一嗓子，详情点名最满的挂载点；df 扫描只在告警开启时付出）、**`--alert-net MB/S`**（全部非回环网卡收发合计速率连续 5 采样超 MB/S——流量打满出口、进程偷偷外传数据的哨兵；网卡计数器只在告警开启或系统资源页打开时扫描）**`--alert-psi PCT`**（Linux PSI 压力——cpu/memory/io 任一资源的 "full" 全停顿百分比连续 5 采样超 PCT 即告警，详情点名资源与读数；机器卡到连调度都排不上队时sysload/loadavg 还没反应，PSI 已经在喊）、**`--alert-mem-avail-mb MB`**（可回收内存（MemAvailable）连续 5 采样低于该绝对下限（MB）——OOM 前的最后一道哨兵；百分比阈值在大内存机器上失真，"还剩多少 MB" 不会）、**`--alert-swap-pct PCT`**（swap 已用百分比连续 5 采样超 PCT——内存压力外溢到磁盘的哨兵）、**`--alert-retrans SEG/S`**（TCP 重传段速率连续 5 采样超该值——"网络变慢"的头号元凶，load 和 PSI 都看不见它；计数器来自 `/proc/net/snmp` 差分）、**`--alert-oom N`**（宿主机内核 OOM killer 的击杀计数哨兵——`/proc/vmstat` 的 `oom_kill`，各 cgroup 的击杀合并计入；滑动窗口内新增 ≥N 次即触发，一次击杀就值得喊、N 填 1，触发约滞后一个窗口、窗口排空后报恢复——容器级 oom_kills 早有监视，裸机/宿主上的击杀此前完全不可见；触发详情在能读内核日志时点名遇难者——`journalctl -k` 的 "Killed process N (name)" 行，日志不可读时保持纯计数；舰队模式明确不点名，遇难者死在远端主机的日志里，本地 fetch 够不着）与 **`--alert-nic-drop PKT/S`**（全部非回环网卡的丢包/错误合计速率连续 5 采样超该值——吞吐量看着正常但包根本没送达的哨兵；`/proc/net/dev` 计数器差分）与 **`--alert-disk-eta HOURS`**（磁盘填满倒计时——按每个挂载点最近 1 小时的可用空间趋势外推（最小二乘斜率，趋势需统计显著、噪声不配预测），预计填满时间短于该小时数即触发；百分比阈值只会喊"已经 90%"，趋势哨兵喊的是"按当前速率 4 小时后满"，至少要约 10 分钟采样才开始外推）与 **`--alert-mem-eta HOURS`**（内存耗尽倒计时——按 MemAvailable 最近 1 小时趋势外推（同一套最小二乘 + 显著性机器），预计耗尽短于该小时数即触发；floor 哨兵（`--alert-mem-avail-mb`）喊"已经只剩 200MB"，趋势哨兵喊"按当前速率 10 分钟后见底"——OOM 前兆比地板更早；平台停报读数即清趋势，与卸载挂载点同一规则）与 **`--alert-disk-busy PCT`**（磁盘饱和哨兵——任一块物理盘在刷新间隔内带 IO 在飞的时间占比（iostat %util 的孪生——Linux `/proc/diskstats` 差分、Windows PowerShell 性能计数器直读熟值，NVMe 并行度可超 100 已钳回）连续 5 采样超 PCT 即触发，详情点名最忙的设备——空间哨兵管"快满了"、每进程 io-rate 管"谁在写"、`witr_container_device_io_bytes_total` 管"哪个容器在打它"，这块管"哪块盘是瓶颈"）与 **`--alert-temp C`**（温度哨兵——最热的可读 hwmon 传感器连续 5 采样超该摄氏度即触发，详情点名传感器；机房没有 IPMI 告警或不想配时一个旗标顶上）与 **`--alert-zombies N`**（僵尸进程计数哨兵——defunct（state Z）进程数连续 5 采样超 N 即触发——尸体堆积说明有人停止收割子进程（init 未接管、父进程卡死或已失控）；`--zombies` 列名单，这个管总量水位）与 **`--alert-dstate N`**（不可中断等待哨兵——卡在 uninterruptible sleep（Linux state D / macOS state U——等 IO 等到调度都排不进）的进程数连续 5 采样超 N 即触发——存储或 NFS 挂起时 CPU 看着空闲、load 却顶天，进程成排 D 态就是现场；`--alert-disk-busy` 管"哪块盘是瓶颈"，这个管"有多少人被它卡住"）与 **`--alert-failed-units N`**（systemd 失败单元哨兵——处于 failed 状态的单元数连续 5 采样超 N 即触发，详情点名单元（`systemctl --failed` 的清单）——失败的单元会一直挂着直到有人 reset-failed，静默的机器也值得扫一眼；舰队形态走快照——远端 serve 每轮刷新把自己的失败单元清单塞进机器快照，逐主机点名（旧版 serve 无该字段按空清单判干净））与 **`--alert-service-mem MB`**（服务内存哨兵——任一 systemd 服务的 cgroup 内存（`memory.current`）连续 5 采样超过该 MB 数即触发，详情按占用点名单元；进程阈值盯单个进程，服务级把一个单元的整棵进程树算在一起，泄漏的服务没有单进程越线也能现形。Linux systemd 独有（服务 cgroup 不可读的平台不武装）；`--check` 同样可判；舰队形态走快照——远端 serve 把自己的服务 cgroup 读数按占用塞进机器快照，`--remote --watch` / `--check` 逐主机点名（旧版 serve 无该字段按空清单判干净）。姊妹哨兵 **`--alert-service-cpu PCT`**：任一服务的 cgroup CPU 占用（`cpu.stat usage_usec` 相邻拍差分成百分比，100% = 一个核）连续 5 采样超线即触发，详情按占用点名单元——内存哨兵盯吃多少，这个盯烧多快，多核机器上一个失控服务能一路吃满全部核。`--check` 用隔 1 秒双采样差分判定（速率阈值的既有约定）；`/metrics` 的 `witr_service_cpu_time_seconds_total` counter 直接 `rate() × 100` 即同款读数（规则 `WitrServiceCpuHigh` 与 Grafana 面板 `--export-alert-rules` / `--export-grafana` 一并带走）；再一位姊妹 **`--alert-service-io MB/S`**：任一服务的 cgroup 磁盘吞吐（`io.stat` 差分，读 + 写 MB/s）连续 5 采样超线即触发，详情按吞吐点名单元——**disk-busy 喊\"vda 87% busy\"，这个接着答\"是哪个服务在打盘\"**（实测 crond.service 0.3MB/s——journald 的账一目了然）。`--check` 同样隔 1 秒双采样差分；`/metrics` 加 `witr_service_io_bytes_total{unit,direction}` counter（`rate()` 即每服务读写吞吐；规则 `WitrServiceIoHigh` 与磁盘面板一并带走）；**每设备归因**：`witr_service_device_io_bytes_total{unit,device,direction}`（io.stat 的 major:minor 对照 /proc/diskstats 解析成内核设备名；Service JSON 行同步携带 `io_by_device` 字段）——磁盘归因四层齐：`--top io` 点名进程、服务行点名单元、这条点名"哪个服务打哪块盘"、容器序列管容器层；TUI Services 页加 **IO 列**（每单元读写速率，武装该哨兵时差分顺路点亮，零隐藏成本），本轮再加 **Conns 列**——每单元的非 LISTEN 连接数（v0.92 矩阵的界面形态），Services 页可见时每拍一次 socket 扫描 + cgroup 走查（看着它才付费），零连接自动隐藏（零死宽度）——Services 页一屏四维：内存 / CPU-time / IO / 连接数；第四位姊妹 **`--alert-service-conns N`**：任一 systemd 服务的非 LISTEN 连接数连续 5 采样超线即触发，详情按连接数点名单元——连接池失控、服务突然像扫描器、爬虫占满出口，服务级先报名字。连接数是水位而非差分（读数即判定）；舰队形态随 "peer speaks" 第七幕走快照（远端 serve 把每单元连接数塞进机器快照，`--remote --watch` 逐主机判水位、`--check --remote` 读当前抓取直接判）；本地双形态：TUI Services 页复用 CONNS 列的扫描（v0.95 付费规则），`--check` 单次读数即判（水位哨兵无需双采样）。`/metrics` 的 `witr_service_connections{unit}` gauge（v0.92）就是同款读数——内置哨兵与 Prometheus 规则同语汇；舰队形态随 "peer speaks" 第六幕补齐：远端 serve 把自己的 `usage_usec` 与 `io.stat` 累计读数按单元塞进机器快照，`--remote --watch` 逐主机跨拍差分（NIC counter 同款模式——累计走快照、差分在观测端）、`--check --remote` 复用既有的双抓取差分（第一遍播种、第二遍判）——cpu/磁盘两个服务速率哨兵在舰队里全形态可用（旧版 serve 无字段按空清单判干净）；`/metrics` 带 `witr_service_memory_bytes{unit}` gauge 与 `witr_service_cpu_time_seconds_total{unit}` counter（Prometheus 侧规则/面板用 `--export-alert-rules` / `--export-grafana` 一并带走））与 **`--alert-inodes PCT`**（inode 耗尽哨兵——任一挂载点的 inode 使用占比连续 5 采样超线即触发，详情点名挂载点——海量小文件写满 inode 表而 df 看着才 60% 的经典事故，空间哨兵对它视而不见；df -i 随挂载点扫描一并支付）与 **`--alert-leak MB`**（内存泄漏哨兵——任一进程 RSS 近 10 分钟增长超该 MB 数且 ≥70% 采样段单调上升、连续 5 判定成立即触发，详情点名进程与增长量；deviation 抓"突然繁忙"，这个抓"慢慢吃光"；详情页泄漏疑点同一套判定）与 **`--alert-fd-leak N`**（fd 泄漏哨兵——打开 fd 数同款判定，socket-per-request 不关闭的服务现形；armed 时每拍付一次全表 fd 扫描，`--alert-fd` 的先例）与 **`--alert-thr-leak N`**（线程泄漏哨兵——线程数同款判定，spawning-per-request 不回收的服务现形；线程数随表携带零额外扫描）——三兄弟共用一套"5 采样 + 闩锁"机器，按 (类别, pid) 键控互不干扰。与 **`--alert-gpu-mem-pct PCT`**（GPU 显存哨兵——任一 GPU 显存占自身容量比例连续 5 采样超线即触发，详情点名 GPU 与占比——设备侧 OOM（CUDA 分配失败）在宿主机内存还宽裕时就先爆；nvidia-smi 缺席时无声；舰队形态走快照——远端 serve 每轮塞进自己的 GPU 读数，逐主机判定）与 **`--alert-deleted-gb GB`**（已删除占用哨兵——被攥着的已删除文件总量连续 5 采样超线即触发，详情点名最大的持有者；日志轮转失败的累积信号，df 已经在疼而 du 找不到凶手；Linux；舰队形态同样走快照——总量与最大持有者逐主机点名）与 **`--alert-exe-changed`**（二进制替换哨兵——同一 exe 路径的 sha256 变化即触发，详情点名路径与新旧哈希前缀：挖矿木马替换二进制、后门覆盖合法服务的第一现场；首见路径静默建基线，之后每拍只 stat，mtime 未变零成本）与 **`--alert-new-remote`**（新外联哨兵——进程首次连出新远程地址即触发：数据外传与 C2 回连的第一现场；首轮静默建基线，回环不计，每 pid 基线上限 512 诚实封顶；armed 每拍付一次 ss 扫描）——同一套"连续 5 采样 + 只报一次"机制，TUI 与 `--watch` 同效，Events 页记 `(system)` 条目，`--alert-repeat` / `--alert-exec` 照常生效。配合 **`--alert-exec`** 可在每次告警触发时执行自定义命令（告警上下文经 `WITR_ALERT_PID` / `WITR_ALERT_NAME` / `WITR_ALERT_DETAIL` 环境变量传入），或用 **`--alert-webhook URL`** 把每次触发 POST 成 JSON（`{schema_version, kind:"alert", at_unix, pid, name, detail}`）到任意 http:// 接收端——后台线程发送、3 秒超时，不卡采样也不阻塞 watch 循环（https 需要前置反代或 gateway；明确给定时才发，零默认流量）。告警不只活在 TUI：**`--alert-*` 配 `--watch` 就是无头 watchdog**——`witr-rs --watch 5 --alert-cpu 90` 每个 tick 检查阈值，触发即打印 `⚠ alert: 进程名 (pid N) — 详情` 行（与 TUI 同一套"连续 5 采样 + 只报一次"机制，`--alert-exec` / `--alert-webhook` 照常生效），没有界面也能盯机；再配 `--events-log` 则告警与 started/exited/restarted 一样逐条 JSONL 落盘（`--replay` 可回放）。这些阈值都可以写进**配置文件**（`alert_cpu = 90` / `alert_webhook = "http://..."`，键名与旗标一一对应）——watchdog 部署成 systemd 服务时阈值集中在 config.toml，命令行只留 `--watch`。

**端口金丝雀（`--alert-port`）+ 重复提醒（`--alert-repeat`）**：`--alert-port 9090` 盯 LISTEN 端口的**边缘**——有人开始监听 :9090 时告警 `listener appeared on :9090 (属主)`（首次观察只武装：启动时已在监听的端口是现状不是事件，与 `--on-start`/`--on-exit` 同一套边缘语义）；前缀 `!` 反转成掉线哨兵，`--alert-port '!8080'` 在监听者消失时报 `listener gone from :8080 (was 属主)`。可重复使用同时盯多个端口。**`--alert-repeat 60`** 让持续越界的告警每 60 秒重发一次（首次触发或回落后重新武装时重置计时；不设则维持每次越界只报一次）——watchdog 场景"不处理就一直响"。TUI 与 `--watch` 同效，告警照常走 `--alert-exec` 与 `--events-log`。

**告警静默窗口（`--alert-silence`）**：`--alert-silence backup=30m db=1h`——名字包含 backup 的进程在会话前 30 分钟内、名字包含 db 的在 1 小时内不再触发告警（**维护窗口**：夜里跑备份/批处理时不被已知负载吵醒）；不带 `=DUR` 则整个会话静默；`!NAME` 反选（只静默名字**不含** NAME 的进程，"只盯着这几个"的反向名单）。可一次给多个，TUI 与 `--watch` 同效；被静默的进程阈值照常判定，只是触发被替换成 kind=silenced 的事件（`--events-log` 照记，审计"静默期间发生了什么"有据可查），`--alert-exec` / `--alert-webhook` / 桌面通知一概不发出。也可写进配置文件（`alert_silence = ["backup=30m", "db"]`）。

**首见进程告警（`--alert-new-proc`）**：`--alert-new-proc xmrig miner`——会话内第一次出现名字包含任一模式的进程就告警（**挖矿/后门哨兵**：正常机器上不该见到的新面孔）。`!NAME` 前缀切换成**白名单模式**——`--alert-new-proc '!nginx' '!cron'` 只对名字不含任何白名单模式的进程告警（"我的机器上只该跑这些"）；两种形态不能混用。每个名字每次会话只报一次（内置 HashSet 记账），TUI 与 `--watch` 同效，照常走 `--alert-exec` / `--alert-webhook` / `--events-log`。也可写进配置文件（`alert_new_proc = ["xmrig", "!nginx"]`）。

**服务安装器（`--install-service`）**：`witr-rs --watch 5 --alert-cpu 90 --install-service` 把**当前这组参数原样固化**成系统服务并注册——Linux 写 systemd 用户单元（`~/.config/systemd/user/witr-rs.service` 并 `enable --now`）、macOS 写 launchd plist（`~/Library/LaunchAgents/` 并 `launchctl load`）、Windows 生成 schtasks XML 并提示注册命令。交互里先用 `--watch` 验证过阈值，验证完一条命令变成开机自启的 watchdog（目标、全部 `--alert-*`——含泄漏三兄弟/状态水位/服务四件/容器系/边缘观察，静默/首见名单、`--events-log`、`--record` 与三个录制选通旗标 `--record-fds` / `--record-conns` / `--record-net` 都进服务定义；源码级守卫测试保证 Cli 上每个告警/录制字段都出现在固化清单里，承诺不再漂移）。给自定义路径（`--install-service /tmp/w.service`）则只写文件并提示手动注册——不留系统级副作用；默认路径才自动注册。**systemd 单元自带 `WatchdogSec`**（采样间隔 × 3，60s 起步）：服务进程每个采样 tick 向 sd_notify 发 WATCHDOG=1 心跳——witr-rs 自己挂死（IO 卡死、死锁）时 systemd 杀掉重启，看门狗本身不再是不受监督的单点；`READY=1` 在启动时发出。非 systemd 平台（launchd / schtasks）保持各自的 KeepAlive 机制。

**短命进程捕获（brief）**：阈值告警的采样间隔内"生灭"的进程（端口扫描、fork 炸弹的第一波、crontab 每分钟的任务），按 3 秒采样永远抓不到——TUI 与无目标 `--watch` 会自动起一个 **250ms 高频轮询器**（Linux readdir `/proc`、macOS `proc_listallpids` 原生调用，均无子进程；Windows 无等价廉价扫描则跳过），捕捉存活 ≤5 秒就消失的进程，记 kind=brief 事件（名字在首次发现时解析——死后就问不到了，解析不出则记 `pid N`），`>> brief: sleep (pid 7965) — spawned and exited within ~1292ms` 一行 stdout，`--events-log` 照常落盘，Events 页可见。

**时光回放（`<` / `>`）**：TUI 在后台持续保留最近 30 帧进程表快照——Processes 页按 `<` 逐帧回看历史（进程表回到那一刻：谁当时在、CPU 当时多少；标签栏亮黄色 REPLAY 徽章），`>` 逐帧前进，走到头自动回到实时。回放期间告警机制暂停（回放帧不产生告警/通知），但环形缓冲**照常录制**——看完历史 `>` 走回实时，什么都没漏。"十分钟前机器还是正常的，到底哪一步开始变的"——不用快照不用录像，`<` 按住往回翻。

**远程模式（`--remote URL`，可重复）**：`witr-rs --remote http://10.0.0.7:9100` 不看本机——从远端 `witr-rs --serve` 端点拉 `/api/ps`（`--tree` 时同样拉平表、本地重建森林），用与本地完全相同的渲染器输出表格 / `--json` / `--csv` / `--markdown`；配 `--watch N` 周期重拉（清屏重绘，`--times N` 上界）。**`--remote` 可重复**——一次看一排机器：每台一个分隔段落（`----- [host] -----`），连不上的主机报一行 ⚠ 不拖垮其余（全部不可达才退出码 5；fleet watch 里拉取错误只在**变化时**打印一次，不刷屏）；多机 `--json` 出舰队信封（`host_count` + `hosts[]`，每台 `host` / `process_count` / `processes`，失败主机记 `error`）。跳板机上只装 witr-rs 一个二进制、SSH 只通几条隧道，"看隔壁几台机器的进程表"不用 Prometheus 也不用网页——远端各一台 `--serve`，本机随时 `--remote`。零新增依赖（std::net 手写 HTTP GET，仅 http://，TLS 走前置反代）。

**舰队哨兵（`--remote` × `--watch` × `--alert-*`）**：告警语汇的最后一站——跨机器。`/api/ps` 信封带上**机器快照**（`system` 键：load / cpu / 内存 / swap / PSI / retrans / oom 计数 / 进程数与僵尸计数 + NIC 累计计数 + 挂载点扫描（含 inode）+ 每盘 IO（busy% / IOPS / 队列深度）+ 远端自己的 systemd 失败单元清单 + GPU 全套读数 + 被攥着的已删除文件（总量与最大持有者）——整机哨兵要判的全部字段），`--remote ... --watch 5 --alert-load 4 --alert-psi 20` 每个 tick 拉全 fleet 后**逐主机**判定机器级哨兵（每主机独立 streak/闩锁/disk-eta 趋势窗口），告警点名主机：`⚠ [host2] system — load average 5.20 above 4`；`--events-log` 条目多带 `host` 字段（本地事件没有该字段，回放兼容），`--alert-exec` / `--alert-webhook` 照常触发（detail 带 `[host]` 前缀）。旧版 `--serve` 没有快照键的主机自动解除哨兵（表格照常渲染）。`--check --remote a,b,c --alert-load 4` 是舰队一次性体检（每台两次拉取隔 1s 出速率，违规逐行点名主机，任一违规退出码 1）——cron 舰队巡检一条命令。进程级阈值要探测本机（fd/conn/io），舰队模式明确拒绝而不是半工作；**`--top` 也有舰队形态**——`--remote http://TOKEN@a:9100,http://TOKEN@b:9100 --top cpu` 把各主机的进程表合并成一张跨机器榜单（HOST 列点名归属，同值并列按主机再按 pid 排稳），随表携带的指标（cpu / mem / age / threads / swap / gpu / gpu-mem / io——GPU 列在服务端有 NVIDIA 驱动时随表携带；io 是服务端 enrich 的累计读写，表内直排）开箱即用；**`--top io-rate` 舰队形态**：两次抓取隔 1 秒差分出每 pid 读写速率（`--watch` 跨拍差分），与本地同款技巧，`--count` / `--watch N` / `--times` / `--json` / `--csv` / `--markdown` 全部照常（机器可读格式打印同一张榜的行：json 保持版本化信封、每行带 host，csv/markdown 与本地孪生同形；host 标签剥去 scheme 与令牌，只有主机名：端口）——`--watch 5` 就是全机房实时热榜；需要本机探测的指标（fd / conn / net）明确报错并点名可用集合，不再静默吞旗标打印整表。多主机的 `--csv` / `--json` 行内也带 host 列/字段（分区横幅从来只对人可读，脚本要的是列）。**`--sys` 同样有舰队形态**——机器快照本就随 `/api/ps` 信封走，`--remote a,b,c --sys` 把每台机器的整机仪表盘一次拉齐（`--watch 5` 即全机房驾驶舱），状态水位从抓到的进程表统计；快照随带每 NIC 累计计数，网卡区按两次抓取差分出速率（`--watch` 跨拍差分、一次性隔 1 秒双抓，与本地同款技巧）；失败单元行也逐主机点亮、GPU 行随快照读数出现、已删除占用行同样随快照逐主机显示（远端 serve 把自己的清单、GPU 读数与被攥着的已删除文件塞进快照）、**服务四读数行**随快照出现（`services crond.service 24.9M · 9d 21h · 841.4G · 4c, …`——每单元 mem / 累计 CPU-time / 累计 IO / 连接数，按内存排序点名前五；连接数为 0 不加缀——逐单元零死宽度；本机实时扫、舰队从快照 join，与 Services 页四维同源）；`--json` 出 `hosts` 数组（每项带 `host` 键，本机 `--sys --json` 的平铺字段形状不变），`--csv` / `--markdown` 逐主机分节。

**安全基线（`--baseline-save` / `--baseline` / `--alert-baseline`）**：安全线的续作——把"常态"存下来，偏离即信号。`--baseline-save base.json` 保存进程身份集（name|exe|user 三元，pid 无关、跨重启可比）+ 监听端口集（配 `--sockets`）+ 服务单元名；`--baseline base.json` 对照体检：新出现的进程身份、消失的身份、新/消失的监听端口、新服务与失败的服务逐行点名——**不在基线里的东西，默认按入侵者处理**。任何漂移退出码 1（巡检探针），`--json` 出机读版；旧 `--snap` 文件可直接当基线读（服务集为空）。`--watch 5 --alert-baseline base.json` 是常态守护：新身份与新端口即喊（每身份/端口一次，消失不报——退出事件另有其账）。TUI 同款：`-i`/交互会话载入同一基线文件,每拍判定,Events 页收到新身份点名。

**哨兵状态持久化（`--state-file FILE`）**：months-long watchdog 的真实痛点——重启即失忆：内存耗尽预测要重新积累十分钟、exe 替换基线要重新哈希全表、OOM 计数锚点丢失导致重启后的第一次差分出假尖峰。`--state-file state.json` 每拍**原子写**（临时文件 + rename，崩溃中途留下的只有上一拍状态）eta 趋势窗口、exe 基线与 OOM 锚点，启动时读回——重启即续跑，不再重新积累。**pid 键控的状态刻意不持久**（泄漏闩锁、外联基线）——pid 跨重启无意义，安全哨兵从零重新武装是诚实行为。恢复时打一行恢复摘要；文件不可读则从零开始并说明；写入失败自动禁用（不再重复报错）。

**systemd timers 巡检（`--timers`）**：每个计时器的下次/上次触发、剩余与已过时长、激活的服务——"该跑没跑"的可见性,从未触发的计时器黄色标出 `never fired`。纯文本形态支持 `--watch N` 刷新(`--times` 有界,与 `--sys --watch` 同款);机器可读格式保持一次性(消费者自管节奏)。`--json` / `--csv` / `--markdown` 同源输出。

**计时器失拍哨兵（`--alert-timers-stale FACTOR`）**：OnUnitActiveSec 型计时器的上次触发距今超过 FACTOR 个周期即触发，详情点名最严重的计时器与其超出倍数（"每分钟采集的计时器 3 小时没跑 = 16 倍失拍"一目了然）；**从未触发**的计时器（LAST = n/a）视为无限失拍一并触发——无需解析日历；OnCalendar 型但已触发过的计时器 systemd 读不出周期，如实跳过。

**环境自检（`--doctor`）**：逐项探测每个可选能力并回答三件事——可用吗、为什么不可用、哪些旗标因此沉默。检查项：root 权限、systemd（存在性与运行状态分开探测——`is-system-running` 在 degraded 开机上恰好失败，这台机器教出来的）、journalctl 可读性、ss、cgroup v2、nvidia-smi、容器运行时（docker/podman/nerdctl 逐个试）、kubectl、git。✔/✗ 逐行打标，缺失项附 "silent:" 行点名因此静默的旗标（"GPU 列为什么是空的"一条命令见分晓）。信息性命令退出码恒 0；`--json` 出机读版。

**舰队基线（`--remote × --alert-baseline`）**：安全线的舰队形态——基线文件随 `--watch` 逐拍对照**每台对端的进程身份集**（`/api/ps` 的进程表自带 name/exe/user,与本地同一套身份三元）,某台跑出基线之外的新身份即点名主机:`⚠ [h2] new process identity: xmrig (pid 99 …)`。每身份每主机一次;消失不报(退出事件另有其账);监听端口与服务的基线对比仅本机形态(`/api/ports` 与服务清单不在舰队拉取里)。发现新身份退出码 1(一次性形态),`--watch` 哨兵照常。

**舰队离群检测（`--outliers [Z]`）**：舰队与它自己比较——对每台 `--remote` 主机的各指标（load / cpu / 内存 / swap / 磁盘占用 / 磁盘忙 / 已删除占用 / GPU 显存）计算相对**舰队中位数**的稳健 z-score（Iglewicz–Hoaglin：中位数与 MAD——经典 σ 会被离群自身撑大，五台机器的舰队里什么都不会显得异常；MAD 不会）。|z| ≥ 阈值（默认 3.5）的主机按偏离程度降序点名，附数值、舰队中位数与 z；抓取失败的对端跳过并列出；上报主机不足 3 台的指标静默跳过。发现离群退出码 1——整个机房的巡检探针；`--json` 出版本化信封。这是与其他所有舰队面**不同的问题**：不问"每台机器怎么样"，问"**哪台不对劲**"。

**配置热重载（SIGHUP）**：`kill -HUP $(pidof witr-rs)` 无需重启即重读配置——TUI 立即重折算全部旋钮（采样间隔、排序、告警阈值、静默/首见名单、通知开关；**关注列表与告警状态保留**——调整阈值不丢已触发的告警闩锁），无头 `--watch` 同效（下一个 tick 生效）。语义与启动一致：命令行旗标始终压过配置文件，重载只动文件里改的值。改 config.toml 不用再杀进程。

**端口总览（`--ports`）**：不进界面，直接打印当前全部 LISTEN 端口——列 端口 / 协议 / 属主（同端口多属主逗号并列，共享端口的两个进程一眼可见），按端口排序。TUI Ports 总览页（`o`）的 CLI 孪生：`--json` 出版本化信封（`listener_count` + `listeners`），`--csv` 出 port,proto,owners 三列——"这台机器上现在谁在对外服务"一条命令答完。配 **`--watch N`** 常驻刷新（清屏重绘，Ctrl-C 退出，`--times N` 给时长上界；机器可读格式保持一次性输出——轮询的消费方自己控制节奏）。

**连接总览（`--conns`）**：不进界面，直接打印全机 LISTEN 之外的网络连接——列 PROTO / LOCAL / PEER / STATE / OWNER（ESTABLISHED / TIME_WAIT / … 全状态），属主进程同表解析；对端也在本机（回环互连）时 OWNER 单元追加 `↔ 对端进程`——"这条连接两头各是谁"一眼可见，`--ports` 的镜像面。`--json` 出版本化信封（`connection_count` + `connections`，回环归因独占 `peer_pid` / `peer_owner` 字段），`--csv` / `--markdown` 出机器可读表，配 **`--watch N`** 常驻刷新（机器可读格式保持一次性输出）。加 **`--by-peer`** 切换成**对端聚合**视图：按 (协议, 远端地址, 远端端口) 折叠——列 PEER / CONNS / STATES / OWNERS / LOCAL PORTS，按连接数降序——"这台机器到底在和谁说话、哪条链路最忙"一屏答完（数据库连接池、爬虫目标、被谁连着的端口都藏不住；`--json` / `--csv` / `--markdown` 同样支持）。

**文件锁总览（`--locks`）**：不进界面，直接打印全系统文件锁——列 PID / OWNER / MODE / TYPE / PATH（按 pid 再按路径排序，属主灰显）。TUI Locks 页的 CLI 孪生：`--json` 出版本化信封（`lock_count` + `locks`），`--csv` / `--markdown` 同样支持。数据源与 Locks 页同一套（Linux `/proc/locks`、macOS `lsof` 锁标志）——"谁攥着这个文件不放"脚本里也能问。

**服务单元报告（`-u UNIT` / `--unit`，三平台）**：Linux 报 systemd 单元，macOS 报 launchd 标签（崩溃的标签按 failed 报，Status 即退出码），Windows 报 SCM 服务（Stopped 且 ExitCode≠0 按 failed 报，ExitCode 是 SCM 的死亡记录）——`witr-rs -u nginx.service` 一条命令回答"这个单元现在什么状态、为什么挂过"——状态行（Load / Active / Sub 三段）、描述、主 pid（附 trace 提示）、重启计数（≥3 标注 "crash loop?"）、开机自启与否、**上次退出的码/信号**（失败单元欠你的"死因"），`--logs N` 附 journal 尾巴（`journalctl -u` 的单元切片，`--grep` 过滤）；`--json` 出版本化信封。退出码走巡检探针惯例：failed 为 1、干净为 0、单元不存在（或没有 systemd 可问）为 2——`witr-rs -u nginx.service || alert` 直接进巡检。systemd 单元名因发行版而异（ssh vs sshd），不存在即报 not-found 而不是猜。与 `--alert-failed-units` 哨兵成对：哨兵喊名字，`-u` 回答为什么。TUI 的 Services 页同款闭环：Enter 选中单元——健康且有主进程的照旧直跳进程详情页，**失败单元（或无主进程的单元）打开单元报告页**：报告块（状态 / 重启 / 退出码）叠在 journal 尾巴上方，`l` 照常接 journalctl -f 实时跟随、`r` 重抓。

**僵尸进程速查（`--zombies`）**：`witr-rs --zombies` 列出全表 `<defunct>` 僵尸——列 PID / NAME / PARENT（父进程名，已退出则 `(gone)`）/ AGE（最老优先）——僵尸本身不耗资源，但成片的僵尸是父进程没 `wait()` 的信号。`--json` 出版本化信封（`zombie_count` + `zombies`），`--csv` / `--markdown` 同样支持；**发现僵尸时退出码 1**，无僵尸 0——`witr-rs --zombies || alert` 直接当巡检探针。

**已删除速查（`--deleted`）**：`witr-rs --deleted` 列出已删除但仍被进程攥着的文件——尺寸降序 + 总计可回收量（"重启持有者立刻回收 X GB"）——"df 满、du 不满"的经典谜题一条命令解：日志轮转失败、未卸载数据库临时文件都躲在这。`--json` 出版本化信封（`deleted_count` + `reclaimable_mb` + `deleted`），`--csv` / `--markdown` 同样支持；发现即退出码 1，干净 0。与 `--alert-deleted-gb` 哨兵成对。

**D 态速查（`--dstate`）**：`witr-rs --dstate` 列出卡在 uninterruptible wait（Linux state D / macOS state U——同一种等待的两种拼法）的进程——列 PID / USER / NAME / ST / AGE（最老优先）——存储或 NFS 挂起时 CPU 看着空闲、load 却顶天，成排 D 态就是现场；`--alert-dstate` 盯水位，这个列名单。`--json` 出版本化信封（`dstate_count` + `dstates`），`--csv` / `--markdown` 同样支持；**发现即退出码 1**，干净 0——`witr-rs --dstate || alert` 同样是巡检探针。

**服务单元总览（`--services`）**：不进界面，直接列出服务管理器当前的单元——列 MANAGER / NAME / STATE / PID / MEM / CPU-TIME / DESCRIPTION（Linux systemd / macOS launchd / Windows SCM），运行中的（有主 pid）排前面。MEM 与 CPU-TIME 是单元 cgroup 的 `memory.current` 与 `cpu.stat` usage_usec（Linux systemd 独有，其余平台为 "-"）——「哪个单元在吃这台机器」不用翻进程表：`--services --csv | sort -t, -k5 -rn` 直接按内存排。TUI Services 页（6）的 CLI 孪生：`--json` 出版本化信封（`service_count` + `services`），`--csv` / `--markdown` 同样支持——"这台机器上跑着哪些服务、活没活着"一条命令。**TUI 舰队 Services 视图（`--remote … -i`）**：`-i` 与 `--remote` 同给时，TUI 接管（不再落无头 remote 模式）——Services 页渲染各 peer 的合并单元表：HOST 列（多主机）、CONNS 列（快照连接数）、运行中的排前面，后台线程拉取（网络慢不卡界面），与 fleet `--services` 同一折叠语义进界面；其余标签页仍显示本机数据（舰队进程表是另一码事）。**基线管道对**:`--baseline-save -` 写 stdout、`--baseline -` 读 stdin——`witr-rs --baseline-save - --sockets > base.json` 存、`witr-rs --baseline - < base.json` 比,与快照对(`--snap -` / `--diff -`)同款。**`--snap -` / `--diff -` 管道对**:快照 JSON 直写 stdout、旧快照从 stdin 读——`witr-rs --snap - > base.json` 存、`witr-rs --diff - < base.json` 比,跨机即 `ssh src … | ssh dst …`,全程不落盘。**stdin 单源规则**:`-` 同时给两个读取端(--agg - --compare -)按名拒绝——两个读取端会争抢同一流,第一个读干、第二个出空板。

**`--since` 双形态**:时长(`1h`/`30m`——相对现在切窗)或 **`@<unix-seconds>` 绝对戳**("自事故以来"直接给戳,如 `--events-digest logs/*.jsonl --since @1735689600`)——错误时按名提示两种写法。**`--baseline -` 读 stdin**:基线 JSON 管道直入(`ssh host "cat base.json" | witr-rs --baseline -`——远端基线本地比对,不落盘);单一文件旗标族(--agg/--compare/--samples/--baseline)与多文件族(--events-digest/--replay/--plot/--plot-events)同一 `-` 规则。

**glob 工具内展开达全部输入旗标**:`--agg` / `--compare` / `--samples` / `--baseline` / `--plot` / `--plot-events` 与 `--events-digest` 同一规则——字面路径照读,`*`/`?` 模式在二进制内展开(Windows cmd 不代劳);单一文件旗标遇多匹配按名报错让用户收窄模式,多文件旗标全收。`--replay --follow` 保持单一字面文件——轮转命名不编码新旧,glob 展开不出新追加落点,按名报错而非后续莫名 NotFound。**`--agg` 多文件合并**:连续 `--watch` 会话的多份录制聚合为一块板——glob 一发收齐(`--agg "recs/week-*.csv"`;`-` 读 stdin),同身份样本跨文件叠加(采样数/积分跨窗累计,峰值取全局);`--compare` 的两侧各自也能是 glob。**`--replay` 多文件合并时间线**(`--follow` 需单一字面文件——轮转命名不编码新旧,glob 展开不出新追加落点,按名报错而不是后续莫名 NotFound):glob 展开多份 events-log 后按时间戳交错合并(环形缓冲要 newest-first,合并文件按戳排序)——轮转切开的会话日志读作一条完整时间线,`--since` 摘要与 TUI 回放同源;`-` 读 stdin(`cat ev.jsonl | witr-rs --replay - --since 1h`)。

**`/` 过滤达四维**：名称 / 管理器 / 状态 / 描述 / pid 之外，HOST 列（舰队用户按 peer 过滤："edge-1 上有什么"）与 CONNS 数值（"连接数带 240 的单元"）同在搜索面。；**`f` 翻转 failed-only 过滤**（CLI `--services --failed` 的界面孪生——本地行与舰队行的 state 都带各自主机的读数，同一个词过滤两者；页脚同步标注）。**排序键对齐四维**：Services 页排序键扩为 `n/m/s/p/e/c`——`e` 按内存、`c` 按连接数（数值列默认降序，"哪个单元握最多连接"界内排名，不必退到 csv）。**Enter 边界诚实**：舰队行按 Enter 不探本机管理器（那会答错机器的问题或凭空 not-found）——报告页直接指路：单元在哪台主机、在主机上跑 witr-rs 或用 `--remote <host> --services` 无头板。

**舰队形态（`--remote … --services`）**：各 peer 的 `/api/services` 表合并成一张跨机器服务榜——多主机时 HOST 列点名归属（单主机远端与本地同形），运行中的排前面；**CONNS 列**随快照的每单元连接数点亮（"peer speaks" 第七幕的读数，无人认领/无数据为 "-"，csv/markdown 同步），每 peer 一次快照抓取同时喂 `--failed` 与连接数；`--failed` 对照各主机快照里的失败清单逐主机过滤（旧版 serve 无该字段按空清单判干净），`--watch N` 刷新文本板（机器可读格式保持一次性），任一主机连不上报 ⚠ 不拖垮其余，全倒退出码 5。

**漂移看门狗（`--diff-auto`）**：`witr-rs --watch 30 --diff-auto 30`——常驻观察时每 N 秒在内存里自动拍一帧快照并与上一帧对比，有变化才打印 `== drift · N new / M gone / K restarted / J changed ==` 加着色变化行。`--alert-port` 盯指定端口的边缘，`--diff-auto` 盯全表的漂移——"这半小时机器上多了什么"不用人去跑 `--diff`，watchdog 自己会喊。需要 `--watch`；配 **`--json`** 时每次漂移检查输出一个带版本信封的 drift 帧（`summary: {new, gone, restarted, changed, listen_new, listen_gone, total}` + `entries`，与 `--diff --json` 同构——`| jq '.summary'` 直接盯计数），无变化的检查不产生输出。快照不落盘，纯内存对比，零磁盘写入。

**Prometheus 端点（`--serve`）**：与一次性写手（`--agg` / `--plot` / `--export-grafana` / `--export-alert-rules` / `--config-template`）组合按名拒绝——驻留与写完即退不再互相无声吞并`witr-rs --serve :9100` 起一个 `/metrics` 抓取端点（Prometheus 文本格式，零新增依赖）——没有后台采样线程，**每次抓取现场采样进程表**，抓取频率即采样频率。**`--serve-token TOKEN`** 给全部端点上 Bearer 认证：请求须带 `Authorization: Bearer TOKEN` 否则 401（Prometheus 的 `authorization` 凭据配置直接对接；指标里带进程名，绑非回环地址前先把门）——`--remote` 拉取端用 URL userinfo 对接：`--remote http://TOKEN@host:9100` 即以 Bearer 认证拉取。导出整机 `witr_process_count` / `witr_rss_total_mb`，以及**整机资源 gauge**（`witr_machine_cpu_percent`——刷新间差分的真实瞬时占用、`witr_machine_mem_used_bytes` / `witr_machine_mem_total_bytes`、`witr_machine_mem_available_bytes`、`witr_machine_swap_used/total_bytes`、`witr_machine_load1`、**每块物理盘的 IO gauge**（`witr_machine_disk_busy_percent{device}`——iostat %util 的孪生、`witr_machine_disk_io_in_flight{device}`——队列深度、`witr_machine_disk_iops{device,direction}`——刷新间差分即读数）与**最热传感器温度**（`witr_machine_temp_celsius{sensor}`，平台有可读传感器时）、**僵尸水位**（`witr_machine_zombie_count`）与 **D 态水位**（`witr_machine_dstate_count`）与 **systemd 失败单元**（`witr_machine_failed_units`，有 systemd 才有——每抓取一趟 systemctl 扫描）、**宿主 OOM 击杀 counter**（`witr_machine_oom_kills_total`——容器级 counter 之外的裸机层）与**文件系统占用**（`witr_machine_fs_used_percent{mount}` / `witr_machine_fs_total_bytes{mount}`——空间哨兵的原始输入、`witr_machine_fs_inode_used_percent{mount}`——inode 哨兵的原始输入，每抓取一趟双 df 扫描）与 **GPU 全套**（`witr_machine_gpu_utilization_percent{gpu,name}` / `witr_machine_gpu_memory_used_bytes` / `witr_machine_gpu_memory_total_bytes` / `witr_machine_gpu_temp_celsius`——整卡利用率/显存/温度，nvidia-smi 缺席时缺席）与 **已删除占用**（`witr_machine_deleted_reclaimable_bytes`——被攥着的已删除文件总量，每抓取一趟 /proc fd 走查）与**趋势预测**（`witr_machine_disk_eta_hours{mount}` / `witr_machine_mem_eta_hours`——磁盘填满 / 内存耗尽的预测小时数，`--alert-disk-eta` / `--alert-mem-eta` 的同款最小二乘 + 显著性机器在 serve 进程内跨抓取滚动累积；显著性门槛信任之前系列缺席，约 10 分钟抓取后出现））——内置哨兵盯的数 Prometheus 规则也能盯与**每网卡流量 counter**（`witr_machine_net_rx_bytes_total{nic}` / `witr_machine_net_tx_bytes_total{nic}`——PromQL `rate()` 即每网卡吞吐，回环网卡除外），外加 **PSI 压力**（`witr_machine_psi_stall_percent{resource,kind}`——cpu/mem/io 的 some/full 十秒窗停顿占比，Linux）、每网卡丢包 counter（`witr_machine_nic_drop_total{nic,direction}`）与 top-20 CPU 与 top-20 RSS 并集的每进程 gauge（`witr_process_cpu_percent` / `witr_process_rss_bytes` / `witr_process_open_fds`，标签带 pid / name / user，基数有界）；每进程还带 **累计磁盘 I/O counter**（`witr_process_io_read_bytes_total` / `witr_process_io_write_bytes_total`——PromQL 里 `rate()` 即每进程读写吞吐）与 **`witr_process_start_time_seconds`**（启动时刻的 unix 时间戳 gauge——序列值跳回"现在"就是 Prometheus 的标准重启信号，`changes()` 直接告警）；端口侧新增 **`witr_port_listeners{proto,port,owner}`**——每个监听 (协议, 端口) 一条序列，owner 标签带 "name (pid N)" 属主列表，意外监听一目了然。`/metrics` 之外还有七个 JSON 端点：**`/api/ps`**（整张进程表，与 `--json` 相同的版本化信封，含 enrich 后的 user / 启动时间等字段）、**`/api/ports`**（LISTEN 端口表，与 `--ports --json` 同一份信封）、**`/api/conns`**（非 LISTEN 连接表，与 `--conns --json` 同一份信封，含回环对端归因）、**`/api/tree`**（嵌套进程森林，`--tree --json` 的 HTTP 形态）、**`/api/services`**（服务单元表，与 `--services --json` 同一份信封）、**`/api/containers`**（容器表：runtime/id/name/image/state/状态/cpu/mem/限流/OOM/磁盘 I/O——与 `/metrics` 容器序列同一份后台快照）、**`/api/top?metric=cpu|mem|fd|age|io|io-rate|threads|conn|net&n=N`**（进程榜的 HTTP 形态，`--top` 同款排行；`value` 单位随 metric——百分比 / 字节 / 个数 / 秒，io 系与 net 为字节与字节每秒，threads/conn 为个数，非法 metric 返回 400）——`curl -s localhost:9100/api/ports | jq` 直接取数。还有第七个非 JSON 端点 **`/api/events`**（**Server-Sent Events** 实时事件流）：首次访问自动武装一个 5 秒差分采样器，把 started/exited/restarted 边缘以 `data: {...}` 帧持续推给订阅者（与 TUI 事件环 / `--events-log` 同一份 TuiEvent JSON），15 秒无事件发 `: ping` 保活——`curl -N localhost:9100/api/events` 就是这台机器的实时事件直播；纯 `/metrics` 部署不付采样成本（采样器懒启动）。端点自监控三件套：`witr_scrapes_total`（已服务抓取数）、`witr_scrape_duration_seconds`（上次抓取耗时）、`witr_scrape_timestamp_unix`。机器上跑着容器时，`/metrics` 还会导出**每容器指标**（`witr_container_cpu_percent` / `witr_container_mem_used_bytes` / `witr_container_mem_total_bytes`，标签 runtime/id/name/image/state——容器的 cpu/mem 在 Prometheus 里与进程同屏；`witr_container_info` 序列另带 **`service` 标签**（单元归属，无归属时为空串——PromQL 按 id join 即得"哪个服务的容器吃多少"；cpu/mem gauge 保持精简标签不动，序列身份不换）；采样走 30 秒后台缓存，抓取不阻塞在运行时 CLI 上）。裸端口默认绑 `127.0.0.1`（指标里带进程名，别广播出去），`[HOST]:PORT` 可显式指定；配 Prometheus 的 `scrape_interval` 就是采样间隔。机器上跑着容器时 `/metrics` 的容器序列完整到 cgroup 压力：`witr_container_throttled_seconds_total`（CFS 限流累计——`rate()` 即限流速率）、`witr_container_oom_kills_total`（内核 OOM 杀计数）、`witr_container_io_read/write_bytes_total`（容器磁盘读写，与 THR%/OOM 同一轮 cgroup 读取）、`witr_container_device_io_bytes_total{device,direction}`（**每设备归因**——io.stat 的 major:minor 对照 /proc/diskstats 解析成内核设备名，「哪个容器在打哪块盘」直接 rate()），Prometheus 侧与进程/主机指标同屏。浏览器直接打开 `/` 还有一张**零 JS 仪表盘**（`meta refresh` 每 5 秒自刷新：cpu / 内存 / load / 进程数 gauge 磁贴、温度与 PSI（平台报告时）、top CPU / top 内存两张表、**哨兵水位磁贴**（僵尸 / D 态 / 失败单元——非零才出现，零死宽度）、**每盘 IO 表**（busy% / 队列深度 / IOPS，最忙的盘在前、超 80% 标红）、**容器表**（名称/状态/CPU/内存/限额/OOM 计数）、监听端口表——internet 通配监听标红；每次访问现场采样，与 `/metrics` 同源同套，零外部资源零脚本）。

**双语帮助（`--en`）**：帮助文本默认中文——`--help`、`--man` 生成的 man 页、`--completions` 生成的补全脚本全部随语言走，`--en` 切回英文。语言在参数解析前预扫描 `--en` 决定（每条帮助串都在构建 Command 时定稿）；clap 自身的 "Usage:"/"Options:" 脚手架与解析错误保持英文（clap 没有 i18n 钩子可挂）。

**man 页（`--man`）**：`witr-rs --man [FILE]` 生成完整 man 页（roff 格式，clap_mangen 渲染）——无参数打印到 stdout（`witr-rs --man | gzip > /usr/local/share/man/man1/witr-rs.1.gz` 即装），给 FILE 则写入（目录不存在自动创建）。

**配置文件**：`~/.config/witr-rs/config.toml`（macOS 在 `~/Library/Application Support/witr-rs/`，Windows 在 `%APPDATA%\witr-rs\`）——`refresh_secs`（采样间隔）/ `sort`（默认排序）/ `notify` / `paused` / `watch`（关注列表）/ `notes`（进程备注）六个 TUI 键，加上与旗标一一对应的全部 **`alert_*` 键**（`alert_cpu` / `alert_mem` / `alert_fd` / `alert_io` / `alert_conn` / `alert_load` / `alert_mem_pct` / `alert_count` / `alert_disk` / `alert_net` / `alert_psi` / `alert_repeat` 数值型，`alert_exec` / `alert_webhook` 字符串型，`alert_silence` / `alert_new_proc` 字符串数组）与 `serve_token`（`--serve` 的 Bearer 令牌）——watchdog 部署成服务时阈值集中在文件里，命令行只留 `--watch`。相当于 CLI 参数的默认值：文件先行，命令行始终覆盖；运行中 `kill -HUP` 即热重载（见上）。坏行跳过并给出警告，没有文件一切照旧。

**关注列表（`w`）**：Processes 页选中行按 `w` 加 ★ 并置顶（保持所选排序），按 `w` 取消。关注项按 身份（名字 + exe 基名 + 用户）持久化到配置文件的 `watch` 键，不含 pid——进程重启换 pid 后 ★ 跟着程序走。树形视图下不置顶（避免拆散父子），搜索过滤照常生效。

**系统资源页（`y`）**：整机仪表盘——CPU 占用历史图（固定 0–100 刻度，标注当前值与窗口峰值）、内存历史图（绝对刻度 + 峰值标注）、load average（1/5/15 分钟）、swap 用量、每核占用网格（≥90% 红色高亮）、**磁盘挂载点**（设备盘逐个用量条，≥90% 红色；inode 占比 ≥80% 时单元格内追加 `inodes NN%`——海量小文件写满 inode 表的先兆；仅本地盘，网络挂载不显示）、**网卡速率**（每网卡 ↓收 ↑发 MB/s 实时速率 + 总计 sparkline 与峰值，按速率降序列前 8；网卡计数器页面打开时开始采样，两次扫描差分出速率——Linux `/proc/net/dev`、macOS `netstat -ib`、Windows `Get-NetAdapterStatistics`）、**温度**（Linux 从 hwmon 读最热的传感器，≥80°C 红、≥65°C 黄）与 **PSI 压力**（Linux `/proc/pressure/*` 每资源的 some/full 停顿百分比，最差 full ≥10% 红——资源全停顿即"机器卡死"前兆）。另有**哨兵水位**：僵尸 / D 态计数非零时一行黄色（`watch  N zombies · N stuck in D`）、systemd 单元失败时一行红色点名（`failed  unit…`，前三个 + 省略号；非零才出现，systemctl 扫描随页面打开每采样一次）。Linux 直接读 `/proc`（微秒级，每周期采样，打开页面时历史已就绪）；macOS 走 Mach `host_processor_info` + `vm_stat`，Windows 走单次 PowerShell CIM 查询（这两个平台仅页面打开时采样；磁盘区三平台都是页面打开时扫一次 df/CIM）。回答"这台机器整体忙不忙、内存还剩多少、哪个盘快满了、流量跑在哪个网卡上"。CLI 孪生 **`--sys`**：同款整机数字不进 TUI 直接打印（cpu / 内存 / swap / load / 进程数 / 最满磁盘 / 每盘 IO / 网卡速率 / 温度 / PSI，平台测不到的区自动缺席；`--watch N` 常驻刷新，`--json` / `--csv` / `--markdown` 一次性同源输出）。被攥着的**已删除文件**与磁盘单元格的 **inode 占比**（≥80% 现身）也在场；哨兵盯的**状态水位**同样在场——进程数行在僵尸 / D 态非零时追加 `· N zombies · N stuck in D`（黄色），systemd 单元失败时整行点名（红色，前三个 + 省略号）——哨兵响之前先看见苗头，机器安静时零死宽度、一行不加。

## TUI 按键

支持 vim 式浏览（与原版 witr 对齐）：

| 键 | 作用 |
|---|---|
| `j` `k` / `↑` `↓` | 移动选中行 |
| `g` `G` | 跳到第一行 / 最后一行 |
| `f` `b` `空格` / PgUp PgDn | 翻页 |
| `h` `l` / `←` `→` | 切换标签页 |
| `1`–`6` / Tab | 直接跳页 / 切换焦点（表格 ↔ 详情） |
| `/` | 搜索：Processes 页按 PID/用户名/进程名，或**比较表达式**（`cpu>50`、`mem>1g`、`fd>100`、`age<30m`、`io>10m`、`thr>200`——支持 `> < >= <= =`，mem/io/带 k·m·g 后缀的字节数，age 用 s·m·h·d）；Ports 页按端口号/PID/进程名/地址/协议/状态；Events 页按 事件类型/PID/进程名/详情（各页过滤器独立，Enter 应用，Esc 清除；不匹配表达式时退化为普通子串搜索） |
| `Enter` | Processes 页：打开全屏进程详情页；Ports 页：端口详情页（该端口全部连接 + 归属进程）；Containers 页：容器详情页；Locks 页：跳到持锁进程的详情页；Events 页：跳到事件对应进程的详情页 |
| `p` `n` `u` `c` `m` `i` `t` | Processes 页按 PID / 名称 / 用户 / CPU / 内存 / 磁盘 I/O 速率 / 启动时间排序，重复按切换升降序（`i` 按每秒读+写字节排序，需相隔一秒的两次采样） |
| `p` `t` `n` `s` | Ports 页按 端口 / 协议 / 地址 / 状态 排序 |
| `i` `n` `r` `g` `s` `p` | Containers 页按 ID / 名称 / 运行时 / 镜像 / 状态 / compose 项目 排序 |
| `p` `n` `t` `m` `f` | Locks 页按 PID / 进程 / 类型 / 模式 / 路径 排序 |
| `n` `m` `s` `p` `e` `c` | Services 页按 名称 / 管理器 / 状态 / 主 pid / 内存 / 连接数 排序(数值列降序优先) |
| `f` | Services 页翻转 failed-only 过滤(舰队行同样生效) |
| `t` `e` `p` `n` | Events 页按 时间 / 事件 / PID / 进程 排序（时间默认最新在前，重复按切换升降序） |
| `T` | Processes 页：树形视图 ↔ 平铺表格（子进程嵌在父进程下；搜索时显示平铺） |
| `F` | Logs 页：切换实时日志流（容器 `logs -f` / journald `journalctl -f` / macOS `log stream`，按来源自动选择命令） |
| `a` | Ports 页：切换 仅监听 ↔ 全部状态；Locks 页：切换 锁 ↔ 全部打开文件；Processes 页：打开操作栏（`k` kill / `K` 树杀 / `t` term / `p` 暂停 / `r` 恢复 / `n` renice） |
| `w` | Processes 页：关注选中进程（★ 置顶、写入配置文件跨会话保留，按身份匹配、重启换 pid 不丢）；再按取消 |
| `N` | Processes 页：为选中进程写备注（Enter 保存 / Esc 放弃 / 清空删除；按身份持久化，行尾 ✎ 标记，重启换 pid 不丢） |
| `o` | Ports 页：逐 socket 明细 ↔ 按 (端口, 属主) 聚合的总览（`Enter` 跳属主进程详情） |
| `l` | 详情页 / Events 页：拉取该进程最近的日志（容器日志 / journalctl / macOS 统一日志），全屏 Logs 页滚动查看；Events 页已退出的进程优先显示退出瞬间自动捕获的最后日志 |
| `S` | 打开会话摘要页（活动计数 / 重启链 / CPU 尖峰榜 / 内存爬升榜，窗口由 `--since` 预设），`r` 重算，`Esc` 返回 |
| `y` | 打开系统资源页：整机 CPU/内存历史图表、load、swap、每核占用网格；`r` 立即采样，`Esc` 返回 |
| `D` | 打开快照 diff 页：最新自动快照 vs 实时进程表（new/gone/restarted/changed/listen 着色行 + 计数），`j/k` 选中、`Enter` 跳进该进程详情页、`r` 重算、`Esc` 返回 | |
| `P` | 暂停 / 恢复采样（全局冻结，页脚 `⏸ paused` 指示；Events 页 pid 降序改按 `p` 两次） |
| `M` | 全局静音开关：告警判定照常跑、不再触发通知/钩子/告警行，被静音的条目以 silenced 进事件环（页脚有指示） |
| `<` `>` | Processes 页：逐帧回看 / 前进最近 30 帧进程表快照（标签栏 REPLAY 徽章；走到底自动回实时，回放中告警暂停、录制照常） |
| `!` | 桌面通知开关（`--notify` 预开启，页脚有指示） |
| `z` | 缩放：聚焦面板临时占满整行（tmux 风格） |
| `x` | 杀掉选中进程（y/n 确认） |
| `?` | 键速查 overlay：全局键 + 当前标签页专属键分组，`j/k` 滚动，Esc/q/Backspace 返回打开时的页面 |
| `r` | 立即刷新 |
| 详情页内 | `j/k` 滚动、`d/u` 半页、`g/G` 顶部/底部、`b/f` 翻页、`Tab` 切换面板、`a` 操作栏、`l` 最近日志、`/` 搜索环境变量、`z` 缩放、`c` 复制当前面板、`Esc/q` 返回 |
| 鼠标 | 滚轮滚动列表 / 详情面板；点击标签页切换、点击行选中、点击面板聚焦；双击行打开详情 |
| `q` / `Esc` | 退出 |

选中进程的详情在光标停止移动 500ms 后自动刷新（防抖，按住 j 快速滚动不会连发查询），与原版 `selectionDebounce` 一致。

**端口详情页**：在 Ports 页选中某个端口按 `Enter`，可以看到该端口当前的全部 socket——LISTEN 监听项加上**正在发生的请求**（每条 ESTABLISHED 连接的对端地址、状态、归属 PID/进程，端口详情打开瞬间的快照），下方 Owner 面板显示监听进程的完整溯源（归因 + 祖先链 + 告警）。`Tab` 在 Connections / Owner 两个面板间切换焦点，`j/k/d/u/g/G/b-f` 滚动，`Esc` 返回列表。

**进程详情页**：左侧溯源面板（身份信息、Started by 归因、Ancestry Tree、Open Files、风险评分、告警），右侧环境变量面板；`c` 键把当前面板纯文本复制到剪贴板。

**风险评分**：每个进程聚合 0–10 分风险信号——临时目录下的二进制、运行中二进制被删除、`curl | sh` 类管道下载、LD_PRELOAD/DYLD 注入、对公网地址的 ESTABLISHED 连接。CLI 输出 `risk N/10: 信号列表`，TUI 详情页同样显示。

**崩溃重启检测**（TUI）：同一进程身份换新 pid 即记一次重启，`Rst` 列显示总次数，5 分钟内 ≥2 次时详情页黄色告警——crash loop 一眼可见（事件明细见 Events 页）。重启事件还会**对比前后两个生命的命令行与环境变量**：argv 变了在重启详情里标注新命令行（配置改了但服务起错参数这类事故现形），env 变了标注 "env changed"——重启不只是次数，连"为什么这次起得不一样"都有答案。

**瞬时 CPU + Trend sparkline**（TUI）：按累计 CPU 时间的刷新间差值计算真实瞬时占用（非生命周期均值），表格 Trend 列以 8 级 sparkline 展示最近 8 次采样，`c` 排序键按瞬时值排序。

**二进制指纹**（`--export` / TUI 详情页）：对目标二进制计算 sha256 并给出代码签名结论（macOS `codesign`、Windows Authenticode；无效签名计入风险评分 +3）。Linux 无内核级签名体系，以哈希为准。

**GPU 列**（TUI，可选）：装有 NVIDIA 驱动的机器上通过 `nvidia-smi pmon` 显示每进程 SM 占用与显存（`37% 2.3G`），详情页显示完整数值；无 nvidia-smi 时该列自动隐藏，探测失败只发生一次不重复开销。同一份数据也进 **`--top gpu`** 排行榜与 **`--record`** 的 `gpu_sm` 列。

**服务×连接矩阵（`--services --conns-by-unit`）**：把连接表按属主单元折叠——列 UNIT / CONNS / TOP PEERS（按连接数排的对端 top 3），"这个服务在和谁说话"的服务级出网审计。属主经 cgroup 路径归到 systemd 单元（一次 /proc 走查建 pid→单元图），无人认领的（内核 socket、扫描间隙退出的进程）归 "-" 行垫底；LISTEN 是 `--ports` 的领地不重复计。实测一屏看穿：NetworkManager → DHCP 服务器、tat_agent → 云监控端点、无人认领的外连一目了然。`/metrics` 加 `witr_service_connections{unit}` gauge（Prometheus 侧同款读数），`--json` / `--csv` / `--markdown` 同样支持

**窗口裁剪（`--agg FILE --since 6h`）**：五块聚合板（进程聚合 / 用户上卷 / 哨兵回放 / 机器画像 / 对比）的输入统一按 `--since` 切片——"只看最近一小时"、"只比这个窗口"，一夜的录制里只聚该聚的段；窗口外无样本时按名报错而不是静默空板。`--compare` 的基线文件不随 `--since` 切（两侧窗口各自独立）。

**行文旗标审计**:`--flag`/`--alert-*` 之外的每个反引号旗标引用必须真实存在——改旗标名后行文引用静默腐烂的现状,由第五查机械拦截(通配族 `--alert-*` 与泛指 `--flag` 白名单)。

**示例审计门**:`tools/audit.py` 第四查——两份 README 示例板里的每个 `--旗标` 必须真实存在(引号内命令串剥除、裸 `long` 派生名收集、clap 内建白名单),三条负测试各验一类。

**`--doctor` 探服务哨兵**：能力检查加一行 service cgroups——system.slice 下单元数、memory/cpu/io 三个计数器各自可读与否（三全则报\"完整服务哨兵三件套可武装\"，缺哪个点名哪个——armed 但计数器缺席的哨兵保持安静而非报错）。装完看门狗先 `--doctor` 一眼，配置故事在此闭环。再一行 **socket attribution**：当前非 LISTEN 连接数与经 cgroup 路径归到单元的个数（\"连接词汇武装\"/无人认领时如实报）——连接哨兵、矩阵、CONNS 列的依赖链在部署时即可验证。

**`--doctor` 探配置画像**（带 `--config` 时，`--config=FILE` 等号写法同样捕获）：画像折叠是否干净、武装了几个哨兵（`folds clean, 3 sentinel(s) armed (alert-load, alert-service-cpu)`——点名而非仅计数）;user config 首行同样点名——\"我的画像到底干了什么\"部署时即答。**`--uninstall-service`**（对称面）：停止并 disable 单元、删除文件、daemon-reload——每步如实报告实际效果（管理器不可达/未安装/已删除），默认路径之外的手动删。**命名看门狗(`--service-name NAME`,默认 witr-rs)**(名字限字母/数字/`-`/`_`——名字直接命名单元文件,敌意或笔误名按名拒绝;单给不搭配安装/卸载也按名拒绝——不静默吞):单元/launchd 标签/schtasks 任务随名派生——装多个看门狗(不同画像各盯各的)互不覆盖(`--service-name edge-watch --config edge.toml --install-service`);卸载同名单称。**舰队看门狗可安装（`--remote` × `--install-service`）**：install 分支先于 remote 拦截，ExecStart 烘焙 `--remote`（每 peer 一旗标）——全生命周期实测：安装即启用、告警逐条落 `--events-log`、`--events-digest` 读回逐主机统计(HOST 列剥 scheme 显裸 `host:port`,与舰队板同款;csv/json 保留原值)、`--uninstall-service` 停用+移除（inactive/单元已删）。示例：`witr-rs --remote http://a:9100 --watch 5 --alert-load 4 --install-service`第三行 **config profile**（带 `--config` 时;`--config=FILE` 等号写法同样捕获——env 扫描曾漏掉该形式）：画像折叠是否干净、武装了几个哨兵（`folds clean, 3 sentinel(s) armed (alert-load, alert-service-cpu)`——点名而非仅计数）;user config 首行同样点名——\"我的画像到底干了什么\"部署时即答;清洁折叠/跳过行/不可读三种形态各有测试覆盖（检查逻辑抽为纯函数)。 首行 **user config**（无条件）：用户全局配置的武装哨兵计数与跳过行数（无文件报"defaults only"——信息性行）。

**起步模板（`--config-template FILE`）**：一条命令写出带注释的起步画像——全部可配置键按哨兵家族分组（55 个键），默认全部注释（取消注释即武装），一句注释说明用途。模板与解析器**锁步测试**：模板里每个键与示例值都必须过解析器零警告——加新哨兵忘了模板直接编译失败，语汇永不漂移。三步成看门狗：`--config-template /etc/witr-watchdog.toml` → 编辑取消注释 → `--install-service` 烘焙单元引用该文件。

**配置进服务（`--config` × `--install-service`）**：烘焙 systemd/launchd/schtasks 定义时，来自配置文件的哨兵**不进命令行**——单元直接引用 `--config /etc/witr-watchdog.toml`，改画像 + 重启服务即重调看门狗，无需重装；命令行旗标（CLI 优先）照常烘焙。仅 `--config` 无旗标也合法（哨兵在画像里），烘焙出的单元只带 `--config <路径>`。

**看门狗配置文件（`--config FILE`）**：从显式配置文件读哨兵与运行参数——与用户全局配置同一个 flat-TOML 子集（`key = value`、`#` 注释、键名下划线），一份可版本控制、可逐主机调阈值的看门狗画像：`alert_load = 4` / `alert_service_cpu = 80` / `alert_listen_change = true` / `alert_repeat = 300` / `alert_exec = "…"`…（service 四件套——内存/CPU/磁盘/连接——与 listen-change 都在语汇里；模板与解析器锁步，加哨兵必须同步模板）。优先级：命令行旗标 > `--config` 文件 > 用户全局配置——**1.1.1 修正**：此前实现里用户全局实际压过画像（`.or` 保留先折入值而折叠顺序反了），现由统一的 `fold_config_files` 以画像先折、全局补空的顺序交付；**SIGHUP 重载同样修正**：从 as-typed CLI 起折并重读两份文件——改画像 + `systemctl reload witr-rs`（烘焙单元已带 `ExecReload=/bin/kill -HUP $MAINPID`）即生效，告警闩锁与录制原位不动；**显式文件从严**——未知键与类型错按名报错退出 4（拼错的哨兵不该被静默跳过，否则等于静默解除武装），全局用户配置保持宽松告警。无目标旗标，可与 `--watch` / `--check` / `-i` 任意搭配

**哨兵体检（`--events-digest FILE…`）**：从一个或多个 `--events-log` 的 JSONL 统计告警频率（shell 展开通配即一周聚合：`--events-digest logs/*.jsonl`，配对跨文件跑；**`--host edge-1` 按主机切片**(子串匹配 fleet base,只看一台的哨兵表现;不带 `--events-digest` 按名拒绝)；**`--open-only` 只看未恢复行**——\"现在还有什么坏着\"的分诊视角,与 `--host` 叠加；**工具内也做通配展开**——Windows cmd 不展开、引号进来的 glob 在二进制里解析，零匹配按名报错；BOM 前缀与 CRLF 行尾照常吞下——Excel/Windows 往返过的日志不丢首行）——每个哨兵响几次、平均多久恢复（fire→配对的 recovered）、还在开着几条（`Open` 列）、最近一次何时，按响的次数降序——"哨兵装了一堆之后哪个在空转、哪个太吵该调阈值"的元报告;**`-` 读 stdin**(`cat logs/*.jsonl | witr-rs --events-digest -`,管道自然形态)。机器哨兵按签名分类（load / 内存 / 服务四件套 / 新监听 / 容器边缘…，签名表随哨兵语汇一起长；**1.3.26–1.3.28 修正**:conns 告警错分为 service memory、五个 firing 格式落 other/错分、**容器/Pod 边缘带前缀名(container web / pod data/mongo-0)被当进程阈值**——三者均已按家族前缀+度量词归位）:conns 告警曾被错分为 service memory;机械审计又揪出五个落 "other"/错分的 firing 格式(count、swap、MemAvailable floor、disk-eta、mem-eta)——签名表现按各自度量词识别全部机器哨兵），进程阈值按指标族归行（`process cpu` / `process memory`…）；舰队事件带 `host` 字段，逐 (主机, 哨兵) 分组。`--since N` 只看最近 N 秒（只比工作时段、只看夜里都行），`--count` 截行（此前被通用门误拦——digest 板的 `--count` 现在真正可达），`--csv` / `--markdown` / `--json` 同样支持（三面同信息：csv 含 last_detail、markdown 含 LAST FIRE）。文本板首行导向：来源文件、alert 事件计数与窗口起止——与 `--agg`/`--sys` 板同款。无目标独立操作。**告警窗口对比（`--events-digest THIS.jsonl --compare LAST.jsonl`）**：两周告警活动面对面——逐 (主机, 哨兵) 并排响几次（缺席一侧记 0——没响就是响了零次）、Δ 带符号按 |Δ| 降序（这里单位一致，排名是诚实的——"这周哪个哨兵变吵了"一板答完）、MTTR 双侧对照（某窗没配对过恢复显示 `-`）；`--compare` 侧支持 glob（上周的多份轮转日志一发收齐）；`--since` 只切本窗（两窗保持独立，与录制对比同规则）、`--host` 两窗同切、`--open-only` 在此无 Open 列按名拒绝；`--csv` / `--markdown` / `--json` 同样支持。**按天直方图（`--events-digest FILE --by-day`）**：换一块板——告警按 UTC 天分桶排成条形（天与天之间的安静日补 0，不在日志里消失），`2025-12-19  8  ████████████████████` 一行一天、条长按最吵日缩放、零日渲染裸点——"这周哪天最吵、哪天安静"一屏答完，tally 看不见的周形状出来了；`--since` / `--host` / `--count`（留最近 N 天）照常叠加；`--csv`（day,fires,recovers）/ `--markdown` / `--json` 同样支持；与 `--compare` / `--open-only` 组合按名拒绝。**按小时分布（`--events-digest FILE --by-hour`）**：换一块板——告警按 UTC 小时（0-23）跨窗聚合，24 行全展示（安静小时也占一行、渲染裸点 `·`），条长按最吵小时缩放——"告警是不是总集中在凌晨三点"（cron/备份窗口相关性）一屏答完；`--since` / `--host` 叠加；与 `--by-day` / `--compare` / `--open-only` / `--count`（24 行固定无可截）组合按名拒绝。哨兵体检、告警对比、按天直方图与按小时分布让 `--events-digest` 的故事闭合：现在吵成什么样、比以前吵了多少、哪天最吵、哪个钟点最吵

**监听变化哨兵（`--alert-listen-change`，安全第三条）**：任一 (协议, 端口) 出现本会话未见过的 LISTEN 即**立刻**告警——边缘触发，不等 5 拍，详情点名端口与属主：`⚠ 1 new listener(s) — tcp:8443 — python3 (pid 6666)`。\"没开过的端口开了\"是矿机、后门、误启动服务的第一信号，`--snap --diff` 的实时孪生；首拍只建基线（看门狗出生时就在监听的端口不算新）；端口进过集合就不再重复响，新端口再响一次。TUI、`--watch` 与 `--check`（隔一次扫描差分）；**舰队形态走快照**——远端 serve 把自己的 LISTEN 集塞进机器快照，`--remote --watch` 逐主机判边缘、`--check --remote` 用双抓取差分（旧版 serve 无该字段按空集播种）。进程级安全哨兵三件套齐：exe 换身 / 新远端连接 / 新监听端口

**K8s Pod 归因**（可选）：装有 `kubectl` 且集群可达时，容器会标注所属 Pod（`docker: mongo-demo-2 (id 6838b8ba3c49) · pod data/mongo-0`），TUI Containers 页出现 Pod 列；一次 `kubectl get pods -A -o json` 顺路取出 Pod 的 phase / 重启总数 / 第一个非例行 waiting reason（CrashLoopBackOff、ImagePullBackOff…），供容器/Pod 告警边缘使用。无 kubectl 时零开销跳过。

**容器健康**：Containers 页状态列着色（healthy/running 绿、unhealthy 红、restarting/starting 黄）；容器详情页与 `-c` 目标输出 `inspect` 的 RestartCount（>0 时标注 "restart policy fired"）。Containers 页还会**盯容器的边缘**（打开过 Containers 页的会话自动生效）：机器上有运行时 CLI 时自动起一条 **`docker/podman/nerdctl events` 事件流**——容器的 die / OOM / 健康检查翻红在**毫秒级**直达（`>> container: web — exited (exit code 137)`），不等下一次枚举；事件流不可用（无运行时）时退回**枚举差分**检测：运行中的容器在两次枚举间消失/转死时取 `inspect` 的死因——`exited — OOMKilled (exit 137)` 点名 OOM、`exit N: <错误信息>` 点名 runtime 报错；RestartCount 攀升（旧值 → 新值）即提示 crash loop（差分侧独立生效）；cgroup `memory.events` 的 oom_kill 计数攀升即告警——内核在容器里真的 OOM 杀过进程，restart policy 再快也盖不住这个账；无 kubectl 时到此为止，集群可达时 **Pod 状态也一并盯**：容器 waiting 出现非例行 reason（CrashLoopBackOff / ImagePullBackOff…，部署期的 ContainerCreating / PodInitializing 不算）、Pod 从 Running 退回 Pending、进入 Failed、Pod 级重启数攀升都各触发一条告警。同一套"边缘触发 + 只报一次"机制：桌面通知、`--alert-exec`、`--alert-webhook`、`--events-log` 全部照常生效。阈值哨兵同一管线：**`--alert-container-cpu PCT`**（任一运行中容器 CPU% 连续 5 次采样超线即触发——THR 限流看被压住的量，这个看吃满配额的量）与 **`--alert-container-mem-pct PCT`**（相对**自身限额**的占比连续 5 次采样超线即触发——OOM 之前喊；限额没设的容器无法判定、不参与）。stats 扫描约 10 秒一采，触发约需一分钟持续超标；**`--check` 同样评定**——一次性体检时武装任一容器阈值即付出枚举 + stats 扫描，违规逐行点名容器（容器无历史，单次比较即判）；`/metrics` 早已导出容器 CPU/内存 gauge，Prometheus 规则（`WitrContainerCpuHigh` / `WitrContainerMemNearLimit`）与内置哨兵同语汇。TUI 无需旗标；`--watch` 无头跑加 **`--alert-container`** 把同一条边缘接进告警管线（容器与 Pod 枚举走后台线程，每 ≥10 秒一轮，不占采样 tick；`events` 流活着时死亡边缘归流——毫秒级 `>>` 行先到，差分只兜底）——cron/systemd 里容器 OOM 与 Pod CrashLoopBackOff 同样喊得出来。

**崩溃关联日志**：详情页与 Events 页按 `l` 拉取该进程最近的日志（容器走 `docker/podman/nerdctl logs`，Linux 走 `journalctl _PID=<pid>`，macOS 走统一日志 `log show --predicate`）——Events 页看到 crash loop 之后按 `l`，"它为什么一直重启"的答案通常就在最近这几行里。日志在后台线程获取（`log show` 可能要跑好几秒，界面不冻结），全屏 Logs 页滚动查看。Logs 页按 `F` 可切换**实时流**（按来源自动选命令：容器 `logs -f`、Linux `journalctl -f _PID=`、macOS `log stream --predicate`）：停在底部时自动跟随滚动，最多保留最近 500 行，离开页面或退出 TUI 时自动杀掉子进程。CLI 同款：`witr-rs --pid 1234 --logs [N]`（默认 100 行）。

**事件持久化与回放**：`witr-rs --events-log events.jsonl` 让 TUI 把事件采样器产出的每条 started/exited/restarted 以 JSONL 追加落盘——TUI 关了记录还在，回答"我不在的这段时间发生了什么"；**无目标 `--watch` 也认这个旗标**——不开界面常驻跑，事件与阈值告警同样逐条落盘（cron / systemd 里蹲机器）。`witr-rs --replay events.jsonl` 读回文件、直接落在 Events 页（旧事件 + 实时采样继续叠加），时间列按原始时间戳显示。配 **`--follow`** 变成跟随尾巴：`--replay ev.jsonl --follow` 加载完历史后持续盯着文件末尾，录制侧新追加的事件实时流入事件环——一台机器录制、另一台机器（或另一个终端会话）开个窗口直播看， torn 行等待补全、文件轮转自动从头再读。

**样本回放页（`--samples`）**：`witr-rs --samples load.csv` 把 `--record` 产出的样本文件（.csv / .jsonl 都认）导入 TUI 的 **Samples 页**——五条整机曲线（cpu% / 内存% / 1 分钟负载 / 网络 MB/s / 进程数）以 sparkline 呈现，`←/→`（h/l）移动光标逐时刻读数（读数行列出光标处全部指标——五条主线常驻，v0.53+ 录制的水位线与 mem-eta 随文件出现），`↑/↓`（j/k）切换图上曲线，`g/G` 跳到首尾，`Esc` 回主表，`c` 复制页面文本。实时采样照常继续——"照着昨晚录制的曲线排查现在这台机器"两个时间面叠在一屏上。

**Containers 页**：通过 PATH 上的运行时 CLI（docker / podman / nerdctl）枚举容器，显示 Runtime / ID / State / Status /（Pod）/（Compose）/ Image / Name，状态按健康度着色；**CPU% / MEM 两列**在首次资源采样落地后出现——后台每约 10 秒跑一次 `stats --no-stream`（每运行时约 2 秒，成本高于列表本身），按容器 id 合并回表格，MEM 列按容器自身限额的占用比例着色（≥70% 黄、≥90% 红——容器撞限额是 OOM 的前奏）；**THR% / OOM 两列**来自容器 cgroup 的限流时间与 oom_kill 计数（Linux cgroup v2，每轮枚举顺路读几个文件，无运行时 CLI 开销）——THR% 是本轮枚举间隔内被 CFS 配额掐住的时间占比（≥50% 红——"容器变慢但 CPU 看着不满"的头号原因），OOM 列非零即容器内发生过内核级 OOM 杀；**I/O 列**读同一 cgroup 的 `io.stat`（各设备 rbytes/wbytes 差分出本轮读写速率，详情页附累计值）——容器的磁盘画像与 THR%/OOM 同一轮扫描顺路拿到；**Compose 列**取容器的 `com.docker.compose.project` 标签（兼容 docker 的 `k=v,k2=v2` 串与 podman/nerdctl 的 JSON object 两种 label 形态，非 compose 容器该列自动隐藏）；**Service 列**是容器到 systemd 单元的归属——从容器进程的 cgroup 路径读：路径中间段带 `.service`（`/system.slice/prometheus.service/libpod-x.scope`）即归属该单元（quadlet / 单元托管运行时的正形），普通 docker 的 scope 直接挂在 system.slice 下、不归属任何单元，该列自动隐藏——"这台机器的容器是谁家的服务"一眼分明；服务画像（Services 页 MEM/CPU-TIME 列）与容器画像在同一屏闭环——开发机上"这排容器是谁家的"一眼分明；`/` 按 名称/镜像/ID/运行时/状态/compose 项目 过滤，`i/n/r/g/s` 排序，`p` 按 compose 项目排序。枚举在后台线程执行（运行时 CLI 挂起不会卡住界面），每 3 秒自动刷新；刷新期间保留旧表格不闪烁，首次加载才显示 loading。**`Enter` 打开容器详情页**：左侧容器属性（Name/Runtime/Compose/ID/Image/State/Status/Ports/Restarts），右侧容器内进程列表（Linux 通过 cgroup 匹配；macOS/Windows 容器进程在 VM 内不可见，显示说明）。

**Locks 页**：文件锁 + 打开文件视图（Linux 读 `/proc/locks`，macOS 从 `lsof` 提取锁标志并辅以锁文件名启发式）；`a` 在 锁视图 ↔ 全部打开文件 之间切换（打开文件视图空搜索时截断显示前 100 行，搜索即放开），选中行按 `Enter` 直接跳到持锁进程的详情页。

**Services 页（6）**：服务管理器的单元视图（Linux systemd / macOS launchd / Windows SCM）——列 Name / Manager / State / PID / Mem / CPU-time / Description（Mem 与 CPU-time 为单元 cgroup 计数器，Linux systemd 独有），运行中的排前面，`n/m/s/p` 排序，`/` 按 名称/管理器/状态/描述 过滤；按 `Enter` 跳到该单元主进程的详情页（launchd 单元经 plist 探测找回程序身份）。CLI 孪生是 `--services`。

**CLI 预置进 TUI（`-i`）**：`witr-rs -i --pid 1234` / `witr-rs -i nginx` / `witr-rs -i --port 8080` / `witr-rs -c web -i` / `witr-rs -i --file /var/log/x.log` — 打开 TUI 并直接落到对应标签页与过滤条件上（name 预填搜索词、pid 选中行、port/file/container 跳到对应页并预填过滤器）。每种类型取第一个目标，多余的会在状态栏提示；无终端时退出码 4。

## 平台支持

| 能力 | Linux | macOS | Windows |
|---|---|---|---|
| 进程表 | `/proc` 直读 | `ps` | ToolHelp32 快照 |
| cmdline / cwd / exe | `/proc/<pid>/*` | `ps` + `lsof` | PowerShell (Get-CimInstance) |
| 端口 → 进程 | `/proc/net/*` + fd inode 匹配 | `lsof -i` | `netstat -ano` |
| 文件 → 进程 | `/proc/*/fd` | `lsof` | ✓（Restart Manager API，无需 Sysinternals） |
| 文件锁（Locks 页 / `--locks`） | `/proc/locks` + fdinfo | `lsof` 锁标志 + 锁文件名启发式 | ✗ |
| 进程组 / 会话（pgid / sid） | ✓ `/proc/<pid>/stat` | ✓ `ps pgid=,sess=` | ✗ |
| cgroup v2 资源面板（详情页） | ✓ `/proc/<pid>/cgroup` + `/sys/fs/cgroup` | ✗ | ✗ |
| 服务归因 | systemd（`systemctl status`） | launchd（`launchctl list` + plist 探测） | SCM（`tasklist /svc`，识别 services.exe 后代） |
| 容器归因 | cgroup（docker/containerd/podman/lxc） | ✗ | ✗ |
| nohup/disown 检测 | ✓（`/proc/<pid>/status` SigIgn SIGHUP 位，计入告警） | ✗ | ✗ |
| 控制终端（tty）归因 | ✓ `/proc/<pid>/stat` tty_nr | ✓ `ps tty=`（`??` 即 detached） | ✗ |
| 环境变量（`--env` / TUI 详情页） | ✓ `/proc/<pid>/environ`（同用户） | ✓ 同用户进程走 `ps -E`（其余受 SIP 限制，面板会提示） | ✗ |
| 每进程磁盘 I/O（TUI IO 列 + 详情累计值） | ✓ `/proc/<pid>/io`（字节差分 → 速率） | ✓ `proc_pid_rusage` | ✓ PowerShell IO_COUNTERS |
| 每进程 fd 数（`--top fd` / `--alert-fd`） | ✓ `/proc/<pid>/fd` 直读 | ✓ libproc `proc_pidinfo` 原生扫描（无子进程） | ✓ PowerShell `Get-Process` HandleCount |
| 每进程内核线程数（`--top threads` / `--alert-threads` / 详情页线程图） | ✓ `/proc/<pid>/stat` nlwp | ✓ `ps nlwp` 随表携带 | ✓ ToolHelp 线程快照 |
| 可回收内存绝对下限（`--alert-mem-avail-mb`） | ✓ MemAvailable | ✗ | ✗ |
| TCP 重传计数（`--alert-retrans`） | ✓ `/proc/net/snmp` | ✗ | ✗ |
| 每网卡丢包/错误计数（`--alert-nic-drop`） | ✓ `/proc/net/dev` | ✗ | ✗ |
| 宿主机 OOM 击杀计数（`--alert-oom`） | ✓ `/proc/vmstat` `oom_kill`（能读内核日志时点名遇难者） | ✗ | ✗ |
| 磁盘填满倒计时（`--alert-disk-eta`） | ✓ df 扫描 + 趋势外推 | ✓ 同左 | ✓ 同左 |
| 磁盘饱和（系统页 io 行 / `--alert-disk-busy`） | ✓ `/proc/diskstats` 差分（iostat %util） | ✗ | ✓ PowerShell 性能计数器（PercentDiskTime 熟值） |
| 僵尸进程（`--zombies` / `--alert-zombies`） | ✓ `/proc` 状态 Z | ✓ `ps` state 列 | ✗（无僵尸概念） |
| 不可中断等待（`--dstate` / `--alert-dstate`） | ✓ `/proc` 状态 D | ✓ `ps` state U | ✗ |
| systemd 失败单元（`--alert-failed-units` / Services 页 / `--services --failed`） | ✓ `systemctl --failed` |
| 服务内存水位（`--alert-service-mem` / Services 页 MEM 列） | ✓ 服务 cgroup `memory.current` | — | — | ✓ `launchctl list` 崩溃标签 | ✓ SCM Stopped+ExitCode |
| 每进程网络吞吐（`--top net` / `--alert-net-per-proc`） | ✓ `ss(8)` tcp_info 差分 | ✗ | ✗ |
| 启动时间 | btime + starttime | `ps etime` | CIM CreationDate |
| 温度（系统资源页 / `--alert-temp`） | ✓ hwmon 最热传感器 | ✗ | ✗ |
| PSI 压力（系统资源页 / `--alert-psi`） | ✓ `/proc/pressure/*` | ✗ | ✗ |

跨平台可选增强（三端一致，缺依赖时静默跳过）：`nvidia-smi`（GPU 列）、`kubectl`（K8s Pod 归因）、`docker`/`podman`/`nerdctl`（Containers 页）。

依赖的外部命令：Linux 无强依赖（systemctl/docker 可选）；macOS 需要 `ps`/`lsof`（系统自带）；Windows 需要 `powershell`/`netstat`/`tasklist`（系统自带）。

## 安装

一行安装（macOS / Linux——自动下载对应平台的发行包、校验 sha256 并装到 `~/.local/bin`，可用 `WITR_INSTALL_DIR` 覆盖）：

```bash
curl -fsSL https://raw.githubusercontent.com/yaowenqiang/witr-rs/main/install.sh | sh
```

或从 [GitHub Releases](https://github.com/yaowenqiang/witr-rs/releases) 下载对应平台的压缩包（sha256 校验见 `sha256sums.txt`），解开即用。打 `v*` 标签时 CI 会自动构建全部平台：

| 文件 | 平台 |
|---|---|
| `witr-rs-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64（静态链接） |
| `witr-rs-aarch64-unknown-linux-musl.tar.gz` | Linux ARM64（静态链接） |
| `witr-rs-x86_64-apple-darwin.tar.gz` | macOS Intel |
| `witr-rs-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon |
| `witr-rs-x86_64-pc-windows-msvc.zip` | Windows x86_64 |

或从源码构建：

```bash
cargo build --release          # 本机平台
cargo check --target x86_64-unknown-linux-gnu   # 三平台代码全平台类型检查
cargo check --target x86_64-pc-windows-msvc
cargo test
```

## 用法

```bash
witr-rs                       # 无参数：进入交互式 TUI（终端）；管道中输出静态进程表
witr-rs --tree                # 无参数 + --tree：全系统进程树（--list 同理走静态输出）
witr-rs --json                # 无参数 + --json：全部进程 JSON
witr-rs nginx                 # 按进程名（子串模糊匹配）
witr-rs python --exact        # 精确匹配（不区分大小写）
witr-rs --pid 1234            # 按 PID
witr-rs --port 8080           # 谁占了这个端口
witr-rs --file /var/log/x.log # 谁打开着这个文件
witr-rs --file '/var/log/*.log' # 通配符：每个匹配文件的持有者一起列出
witr-rs -c web                # 谁在跑这个容器（名称/镜像/ID 前缀匹配）
witr-rs nginx --tree          # 祖先树 + 子进程
witr-rs nginx --short         # 单行输出（脚本友好）
witr-rs --port 8080 --json    # 机器可读 JSON
witr-rs nginx --env           # 只输出命令 + 环境变量（Linux 全量；macOS 同用户进程）
witr-rs --watch               # 常驻刷新进程表（默认 2s，Ctrl-C 退出）
witr-rs --port 8080 --watch 5 # 每 5 秒重跑该目标的溯源并重绘
witr-rs --recent 5m           # 只看最近 5 分钟内启动的进程
witr-rs nginx --warnings      # 只输出告警列表
witr-rs --pid 1234 --export   # 可直接贴 issue 的纯文本排查报告
witr-rs --pid 1234 --logs 50  # 该进程最近 50 行日志（容器/journal/统一日志）
witr-rs --events-log ev.jsonl # TUI 事件采样落盘（JSONL，追加写）
witr-rs --watch 5 --events-log ev.jsonl # 无头也落盘：不开界面常驻记录事件 + 告警（cron/systemd 友好）
witr-rs --replay ev.jsonl     # 回放事件记录，落在 Events 页
witr-rs --replay ev.jsonl --follow # 跟随尾巴：录制侧追加的事件实时流入（远程/跨会话直播窗口）
witr-rs --replay ev.jsonl --since 1h # 录制内容"发生了什么"摘要：计数 + 重启链，直接打印退出
witr-rs --top cpu -n 30       # CPU 前排 30（--top mem|fd|io|io-rate|age 同理；不进 TUI）
witr-rs --top io-rate -n 10   # 磁盘 I/O 速率榜（读+写 MB/s；--watch 下持续采样）
witr-rs --top age -n 10       # 最老进程前 10（存活时长排行，pid 1 永远榜首）
witr-rs --top threads -n 10   # 线程数最多的进程（--top conn 看谁攥着最多 ESTABLISHED 连接，--top net 看谁在吃网卡）
witr-rs --top gpu-mem -n 10    # 显存吃最多的进程（NVIDIA）
witr-rs --pid 1234 --kill --dry-run # 先看后杀：打印击杀计划不发信号
witr-rs --top cpu --watch 5   # 每 5s 重采样重排的常驻 CPU 榜（Ctrl-C 退出）
witr-rs --csv                 # 全表 CSV（RFC-4180 转义；--markdown 贴文档用）
witr-rs --watch 5 --record load.csv # 每 5s 把整张进程表追加进 CSV 时间序列
witr-rs --watch 5 --record load.csv --record-max-mb 200 # 同上，超 200MB 滚动为 load.csv.1（长跑 watchdog 磁盘有上界）
witr-rs --watch 5 --record load.jsonl # 同款时间序列，NDJSON 信封（ppid/state/age 顺路带上）
witr-rs --plot load.csv        # 录制文件画成自包含 HTML 时序图（离线可看的九张 SVG 曲线：cpu / 内存 / load / 网络 / 进程数 + 僵尸 / D 态 / 失败单元 / 内存耗尽预测——v0.53 起录制携带的水位列全部可画）
witr-rs --samples load.csv     # 录制文件导入 TUI Samples 页（sparkline + ←→ 光标逐时刻读数）
witr-rs --tree --json         # 全表嵌套 JSON（子进程挂 children，孤儿/ppid 环升级为根）
witr-rs --report-html status.html   # 自包含单文件 HTML 报告（CPU/内存条 + Top 榜 + 全表）
witr-rs --export-grafana dash.json  # 20 面板 Grafana 仪表盘：/metrics 全语汇预填 PromQL，导入即用
witr-rs --export-alert-rules rules.yaml  # 26 条 Prometheus 告警规则：哨兵语汇预填 PromQL，扔进 rule_files 即用
witr-rs --check --alert-cpu 90 --alert-load 4  # 一次性体检：逐行打印违规，有违规退出码 1（cron 体检 / 发布前置门禁）
witr-rs --watch 5 --alert-oom 1  # 宿主机 OOM 击杀哨兵：内核杀进程就喊（--alert-disk-eta 4 是填满倒计时，同门）
witr-rs --watch 5 --alert-disk-busy 80 --alert-temp 85 --alert-zombies 10  # 磁盘饱和 / 温度 / 僵尸计数哨兵（同门）
witr-rs --watch 5 --alert-dstate 5  # D 态哨兵：存储/NFS 挂起时 CPU 空闲而 load 顶天，进程成排卡在不可中断等待
witr-rs --watch 5 --alert-service-mem 512 # 服务内存哨兵：单元 cgroup 超 512MB 点名
witr-rs --watch 5 --alert-failed-units 0  # systemd 失败单元哨兵：有单元挂了就喊（详情点名单元）
witr-rs --watch 10 --alert-inodes 80 --alert-leak 50  # inode 耗尽 + 内存泄漏哨兵：df 看着没事写不进 / 安静进程慢慢吃光
witr-rs --watch 10 --alert-fd-leak 64 --alert-thr-leak 16  # fd / 线程泄漏哨兵：socket-per-request 不关闭 / 每请求起线程不回收
witr-rs --watch 10 --alert-gpu-mem-pct 90  # GPU 显存哨兵：CUDA 分配失败门前喊（点名 GPU 与占比）
witr-rs --watch 30 --alert-deleted-gb 2  # 已删除占用哨兵：日志轮转失败 df 在疼 du 找不到凶手（点名持有者）
witr-rs --watch 10 --alert-exe-changed --alert-new-remote --state-file state.json  # 安全哨兵 + 状态持久化：重启即续跑（趋势窗口、exe 基线、OOM 锚点都在）
witr-rs --watch 10 --remote a,b,c --alert-baseline base.json  # 舰队基线：哪台机器跑出了常态之外的新进程（点名主机与身份）  # fd / 线程泄漏哨兵：socket-per-request 不关闭 / 每请求起线程不回收
witr-rs --alert-fd 4096 --alert-io 100 # fd 数 / 磁盘 IO 速率阈值告警（同 CPU 告警机制）
witr-rs --alert-conn 200      # 每进程 ESTABLISHED 连接数阈值告警（TUI 与 --watch 同效）
witr-rs --alert-threads 400   # 每进程内核线程数阈值告警（线程泄漏哨兵，TUI 与 --watch 同效）
witr-rs --alert-net-per-proc 5 # 每进程 TCP 吞吐阈值告警（MB/s；悄悄外传数据的进程现形，ss(8) 差分）
witr-rs --watch 5 --alert-deviation 10 # 自基线哨兵：安静任务突然持续繁忙即喊（无需预设阈值）
witr-rs --watch 5 --alert-mem-avail-mb 500 # OOM 前最后一道哨兵：可用内存跌破 500MB 即喊
witr-rs --watch 5 --alert-retrans 100 --alert-nic-drop 50 # 网络质量哨兵：TCP 重传 / 网卡丢包超速即喊（--alert-swap-pct 90 同门）
witr-rs --watch 5 --alert-cpu 90 # 无头 watchdog：--watch 下越阈值打印 ⚠ alert 行（不进 TUI）
witr-rs --watch 5 --quiet --alert-mem 2048 # 更安静的无头 watchdog：跳过每 tick 重绘，只出告警/钩子
witr-rs --watch 5 --times 12  # 采满 1 分钟自动退出并打印摘要（--json 时摘要也是 JSON 信封）
witr-rs --port 8080 --watch 2 --on-start 'say up' # 目标出现的边缘执行一次命令（wait-for-deploy）
witr-rs --alert-cpu 90 --alert-exec 'curl -s $SLACK_HOOK -d "$WITR_ALERT_NAME: $WITR_ALERT_DETAIL"' # 每次告警触发时执行命令（webhook）
witr-rs --watch 2 --alert-port 9090 # 端口金丝雀：有人开始监听 :9090 时告警（TUI 下同效）
witr-rs --watch 2 --alert-port '!8080' --alert-repeat 60 # 8080 监听消失时告警，持续掉线每 60s 重发
witr-rs --audit 'cargo build --release' # 包装命令跑完打印子树资源报告（时长/退出码/峰值 CPU/RSS/磁盘 IO + 进程树）
witr-rs --audit 'cargo build --release' --json # 同上，机器可读信封（CI 里 jq 直接取数）
witr-rs --ports               # 当前 LISTEN 端口总览（--json / --csv 机器可读）
witr-rs --locks               # 全系统文件锁列表（--json / --csv / --markdown）
witr-rs --zombies             # 僵尸进程速查（最老优先；有僵尸退出码 1——巡检探针）
witr-rs --deleted             # 已删除占用速查：df 满 du 不满的凶手（退出码同 --zombies）
witr-rs --dstate              # D 态速查（存储/NFS 挂起时 CPU 空闲而 load 顶天；退出码同 --zombies）
witr-rs --conns               # 全机非 LISTEN 连接表：本地/对端/状态/属主（回环对端自动归因；--watch N 常驻）
witr-rs --services            # 服务管理器单元列表（systemd/launchd/SCM；运行中的排前面）
witr-rs --services --failed   # 只看失败的单元（三平台；巡检探针）
witr-rs --baseline-save base.json --sockets  # 保存安全基线：进程身份 + 端口 + 服务（常态快照）
witr-rs --baseline base.json  # 对照体检：新身份/新端口/失败服务逐行点名（漂移退出码 1）
witr-rs --timers              # systemd timers 巡检：下次/上次触发、已过时长（never fired 黄色标出）
witr-rs --watch 30 --alert-timers-stale 2  # 计时器失拍哨兵：每分钟采集的计时器 3 小时没跑 = 16 倍失拍（点名最严重者）
witr-rs --doctor              # 环境自检：哪些能力可用、缺的为什么、哪些旗标沉默（恒 0）
witr-rs -u nginx.service --logs 50 --grep error  # systemd 单元报告：状态 + 上次退出码 + journal 尾巴（failed 退出码 1——巡检探针）
witr-rs --watch 5 --alert-load 8 --alert-mem-pct 90 # 机器级 watchdog：load / 内存百分比超阈值告警
witr-rs --watch 5 --alert-count 800 # 机器级 watchdog：可见进程数超 800 告警（fork 炸弹哨兵）
witr-rs --watch 5 --alert-disk 90 # 机器级 watchdog：任一磁盘已用 % 超阈值告警（写满哨兵）
witr-rs --watch 5 --alert-psi 10 --alert-webhook http://127.0.0.1:9000/hook # Linux PSI 全停顿告警 + JSON webhook 推送
witr-rs --watch 5 --alert-new-proc xmrig miner # 首见进程告警：新面孔即报（挖矿/后门哨兵；'!nginx' 反选白名单模式）
witr-rs --watch 5 --alert-cpu 90 --alert-silence backup=30m # 维护窗口：backup 名字前 30 分钟静默（!NAME 反选）
witr-rs --watch 5 --alert-cpu 90 --install-service # 一条命令固化成 systemd 用户单元 / launchd plist / schtasks 服务
kill -HUP $(pgrep -f 'witr-rs --watch') # 配置热重载：不重启改阈值/静默名单（告警状态保留）
witr-rs --plot before.jsonl after.jsonl # 两条录制的整机曲线叠加对比（输出 witr-plot.html）
witr-rs --remote http://10.0.0.7:9100    # 渲染远端 --serve 的进程表（--watch N 周期重拉；--tree/--csv/--json 同本地）
witr-rs --remote http://a:9100 --remote http://b:9100 # 一排机器各一段落（--json 出舰队信封；坏主机 ⚠ 不拖垮其余）
witr-rs --remote http://10.0.0.7:9100 --watch 2 # 远端表格常驻刷新
witr-rs --remote http://a:9100 --remote http://b:9100 --watch 5 --alert-load 4 --alert-psi 20 # 舰队哨兵：逐主机判定，告警点名主机
witr-rs --remote http://a:9100 --remote http://b:9100 --top cpu -n 20 --watch 5  # 舰队进程榜：全机房谁在吃 CPU，一张表（--csv 行内带 host）
witr-rs --remote http://a:9100 --remote http://b:9100 --sys --watch 5  # 舰队驾驶舱：每台机器的整机仪表盘一屏拉齐
witr-rs --remote a,b,c,d,e --outliers  # 舰队离群检测：哪台不对劲（稳健 z-score 对舰队中位数；退出码 1——巡检探针）
witr-rs --remote a,b,c --top io-rate --watch 5  # 全机房磁盘 IO 速率榜：谁在打盘，跨机器一张表
witr-rs --check --remote http://a:9100 --remote http://b:9100 --alert-load 4 # 舰队一次性体检：任一违规退出码 1
witr-rs --plot-events events.jsonl  # 事件落盘画成自包含 HTML 甘特图（生命周期条 + 告警标记 + system 泳道）
witr-rs --watch 10 --alert-container # 无头容器哨兵：容器退出/OOM、Pod CrashLoopBackOff 即喊（边缘触发只报一次）
witr-rs --watch 10 --alert-container-cpu 80 --alert-container-mem-pct 90  # 容器资源阈值哨兵：吃满配额 / 逼近限额即喊（相对各自限额）
witr-rs --sys                 # 整机仪表盘：CPU/内存/load/磁盘/网卡/温度/PSI（--watch 2 常驻；--csv/--markdown/--json 同源；哨兵水位非零才现身）
witr-rs --conns --by-peer      # 连接按对端聚合：谁连得最多、哪条链路最忙（--json/--csv/--markdown 同源）
witr-rs --watch 30 --diff-auto 30 # 漂移看门狗：每 30s 自动对比前后帧，有增减才打印
witr-rs --top cpu --csv       # CPU 榜单直接出 CSV（--markdown 同理）
witr-rs --by-name             # 按 (名字, 用户) 聚合整表：N / ΣCPU / ΣRSS / ΣCPUTIME（--csv/--markdown/--json 同源）
witr-rs --by-name --watch 5   # 聚合视图常驻刷新
witr-rs nginx --pids-only     # 只打印匹配 pid（管道喂 xargs kill；无匹配退出码 2）
witr-rs --record rec.csv --watch 5 --alert-load 4 --alert-service-mem 512  # 录制:逐拍样本落盘(看门狗与录制同跑)
witr-rs --watch 5 --record day.csv --record-fds  # 采一晚带句柄计数,白天 --agg --check --alert-fd 复盘
witr-rs --watch 5 --alert-user-cpu "www=200" --install-service  # 每用户看门狗:谁吃满两颗核点名到属主
witr-rs --agg rec.csv                 # 回看榜:这一小时谁吃了最多的 CPU(采样数/均值峰值/累计 CPU 时间/内存/IO)
witr-rs --agg rec.csv --by-user       # 按用户上卷:该用户同一时刻的驻留足迹与全员积分
witr-rs --agg this-week.csv --compare last-week.csv  # 两窗对比:NEW/GONE 逐身份差分,|Δ| 降序
witr-rs --agg rec.csv --check --alert-load 4 --alert-service-cpu 80  # 哨兵回放:把阈值放到历史数据上,逐窗口报
witr-rs --agg rec.csv --sys           # 机器窗口画像:cpu/内存/负载均值峰值、网络搬运总量、水位计数
witr-rs --agg rec.csv --schema          # 录制自描述:带什么列、能判哪些哨兵、缺什么怎么补采
witr-rs --agg this-week.csv --compare last-week.csv --sys  # 机器对比:两周画像 BASE→THIS→Δ
witr-rs --agg day.csv --check --alert-fd 500  # 句柄阈值回放(--record-fds 采的录制)
witr-rs --events-digest logs/*.jsonl --since 168h  # 哨兵体检:一周日志的告警频率/MTTR/还在开着几条
witr-rs --events-digest this.jsonl --compare last.jsonl  # 告警对比:哪个哨兵变吵了
witr-rs --events-digest logs/*.jsonl --by-day   # 按天直方图:哪天最吵、哪天安静
witr-rs --events-digest logs/*.jsonl --by-hour  # 按小时分布:告警是不是总在凌晨三点
witr-rs --config-template /etc/witr-watchdog.toml  # 看门狗三步之一:起步画像(全部键带注释)
witr-rs --config /etc/witr-watchdog.toml --install-service  # 三步之三:单元引用画像,改文件+reload 即重调
witr-rs --services --conns-by-unit    # 服务×连接矩阵:哪个单元握最多连接、在和谁说话
witr-rs --doctor                      # 能力自检含服务 cgroup 三计数器与 socket 归因
witr-rs --port 8080 --wait    # 阻塞等目标出现（--wait gone 等消失；--timeout N 超时退出码 124）
witr-rs --pid 1234 --wait gone --timeout 60 # 等旧进程退干净（部署脚本原语）
witr-rs --ports --watch 2     # LISTEN 端口表常驻刷新（--times N 上界）
witr-rs --watch 30 --diff-auto 30 --json # 漂移看门狗机器可读帧（summary + entries，jq 盯计数）
curl -s 'localhost:9100/api/top?metric=mem&n=5' # 进程榜 HTTP 形态（cpu|mem|fd|age|io|io-rate|threads|conn|net）
witr-rs runaway --kill        # 无头击杀匹配目标（--signal KILL 换信号；--kill-tree 连子进程树先子后父）
witr-rs --pid 1234 --logs 200 --grep ERROR # 日志只看匹配行（需配合 --logs）
witr-rs --snap before.json    # 进程表快照落盘（JSON）后退出
witr-rs --snap                # 自动快照：存配置目录旁 snapshots/，轮转保留 10 份（--keep N 可调）
witr-rs --snap=now.json --sockets # 快照顺路记录 LISTEN 端口（供 --diff 报告监听变化）
witr-rs --diff before.json    # 对比快照：new / gone / restarted / changed / listen-new / listen-gone（身份级判定，pid 复用不误报；有变化退出码 1）
witr-rs --diff last           # 对比最近一份自动快照（--diff 30m 对比半小时前那份）
witr-rs --diff last --json    # 快照对比的机器可读信封（summary 计数 + entries）
witr-rs --serve :9100         # Prometheus /metrics + 零 JS 仪表盘（/）+ /api/ps JSON 进程表端点（每次抓取现场采样，默认绑 127.0.0.1；含端口 gauge、重启信号 start_time 与自监控指标）
witr-rs --serve :9100 --serve-token s3cret # 同上 + Bearer 认证（全部端点；Prometheus authorization 凭据直接对接）
curl -N localhost:9100/api/events # SSE 实时事件流：started/exited/restarted 逐帧推送（15s 无事件保活 ping）
witr-rs --man                 # 生成 man 页（stdout；--man FILE 写入文件，目录自动创建）
witr-rs --en --help           # 英文帮助（--man / --completions 同样随 --en 切语言）
witr-rs --pid 1234 --follow   # 跨重启跟踪目标（同程序换新 pid 继续追；pid 扑空时会提示这条）
witr-rs --pid 1234 --follow --on-exit 'say gone'  # watch/follow 下目标消失时执行一次命令（follow 彻底跟丢后 exit 2）
witr-rs --notify              # TUI 桌面通知：重启必弹，crash loop 的退出也弹
witr-rs --completions zsh     # 输出 shell 补全脚本（bash|zsh|fish|powershell）
witr-rs -i --port 8080        # 进 TUI 并直接落到该端口（-i 预置，见上）
witr-rs nginx --pid 1         # 多目标混用（各目标间以分隔线输出）
NO_COLOR=1 witr-rs nginx      # 禁用着色（--no-color 同理）
```

shell 补全（按所用 shell 选一条）：

```bash
witr-rs --completions bash >> ~/.bashrc      # zsh → ~/.zshrc；fish → ~/.config/fish/completions/witr-rs.fish
```

### 退出码

| 码 | 含义 |
|---|---|
| 0 | 正常且无告警 |
| 1 | 找到了，但有告警（root 运行、监听所有网卡、二进制已删除、LD_PRELOAD、僵尸进程等）；`--zombies` 发现僵尸时同样为 1 |
| 2 | 目标未找到 |
| 3 | 权限不足（如需要 root 的查询） |
| 4 | 参数无效 |
| 5 | 内部错误（如进程表不可读） |
| 6 | 找到了，但无法归因来源（Windows 上不出现——其祖先链常止于已退出进程） |
| 124 | `--wait` 超时（GNU timeout 惯例；被 SIGINT 打断则为 130） |

多目标时取最严重的退出码；严重度排序与原版一致（6 排在 1 之后）。

## 输出示例（macOS）

```
== port 8919 ==
python3 — pid 57097 (user yaojack)
  started 2026-09-12 23:56:55 (3s ago)
  cwd /Users/yaojack/work
  exe /Users/yaojack/anaconda3/bin/python3.11
  cmd python3 -m http.server 8919

  started by:
    shell zsh — started from a zsh shell (pid 57095)

  chain (root → this):
    launchd            pid 1      root
    └─ zsh             pid 57095  yaojack
       └─ python3      pid 57097  yaojack  ← this

  sockets:
    tcp6  *:8919 LISTEN

  warnings:
  ⚠ pid 57097 listens on all interfaces (*:8919)
```

## 架构

```
src/
├── cli.rs          clap 参数定义
├── model.rs        Process / Socket / Source / TargetReport 数据模型
├── ancestry.rs     ppid 链回溯（防环、深度限制、父进程已退出的告警）
├── pipeline.rs     目标解析（name/pid/port/file/container → pid）、归因优先级、风险告警
├── tui.rs          交互界面（ratatui/crossterm）：五标签页 + 详情面板 + 鼠标 + 3s 自动刷新
├── render.rs       standard / tree / short / json / env / warnings / export / csv / markdown / top / html 渲染
├── history.rs      采样历史：瞬时 CPU、sparkline、内存趋势 + 泄漏嫌疑、重启检测、Events 事件流、会话摘要、告警静默/首见名单、短命进程捕获、容器事件流解析
├── config.rs       用户配置文件（flat toml 子集：refresh_secs/sort/notify/paused/watch/notes，CLI 覆盖）
├── snapshot.rs     --snap / --diff：全表快照（含自动轮转）与 new/gone/restarted/changed 对比
├── serve.rs        --serve：Prometheus 文本格式端点（std::net 手写 HTTP，抓取即采样，基数有界；/api/events SSE 懒启动差分采样器）
├── logs.rs         崩溃关联日志：容器日志 / journalctl / macOS 统一日志
├── risk.rs         0–10 风险评分（临时目录二进制、curl|sh、注入、公网对端、无效签名等）
├── binary_id.rs    二进制 sha256 + 代码签名结论（codesign / Authenticode）
├── gpu.rs          nvidia-smi pmon 采样 → 每进程 GPU 列
├── k8s.rs          kubectl get pods → 容器所属 Pod 归因
├── util.rs         带超时的命令执行、时间格式化、用户名解析（带负缓存）、host:port 解析
└── platform/
    ├── mod.rs      Platform trait（唯一的平台接缝）+ 容器枚举 / inspect
    ├── linux.rs    /proc 全家桶
    ├── macos.rs    ps / lsof / launchctl
    └── windows.rs  ToolHelp32 / PowerShell / netstat / tasklist / Restart Manager
```

归因优先级：容器 > ssh 会话 > 交互 shell > 服务管理器（systemd/launchd/SCM）> 保活 supervisor（supervisord/runc 等，含 cmdline 令牌匹配）> cron > init 兜底（pid 1 直启且链上无 shell，如系统 daemon）。Linux 的 service_source 返回 "init" 兜底时会被 pipeline 放弃，转而走通用归因。

## 已知限制

- TUI 的 Ports/Containers/详情页均为打开瞬间快照，`r` 手动刷新
- Windows 进程详情依赖 PowerShell 批量查询（每个目标一次调用，20s 超时保护）；CPU% 列来自 `Get-Process` 采样的刷新间差值（PowerShell 不可用时该列回退为空）
- 日志关联（`l` / `--logs`）覆盖 容器日志 / Linux journald / macOS 统一日志；Windows 暂无对应的单一日志源（退出即取证在 Windows 同样缺席）。实时流 `F` 覆盖 容器 / journald / macOS 统一日志，Windows 事件日志无流式等价
- 桌面通知三平台齐备（macOS osascript / Linux notify-send / Windows WinRT toast）；Windows 无每进程 I/O，IO 列与详情页 I/O 历史图同样缺席
- 事件持久化（`--events-log`）：TUI 与无目标 `--watch` 均可录制，`--replay` 均可回放；watch 的采样粒度等于 `--watch` 间隔（默认 2 秒），粒度内生灭的进程由短命进程捕获兜底（存活 ≤5 秒的经 250ms 轮询器可见，更长的走常规 started/exited）
- `--watch` 的 Ctrl-C 摘要依赖 SIGINT 钩子（unix）；Windows 用 `--times N` 收尾（摘要在 `--times` 退出与 `--json` 信封里都有）
- 会话摘要（`--since`/`S`）的 CPU 尖峰榜与内存爬升榜只覆盖最后一次刷新时仍存活的进程（死进程采样被剪枝）——尖峰后即退出的进程体现在活动计数里，不在榜单上；`--replay` 的文件摘要只有活动计数与重启链（录制里没有采样数据）
- `--follow` 按程序身份（name+exe+user）匹配：同一程序并行跑多份时，重启可能落在"最新的兄弟实例"而非严格意义上的继任者
- FD 趋势图仅详情页打开期间采样（Linux/macOS 均为原生查询，微秒级；Windows 有全表句柄扫描但无每进程 fd 查询，该节缺席）
- 容器归因目前仅 Linux（macOS 上 colima/Docker Desktop 的容器进程未归因，但 `-c` 目标有运行时侧兜底视图）
- Windows 有 `--file`（Restart Manager）但无 Locks 页数据
- macOS `launchctl list` 只覆盖当前用户域，系统域 daemon 需要 sudo 才能标注；文件锁来自 `lsof` 标志近似，内核未导出锁表
- nohup/disown 检测仅 Linux（macOS/Windows 无 `/proc`，TUI/CLI 不显示该告警）
- GPU 列只支持 NVIDIA（`nvidia-smi`）；Apple Silicon / AMD 显卡无每进程占用数据源
- `--top fd` / `--alert-fd` 在 Windows 统计的是内核句柄数（PowerShell `Get-Process` HandleCount，与 Sysinternals 的 Handles 同源）
- cgroup 资源面板与 `--locks` 仅 Linux/macOS 有数据（Windows 两项均缺席）；cgroup 数字读不到时（如容器命名空间里路径对不上宿主挂载）只显示路径
- `--replay --follow` 的尾随粒度是录制侧的写入节奏——文件没有新行时 nothing 流入，录制进程退出后 TUI 继续等（Ctrl-C 离开）

## 许可

Apache-2.0。设计参照 pranshuparmar/witr（同为 Apache-2.0）。
