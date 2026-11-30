# Linux Collector 与工具 Adapter 详细设计

状态：PARTIAL。rooted Linux fixture/既有单架构实验室覆盖见DAG完成证据；本轮新增独立固定Collector入口，不采集当前工作站或连接测试/生产主机。doctor.collector_available仍为false，双架构/多主机MVP验收未完成。首期目标 Linux x86_64/ARM64，发行版支持须由实际 VM/容器矩阵证明。Windows 独立后续任务，不以空接口宣称支持。

## 1. 调用契约

建议窄接口：`Collect(ctx, ModuleRequest) (ModuleResult, error)`；ModuleRequest 只有 scan_id/attempt_id/host_id、固定 module_id、Profile、受信策略版本、路径 scope 和 Limits，不接受命令、SQL、脚本或任意环境变量。ModuleResult 含 module_id、版本、start/end、status、completeness、records、raw evidence refs、warnings 和 error_code。已识别的权限不足/工具缺失记录为模块结果；通道中断等执行故障另返回 error，编排器仍保存失败元数据。

每个模块有独立 deadline、输出字节/记录上限；外层总时限更短时优先外层。context 取消后不派发新任务，当前读取/子进程在有界时间结束。结果按记录稳定排序，允许与真实采集竞争相关的 transient 标志，不伪装为稳定快照。

## 2. 采集矩阵

| 模块 | 来源与标准化字段 | 失败/竞争处理 |
|---|---|---|
| host_identity | `/etc/os-release`、uname/受控系统 API、`/proc`、`/sys`；OS/version/kernel/arch/boot time/CPU/memory/disks/身份指纹 | machine-id 等只保留受控摘要；容器视图和主机视图分别标识 |
| process_inventory | `/proc/PID` 元数据；pid/ppid/uid/name/exe path/start time/argv summary/exe_exists/hash | PID 退出或复用须用 starttime 复核；ENOENT 与 EACCES 不等价；内核线程无 exe 不误报 |
| network_inventory | 本机 socket/route/netlink 或固定受控查询；protocol/local/remote/state/inode/pid refs/routes/DNS/firewall | socket→进程关联权限或命名空间受限记 unresolved；不发连接探测包 |
| account_inventory | passwd/group、sudoers 可读片段、authorized_keys 指纹/元数据、授权登录记录 | 不采私钥/shadow 密码散列；不可读 sudo/日志记 partial；不执行登录测试 |
| service_inventory | systemd 固定属性或 unit 文件解析；unit/state/user/exec path/owner/mode/source | 非 systemd 发行版明确 N/A 或替代采集；不调用 start/stop/reload |
| persistence_inventory | systemd timers、cron/at 元数据、rc.local、shell profiles、启动脚本、内核模块 | 文件内容是不可信数据不执行；at/systemd 查询工具缺失记 not_available |
| security_config | SSH/sudo/PAM/audit/SELinux/AppArmor/firewall/syslog 的批准字段与关键文件摘要 | include/Match 的有效配置需按支持范围解析，不能将片段当整体有效值 |
| package_inventory | 本地包数据库、固定 dpkg/rpm 查询；name/version/release/arch/source | 按发行版版本语义；无支持解析器 UNKNOWN，不自动更新包 |
| targeted_file_scan / file_integrity | 白名单路径的 lstat/owner/mode/size/hash、SUID/SGID/隐藏可执行项 | 不追随越界符号链接、不跨排除挂载；截断/改动竞争记 partial |
| log_analysis | 明确授权文件/时间窗/事件类型的摘要；SSH认证、sudo/su、账号/权限变化、服务启停、auditd/内核/防火墙相关事件、日志轮转/截断线索；live Linux 的 journald 仅经固定 `/usr/bin/journalctl` 只读适配器读取 | 原始日志仅本地，限制行数/总字节；权限不足、日志源缺失、时间窗不可用、解析失败、日志清理迹象分别表达 |

quick 含前七模块，并只检查日志源健康元数据（不读取大段日志内容）。standard 加 package_inventory、vulnerability_correlation、baseline_assessment、targeted_file_scan、log_analysis；log_analysis 在 standard 使用固定的近期时间窗、事件类型白名单、行数/字节预算和脱敏摘要。deep 在 standard 基础上扩大经过审批的时间窗和事件类型，执行跨 journald/auth/audit/syslog 源关联，再加 file_integrity、yara_scan；deep 的日志扩展仍受路径、时间、行数、字节、IO 和压力预算约束。IR 使用批准的定向模块与时间窗，不自动扩大为全盘 deep。

日志审计不是 `security_config` 的同义词：安全配置只回答 auditd/syslog/journald 是否启用、配置指向何处及关键配置摘要；`log_analysis` 必须读取授权日志源并输出事件摘要、覆盖范围、解析失败和清理线索。没有可读日志不能返回 PASS，只能返回 PARTIAL/UNKNOWN/NOT_APPLICABLE，并在报告中列出缺失源。

固定 journald 适配器只允许 `/usr/bin/journalctl --no-pager --output=json --utc`、冻结 24 小时 UTC 窗口、`--lines=2000` 和固定字段；禁止 `--all`、`--file`、`--directory`、`--vacuum-*`、`--rotate`、`--sync`、`--flush` 及调用方参数。stdout/stderr、单行、进程组和 30 秒预算均有界；2000 行上限、留存未知、消息非字符串和输出溢出均保持 PARTIAL/UNKNOWN。

live Linux 的 journald 适配器是唯一批准的 Collector 内部进程例外：只允许固定、root-owned canonical `/usr/bin/journalctl`、固定参数和最小环境；不得扩展为通用 `os/exec`。固定参数、版本检查、输出/进程组预算和禁用维护操作见 ADR-014 与 `JOURNALCTL-CONTRACT.md`。

## 3. 工具 Adapter

建议接口按 Name/Version/SupportedPlatforms/CheckAvailability/Execute 划分，执行入参为受信 `ToolOperation` 与 Profile/Scope/Limits，不能公开 raw args。ToolResult 记录版本、数据库/规则内容版本、固定 operation_id、退出码、stdout/stderr 摘要引用、解析状态、时限和证据引用。工具不存在、版本不支持、内容缺失/过期、权限不足、超时、退出码异常、输出截断和解析失败分别分类。

执行使用固定绝对二进制和参数数组，不拼 shell，不从 PATH 选择可写二进制，不继承不必要环境。读取输出有界；取消须处理子进程组，不能残留扫描进程。工具代码和内容包的版本/摘要/许可证单独登记，扫描期间不下载更新或安装。

| Adapter | 允许面 | 显式拒绝 |
|---|---|---|
| osquery | 代码内固定 query_id/SQL，一次性采集 | 调用方 SQL、meta commands、动态扩展加载 |
| Lynis | 经逐版本审查的审计测试集合；日志/报告写批准目录 | 自动修复、未知插件/测试集合、不受控输出位置 |
| OpenSCAP | 匹配 OS 的本地内容只评估 | remediate、fetch-remote-resources、未知外部引用 |
| ClamAV | 白名单目录只报告，固定离线签名库 | remove/move/copy、实时更新、越界路径/压缩解包无限制 |
| YARA | 经审查且摘要固定的规则包，受限文件匹配 | 用户临时规则代码、网络取规则、越界/无预算扫描 |

## 4. 资源默认与真正执行

初始安全默认与 plan 使用同一 policy catalog；固定 CLI 默认数值见 CLI-SDD 和实际计划输出。调度器上线时必须实施总/模块 deadline、并发、文件数/大小/总字节、递归深度、IO 速率与压力阈值；配置缺失不得无上限。维护窗口以时区明确的起止验证，deep/IR 无有效窗口不得运行。默认排除数据库数据/备份/网络挂载与伪文件系统；`/proc` 等固定系统元数据读取由专门模块控制，不进入递归文件扫描。

压力阈值或磁盘不足立即停止新文件/模块，落盘当前状态，记录阈值、测量来源与未覆盖数。限流仅显示在计划中不算实现；需要真实 CPU/RSS/IO、取消延迟和进程清理证据。

## 5. 验证与限制

fixture 测文件格式、权限、PID 竞争、关联失败、恶意长行、路径变化和上限；Linux VM/容器实跑核对进程/监听与人工读数；x86_64 和 ARM64 各自运行，不能以交叉编译替代。SSH 测试单独验证认证/指纹/超时。工具每个版本验证缺失/权限/退出码/超时/解析/只读副作用，使用 EICAR 与无害 YARA 样本，禁止真实恶意样本。

失陷内核、权限不足、命名空间隔离、短生命周期、加密/无文件恶意行为都会形成盲区。隐藏进程仅能通过 `/proc` 与独立可得视图交叉比对得到异常信号；没有可信独立视图则 UNKNOWN，不能宣称排除 Rootkit。

## 6. 2026-11-30 已实现入口约束

独立程序backend/cmd/hostsec-collector，构建make build-collector；不是重命名hostsec。collect参数/错误/SSH_ORIGINAL_COMMAND语法与传递依赖门禁详见.trellis/spec/backend/go/entrypoint-boundaries.md。资产转换归asset，domain不再依赖YAML配置解析。quick/standard固定模块，deep/IR因无入口审批拒绝。固定30s/4096记录/1MiB读取/2MiB输出预算不等于全进程RSS或deep资源验收。

正常送达typed模块结果时exit0，结果status可能partial/failed/not_available，不能解释为检测PASS；context取消/超时与参数/输出故障非零。SSH传输非零时会丢弃stdout，编排端另留执行失败元数据。原lab_sshd.sh需显式提供专用Collector制品；本轮没有执行安装/启动脚本。

## 7. SSH失败输出与本地取消证据修订

现有loopback SSH路径采用RunCaptured：有界stdout与执行错误分别返回，配置总超时覆盖拨号/握手/会话/命令，短父deadline优先。旧Run兼容失败nil,error；生产者不能仅凭JSON或远端exit0声称安全。控制端严格校验固定版本/模块/时间/状态/数组、唯一精确JSON字段及EOF，拒绝peer raw证据引用；196条peer warning为200条Evidence预算保留本地警告。

完整有效stdout按收到原字节落Raw（含合法空白），Normalized记控制端失败/timeout/cancelled；无效/截断数据不伪造成完整证据。执行前cfg地址/transport/user/port绑定选中授权资产；AuthRef/KnownHostsRef resolver和已认证principal尚未接入此lab路径，host_id仅请求标签，source authenticity仍unverified。

父取消后不派发新模块/规则/工具/AI/报告，只用同一个5s协作context完成当前/未开始模块元数据、manifest、验证与索引；压力停止期间取消也不得逐项续期。原取消与收尾错误保留，磁盘失败/超时不称为保存完整。详见ADR-010、ssh-failure-capture code-spec及本轮执行报告，真实双架构/多主机验收不由这些合成测试替代。

## 8. 真实生产者/接收端兼容修订

ADR-011明确区分Linux内部RawRefs源路径提示与控制端Evidence ID。独立Collector线协议出口清空raw_evidence_refs并添加源文件原字节未保存说明，不改变模块本地数据/记录/状态；严格接收端不放宽自报证据引用。七模块实际fixture→生产wire→严格接收/证据Manifest必须作为回归，手写空refs的fake响应不足以证明兼容。完整JSON Raw只代表收到的结构化采集记录，不是源文件内容取证。

真实目标巡检需要独立完成账号/主机指纹/固定Collector可用性及受控远程执行入口；当前loopback路径不会因用户给出IP就自动成为公网扫描能力，未采集不得声称巡检通过。
