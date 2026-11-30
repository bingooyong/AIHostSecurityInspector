# 显式授权单主机只读内存Collector试点

当前用户明确要求扫描自有单主机，并在无非root账号后明确允许本次root只读执行；这一新指令仅覆盖该主机、本次quick，不降低产品默认non-root/loopback限制。实际目标/端口/凭据路径/原始结果留忽略的build/hostsec-private（0700/0600），不提交真实主机数据、不调用外部AI、不合并PR7。

现状：固定SSH id/uname/Python预检已成功，已存主机公钥严格匹配，Linux x86_64、Python3.10可用；固定hostsec-collector version返回127不存在。不能安装包/改用户配置/服务/防火墙。选择通过SSH stdin传输经SHA256固定的专用GoCollector，在Linux memfd中执行，不上传到远端路径或修改已有文件。登录审计/读取atime等固有副作用不作零副作用承诺。

## 两条实现lane与冻结协议

### A. 固定内存传输（scripts/collect_authorized_pilot.py及Python测试，代理独占）

Operator-only试点运输，不提供任意SSH命令/代码/argv参数。输入私有plan JSON，schema_version=hostsec-memory-pilot-plan-v1，严格字段：host_id,address,port,user,profile,scan_id,attempt_id,known_hosts,expected_host_key_fingerprint,identity_file,collector_path,collector_sha256,expires_at,root_read_only_exception,out_dir。profile只quick，user=root只在本次明确root_read_only_exception=true/实际host-boundplan/短有效期下允许；该布尔本身不构成企业审批，可信调用者是当前用户授权的本地operator，不暴露给Agent/MCP/API。拒绝未知/重复字段、CIDR/DNS/非literalIP、非法ID/port、过期计划、非私有文件、错误artifactdigest/size(<=8MiB)。本地主机公钥文件必须只有精确[ip]:port绑定、指纹匹配；目标从plan固定，不读取远端指令/扩展范围。Identity由已授权本地SSH私钥文件引用（不读出/输出内容）。

只能执行七个固定Collector模块，按quick顺序串行，30s模块/40s transport/总300s，stdout2MiB/stderr1MiB先限制再消费，超限停止当前localSSH并标记失败/截断。SSH -F/dev/null、严格task-localknown_hosts、仅ED25519、本地identity+IdentitiesOnly、BatchMode/noforward/noTTY，不能接受额外flags/代理命令/远端路径。固定Pythonloader代码只读取精确artifact长度并校验SHA256、memfd_create+写RAM+seals、execve(fd,固定collectorargv,最小env)；不open/chmod/mkdir/unlink任何远端文件，不跑shell扫描、不取包/URL、无通用代码参数。允许bootstrapstderr输出固定JSON的collector_pid/sha256元数据，不回显主机原文。关闭localSSH不代表任意OS阻塞被硬抢占。

输出本地capture JSON，schema_version=hostsec-pilot-capture-v1，host_id,scan_id,attempt_id,profile,started_at,completed_at,collector_sha256,transport=ssh-memory-pilot, modules数组。每项固定字段module_id,exit_code(数字或null),stdout_base64,truncated(bool),transport_error_code(空或TIMEOUT/OUTPUT_LIMIT/SSH_FAILED),collector_pid(正整数或0)。不在capture中附带原始stderr/凭据/真实地址；私有transport日志另存，不打印。子进程输出Pipes必须并行有界读，不能communicate无限累积/写不受限磁盘。生成capture0600、目录0700、拒绝覆盖已有产物。只stdout打印扫描ID/模块状态/本地产物路径/字节数，不打印hostpayload。

### B. 离线可信边界导入（Go代理独占orchestrator/pilot_capture.go及测试、CLI最小命令/tests、schemas/pilot-capture-v1.schema.json）

新增 `hostsec report-capture --file CAPTURE --host HOST_ID --scan-id SCAN_ID --collector-sha256 SHA256 --out ABS_DIR --json`；它只在本机把结构化采集响应导入同一个evidence/rules/report内核，不发网络/执行命令或读取工作站根目录。严格bounded单JSON(24MiB)、固定fieldnames/uniqueJSON/EOF、safeID/sha/time/profile/transport、sevenuniqueclosedmoduleIDs(缺失则失败metadata/UNKNOWN)、每modulebase64解码后2MiB上限，绑定CLI期望host/scan/hash。transport_error_code映射为错误后调用现有strictCollectorconsumer保存准确raw+Normalized失败；不信任capture为源证明、不能将自报exit0当安全通过。未采集模块明确unavailable，禁任意rule/sql/路径lookup。

沿用EvidenceStore/Manifest/Verify、rules.DefaultBundle与baseline.Candidate、JSON/Markdown报告，AI始终disabled，ready=false，本次source authenticity=unverified。适当复用现有private helpers，避免复制检测逻辑。collector_pid只是自采集进程排查线索，不能自动排除/降低规则严重度；memfd自身可能触发deletedexe信号，报告limitations说明并保留证据人工复核。报告只能说结构化采集快照，源文件原字节未保存、无恶意样本/AV/YARA/漏洞工具实跑，首次无可信基线UNKNOWN。

CLI stdout只输出summary（report_path/scan_id/host_id/job_status/integrityOK/module数量/规则与风险计数），禁止输出原始records/完整argv/日志/主机秘密。所有实际私有证据只落本机0700/0600，不进入Git/模型。严格离线失败路径测试假令牌不出stdout/错误。

## 验证与独立审查

先本地Pythonmockloader/sshsubprocess有界/超时/拒绝非法plan/hostkey+digest测试（无真实网络），Go七个实际fixture通过wireencoder组成capture→导入→真实SQLite/raw/manifest/report及越界/重复/错误/跨scan/输出隐私负例。两条lane实现代理不访问目标/私钥，仅主控在独立check通过后按已授权精确目标实际执行。不要向远端写测试数据、不修改root/SSH/防火墙配置。

主控当前27本地门禁因他人Java占用18080而在E2E失败，保留失败不杀用户服务/不开reuseExistingServer伪验收；新功能先定向测试再现有剩余质量门禁，E2E端口冲突作为真实环境限制记录，必要隔离端口执行。不得把失败写PASS。

验收：目标publickey匹配、root登录与架构已真实确认；内存Collector须有实际七模块状态/时限/本地rawhash+manifest/rule/report证据后才称本次巡检完成。部分/失败/UNKNOWN与检测盲区清晰列出，无安装/修改/处置。总MVP/通用公网入口仍PARTIAL/43BLOCKED，不冒充企业平台身份/持久Agent。

## 独立设计审查冻结的边界

- 计划有效期最大15分钟，每模块执行前重新核对到期及总300s预算；计划在真正执行前生成，不自动续期。
- 有界并发IO包括stdin二进制投递（不得在deadline外阻塞write）；超时/超限关闭并回收仅本地自建SSH子进程，所有IO线程/selector退出，不碰远端业务进程。测试peer永不读stdin时仍按预算结束。
- Remote Python固定以-I -B启动，最小env，禁用户startup/pycache写入；loader精确长度/hash、固定moduleargv无外部代码/路径扩展。
- Go导入先完整验证普通非symlink/FIFO0600文件与全部envelope/entry绑定，再独占创建全新0700结果目录，拒绝覆写manifest/report；--out用capture目录下新的report子目录，不复用已有根。
- exit_code必填但允许null；整数-255..255，null无error或nonzero即使body为success也降级失败。collector_pid0..2^31-1仅线索，不自动豁免检测。整个capture时间窗口UTC/end>=start且<=10分钟，不把历史导入视为当前执行授权。
- SHA为预期artifact/capture元数据，不是远端可信来源证明；AI关闭，真实主机字段/argv/原始stderr不进入Git/模型或stdout。sourceauthunverified与内存Collector自身可能deleted-exe线索必须在报告说明。

## 2026-12-01 standard v2 extension

本文件原有 quick v1 试点契约和历史执行记录保持不变。为完成本次用户要求的同主机复测，新增标准 profile 的独立 v2 契约：`hostsec-memory-pilot-plan-v2`、`hostsec-pilot-capture-v2`，固定十个真实 Collector 模块（quick 七项、package_inventory、targeted_file_scan、log_analysis），policy 版本 1.1。虚拟 vulnerability_correlation、baseline_assessment 不伪装成远端 Collector，导入时生成 unavailable/UNKNOWN。

standard 日志包含固定文本源与 live `/usr/bin/journalctl` 适配；journalctl 只使用固定 24 小时 UTC、JSON、`--no-pager`、`--lines=2000` 和固定字段，达到上限或保留范围不明均为 PARTIAL。真实 standard 复测必须使用新 scan/attempt、重新计算 Collector SHA、独立私有输出目录，并保留旧 quick 结果作为历史证据。
