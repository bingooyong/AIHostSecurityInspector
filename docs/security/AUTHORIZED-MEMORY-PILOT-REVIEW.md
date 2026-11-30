# 单主机授权内存Collector试点独立审查

范围docs/implementation/AUTHORIZED-MEMORY-PILOT-PLAN。当前用户的单主机root只读例外由主会话管理，未转化为产品全局root或公网策略放宽。审查代理不访问目标、不读取私钥或真实主机数据、不执行内存投递；只审代码和本地无害测试。脚本和Go两个实施lane拥有代码，审查者仅写本文及专用review日志。

## 结论

A固定内存传输和B离线导入分别通过独立审查与定向验证；当前有界范围无待修复阻塞。主会话可以用已获用户明确授权、严格绑定目标/公钥/制品/期限的私有计划执行A，并在重建CLI后对其capture执行B。该结论不是远端来源证明、通用扫描权限、企业审批或MVP总验收。

真实目标执行与实际主机证据/报告由主会话另记，本审查没有读取这些内容或以模拟数据冒充实际结果。当前旧E2E端口冲突仍按主会话记录处理，未杀占用端口的用户进程或改变reuseExistingServer断言。

## 发现与修复

| ID / 等级 | 证据 / 影响 | 修复 / 验证 |
|---|---|---|
| MP-01 / 中，已修复 | Python原ID_RE允许scan_id/attempt_id首字符为数字，Go域与schema要求首字符字母；源代码可确认这种计划会远程执行后被导入拒绝。本审查未对旧实现进行真实远程复现 | 实施代理新增ENTITY_RE并同步固定REMOTE_LOADER，host_id保留专用模式。新增本地plan与mockloader负例；10项Python测试及Go跨域验证通过 |

审查者没有修改实现代码；此前提出的三路Pipe期限、单pin权威、无源证明/无PID排除、整包先验后写入等边界均在实现与测试中核对。

## A：固定内存传输

- 计划只接受严格单份JSON及精确字段；literal IP/端口/quick、稳定host_id、scan/attempt、安全标识、最长15分钟有效期、逐模块期限再检查。root例外是当前本地人工operator的明确任务配置，不是可由MCP/API自报的企业授权。
- 本地计划/identity引用/known_hosts/artifact有普通文件、非symlink、归属及权限校验；identity只检查元数据，不读取/输出私钥内容。known_hosts只允许精确单endpoint的ED25519公钥且预期指纹一致。制品最多8MiB、Linux amd64 ELF与SHA匹配。
- SSH argv固定/usr/bin/ssh、-F/dev/null、IdentitiesOnly/IdentityAgent=none/BatchMode、无密码交互、StrictHostKeyChecking、独占任务UserKnownHostsFile、GlobalKnownHostsFile=/dev/null、HostKeyAlgorithms=ssh-ed25519、DNS/UpdateHostKeys/ControlMaster/ControlPath/转发/TTY关闭；没有额外命令、代理、URL或路径参数入口。
- 固定远端/usr/bin/python3 -I -B -S loader只读精确制品长度和EOF、校验ELF/SHA，以memfd_create/write/fcntl seals/execve(fd,固定七模块argv,最小env)启动专用GoCollector。源码没有远端open/chmod/mkdir/unlink或shell扫描；mock OS只提供memfd类操作，断言seal后才exec。摘要不符、额外输入和未知模块在任何memfd/exec前拒绝。
- selectors并行处理stdin写入及stdout/stderr读取；8MiB输入即使子进程不读也不能在阻塞write绕过期限。stdout2MiB/stderr1MiB先截断并停止当前本地SSH，40秒transport/总300秒及计划期限适用；关闭/回收的仅是本操作创建的本地SSH进程，不处置远端业务进程。
- 输出目录新建0700、capture和私有stderr0600且独占文件不覆盖。stdout只有ID、模块计数、私有capture路径和字节数；假令牌和peer原文不回显。认证/Host Key失败停止后续连接尝试，未执行模块明确失败。
- loader本身不向远端路径写文件；SSH审计、读取atime和不可抢占内核IO等固有副作用仍存在，不称为绝对零主机变化或物理硬截止。

## B：离线capture到共同内核

- report-capture只读取本地文件，先检查24MiB普通非symlink/FIFO私有文件、唯一/精确字段/EOF、必填与null语义、期望host/scan/artifact摘要、UTC十分钟时间窗、quick/transport和closed模块集合，再新建0700输出目录。已存在输出拒绝，未通过输入不会创建结果目录。
- 条目要求exit_code字段（nullable）、truncated布尔、collector_pid整数0..2^31-1及固定错误码；重复模块、未知字段/大小写别名、重复JSON键、额外文档、非规范base64或超过2MiB均拒绝。encoded长度先限，再Strict解码并规范编码比对。
- null或非零exit、TIMEOUT/OUTPUT_LIMIT/SSH_FAILED和truncated各自影响结果，完整成功JSON也不能抵消传输失败。调用既有strict Collector consumer、EvidenceStore、Manifest/Verify、规则及报告内核；没有网络/进程/AI/provider调用或peer路径查询。
- 缺失模块生成unavailable/UNKNOWN证据，失败证据不能SupportsDetection，错误不得PASS。准确收到的完整JSON为Raw，Normalized状态独立；无效或截断数据不伪造完整raw/hash。fixture测试关闭重开SQLite后逐条核对host/scan/attempt、原字节/SHA和manifest。
- JSON/Markdown报告0600；CLI只返回统计/path，假令牌和完整argv只保留私有报告，不进入stdout或错误。AI disabled，ready三个标志始终false。
- collector_pid仅以不可信整数线索保留在本地报告limitations，不自动排除memfd产生的deleted-exe检测、不降低规则严重度。报告明确无源文件原始内容、无AV/YARA/漏洞工具执行、首次缺可信baseline和来源真实性未验证。

## 独立验证

日志docs/05-testing/evidence/authorized-memory-pilot/review；source hashes与最终结果在final-results.json，验证后源码未漂移。

| cwd | 命令/检查 | 实际结果 |
|---|---|---|
| 根 | python3 -B scripts/test_collect_authorized_pilot.py | exit0，10 tests，0.498秒；含无网络mock loader、实际无害本地进程的三路Pipe/超限/不读stdin/超时回收 |
| 根 | 两个Python源码compile(...,'exec') | PASS，不执行远端或写pycache |
| backend | go test -race -count=1 ./internal/orchestrator ./internal/cli | exit0，16.181秒；实际七fixture生成capture后导入共同证据/规则/报告，正反与隐私用例 |
| backend | go vet ./internal/orchestrator ./internal/cli | exit0，4.151秒 |
| backend | golangci-lint run ./internal/orchestrator/... ./internal/cli/... | exit0，0 issues，实施lint结束后串行执行 |
| 根 | Draft202012 schema及6项形状核对 | PASS；nullable exit仅表示形状合法，不表示执行成功 |

当前A/B有界操作可由主会话继续，不需要为普通本地收尾再制造确认。整仓27门禁、隔离端口E2E及实际主机扫描结果由主会话最终核对；本审查不把它们预写为PASS。MVP-43、平台身份、全进程堆/IO硬限额及双架构真实运行保持原未验收边界。

## 最终汇总与公开材料复核

后续正式verify.py新增pilot-transport后为28项门禁。审查者逐项核对quality-summary.json：28个唯一名称与当前verify.py配置集合完全一致，全部PASS/exit0，每项日志存在且明确exit=0，命令/cwd/退出码与所引用原始结果一致。214个verified-files源码摘要与当前文件逐一一致。本次仅复核既有运行证据，不声称重新执行了全部检查；记录见review/closeout-checks.json。

最终E2E日志明确两项测试通过。与原配置/测试比较，隔离patch仅修改端口、既有API query、配置/测试导入路径与固定本地Playwright/Vite调用及cwd；业务和安全断言未变，frontend跟踪文件无diff。原聚合失败与中间隔离失败日志继续保留，因此28项聚合通过不等于单次make check成功，也不证明真实主机完整检测通过。

公开匿名执行报告准确区分真实试点、fixture、质量门禁和未完成能力；没有把8 UNKNOWN/1 NOT_APPLICABLE解释为安全。审查者只读取公开材料，未读取实际主机capture/私有报告，真实主机计数和逐对象校验由主会话负责。对当时173个新增/修改的公开候选文件检查，目标IP与私钥标记零命中；没有发现主机原始日志、凭据或业务参数进入公开报告。此机械检查不是对所有可能敏感字符串的完备证明。

最终结论：本次固定内存传输、离线导入和工程收尾审查PASS，无新增阻塞缺陷；真实单主机试点范围与来源真实性、资源预算、平台身份、通用扫描和MVP总验收限制不变。历史阶段的27门禁记录保留其时点，不改写为28。
