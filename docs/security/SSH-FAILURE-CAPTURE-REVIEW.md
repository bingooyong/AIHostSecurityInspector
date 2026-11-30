# SSH失败捕获与取消证据独立审查

日期2026-11-30；范围为HOSTSEC-14/15/36/42的当前SSH-FAILURE-CAPTURE-PLAN、ADR-010与ssh-failure-capture spec。基线HEAD为7d10ffc，包含先前独立Collector/MCP切片的共享未提交改动；本审查没有回退或覆盖它们。审查者只写本报告与专用review证据，代码修复由实现代理完成。

## 当前结论

本轮有界切片独立审查通过，未发现尚未修复的当前阻塞。审查发现的取消预算、测试lint和证据完整性状态问题均已由实现代理修复，并通过独立三包race/vet/lint。原失败日志保留，没有弱化领域双摘要约束或把取消转为成功。整仓27门禁由主会话执行，整体MVP/真实主机验收不属于本报告。

## 发现与证据

| ID / 等级 | 位置与复现 | 影响 | 修复与回归 |
|---|---|---|---|
| SC-01 / 中 | inspect_local.go的资源压力停止分支在一次ctx.Err检查后，逐项调用persistLocalModule；每项重新创建5s脱离父取消context。Go overlay追加独立测试，req.Now在首条pending Put时取消并模拟450ms本地步骤 | 7个待保存模块与后续manifest获得多段新预算；实测6.866s、16次Now调用，返回仅context.Canceled而无cleanup deadline。违反取消收尾单一预算约束 | 已修复：压力停止分支全部pending共用一个cleanupCtx，取消后交接未写部分而不重试已写ID；永久TestPressureCancellationDoesNotRenewCleanupBudget通过。修前review/pressure-cancel-regression.log预期失败exit1，修后review/retry-2/race.log退出0 |
| SC-02 / 低 | 新增ssh_capture_test与failure_capture_test中6处defer Close未显式处理，lint errcheck报错 | 质量门禁失败 | 实现代理改为显式忽略Close错误；独立lint重跑exit0。原lint.log保留，修后lint-after-implementer-close-fix.log |

额外覆盖建议已落实：重开证据库显式断言原始SHA-256、RawSummary、固定来源警告与Result limitations；错误认证私钥的合成SSH用例拒绝执行/输出/exit status；cleanup失败同时匹配context.Canceled与storage.ErrAppendOnly。原始字节（含空白）、失败标准化状态、SupportsDetection=false、清单及7模块取消结果均有断言。

## 新发现的跨层问题

SC-03 / 中：取消后未开始模块没有raw/hash，仅有normalized对象。既有evidence.Store.Verify对每个通过hash的对象调用MarkIntegrity(..., verified)，因此将缺raw的Evidence也设成verified；domain.Evidence.Validate却要求verified时具备原始和标准化双hash。新取消链路重开Store后GetMetadata("evidence-process-inventory")返回INVALID_CANONICAL: verified integrity requires hashes，即使List/VerificationReport.OK看似成功。隔离Go overlay回归0.07s复现并exit1，日志review/cancel-metadata-regression.log。已修复：Verify先完成所有对象核验，再按Evidence聚合一次状态；原始或标准化对象任一失败保持failed，后续正确对象不能覆盖。缺少raw/hash的元数据保持unverified，同时manifest所列对象可整体校验通过。MarkIntegrity与ReadDir错误传播。新增两次Verify+重开GetMetadata和标准化篡改/后续raw正常回归；编排取消测试逐条GetMetadata读取7个模块，不再仅使用List。实现代理保存了原Verify下这两项回归的实际失败日志before-integrity-aggregation.log。

## 已核对的契约

- Run保持失败nil,error，RunCaptured明确输出与错误可同时存在；连接期限和context关闭覆盖手工NewClientConn、session建立及运行，不再仅依赖ClientConfig.Timeout。
- stdout/stderr分别有界，超限填满前缀并关闭连接；session.Run等待输出copier结束再快照。错误组合保留取消/deadline/ErrOutput/远端ExitError，stderr文本不进入返回的CommandResult。
- 响应先限制总体字节，递归深度最多32，拒绝重复对象key、额外JSON和大小写别名；要求精确module/current version、有序时间、非nil数组、空peer raw_refs、coherent status/completeness。peer warning最多196，为本地固定警告留出Evidence200条上限。
- 非零或传输错误伴随完整有效JSON时，Raw保存收到的准确字节，Normalized降级到failed/timeout/cancelled，不能用作SupportsDetection；无效或截断输出仅保存本地失败元数据。Hash/manifest不证明对端来源真实。
- SSH配置在store.Open前核对选中授权资产的transport/address/user/port；deep/IR仍拒绝，strict known_hosts、loopback和非root限制保持。主机身份/调用者/引用解析未被本次修复冒充平台认证。

## 验证范围

初次独立命令记录于docs/05-testing/evidence/ssh-failure-capture-2026-11-30/review：race/vet/lint均以backend为cwd，真实退出码与日志保留。压力取消复现使用Go overlay，没有修改工作区源码；使用fake collector、临时SQLite和合成资产，没有读取当前主机根文件或运行系统sshd。

尚未运行真实SSH实验室、Linux双架构/多主机、生产或远端GitHub CI。配置5s是协作式context预算，不保证OS阻塞fsync/损坏磁盘可被物理抢占；中途持久化失败可能留下孤立对象，不能声称原子保存全部证据。本次不增加全进程RSS/IO硬限制或deepscan readiness。

## 最终独立验证

| cwd | 命令 | 退出码 |
|---|---|---|
| backend | `go test -race -count=1 ./internal/transport/ssh ./internal/orchestrator ./internal/evidence` | 0；9.83s，含压力取消预算回归 |
| backend | `go vet ./internal/transport/ssh ./internal/orchestrator ./internal/evidence` | 0；包含Go编译/类型检查 |
| backend | `build/tools/golangci-lint run --timeout=3m ./internal/transport/ssh/... ./internal/orchestrator/... ./internal/evidence/...`（工具实际使用绝对路径） | 0；0 issues |
| 仓库根 | `git diff --check` | 0 |

精确命令、elapsed、退出与输出见review/retry-2/results.json及对应日志。初次lint失败与两项隔离复现均未覆盖。审查者未直接修改Go代码；SC-01/02/03由实现代理修复后独立复核。

完整范围交互核对：独立Collector main/collectorcommand、MCP server与Collector依赖门禁脚本的SHA-256与上一切片final-verified-files.json完全一致；这些旧范围没有因SSH修复重新接入平台依赖。旧27门禁只是变更影响对照，不能替代主会话本次整仓验证。

## 剩余限制（未修复，非本轮完成声明）

1. 本地5s是协作context预算；不能抢占OS阻塞fsync/损坏存储，写对象再登记DB仍可能留下可恢复孤儿对象。本次只保证明确错误、不重试同ID与不假称完整保存，没有引入事务式文件系统。
2. host_id仍为控制端请求标签；AuthRef/KnownHostsRef resolver、已认证caller principal及恶意主机来源证明不由此lab API完成。严格hostkey与资产endpoint绑定降低误投风险，不证明失陷主机输出真实。
3. 没有真实SSH/主机数据、Linux双架构/多主机或远端GitHub CI运行；Go内建临时SSH/TCP服务只是合成网络协议测试。资源硬限制、deep/IR审批与企业MVP总验收仍不能据此关闭。

## 整仓验收证据最终复核

主会话完整执行后，审查代理只读核对full-check/results.json：27项均PASS、exit_code=0，所有引用日志存在。实际阅读frontend-e2e.log，两条真实loopback API/fixture端到端测试通过（3.5s），没有连接真实目标主机。Go/scripts/Schema/CI等verified-files.json记录的源码摘要仍全部一致，无验证后代码变更；本轮独立定向检查和主会话整仓结果相互一致。

final-checks.json状态PASS：基线48节点/22原始来源/67文档链接；历史V1、bootstrap、layout-migration无改动；git diff --check退出0；loopback测试端口18080/4173查询无监听（lsof退出1为空结果，不是测试失败）。本次27门禁覆盖当前未提交Collector/MCP和SSH/Evidence等全部改动；旧切片摘要对照没有替代当前运行。

最终结论：当前有界代码切片PASS，无待修复代码发现。仍不宣称远端CI、真实SSH/主机、Linux双架构/多主机或企业身份/MVP总体验收完成；上述范围限制保持，HOSTSEC-43不得因本报告解除BLOCKED。审查代理未提交或推送。

## 推送后事实的最后文档复核

2026-11-30，主会话提供只读GitHub run/Dependabot API结果后，审查代理只从仓库证据复核，没有重新查询网络或运行测试。remote-ci-46439054356.json绑定ac6d307972d702ccb12b650347996a1c919a0c28，run结论success、两条读取命令exit0、27条唯一配置门禁PASS；Ubuntu24.04上当前配置门禁已有实际远端成功记录。这只适用于该提交，不适用于随后文档提交，也不等于真实主机采集/双架构运行或npm告警整改通过。

open-alerts.json记录15项npm开放告警，严重度1critical/3high/10medium/1low与明细一致。逐项locked_candidates/affected_lock_entries路径、版本、dev字段与package-lock核对通过。盘点最初误取minimatch根3.1.5，已修正为typescript-estree下嵌套9.0.9受影响，根3.1.5不在该公告范围；其他包分别@vitest/mocker4.0.8、vite7.2.4、vitest4.0.8。计划明确盘点IMPLEMENTED、修复/门禁扩展PLANNED，没有升级依赖或关闭告警。

package.json的vitest run没有启用UI；这只是当前配置观察，不能推断所有利用路径不可达。报告已将0可达扫描明确为Go govulncheck，不能替代npm漏洞策略。文档补充复核PASS，无剩余文档修正项；15项开放依赖风险仍作为下一切片输入，不能因dev标记或27门禁成功忽略。
