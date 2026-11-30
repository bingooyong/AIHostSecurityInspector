# Collector线协议兼容独立审查

范围：docs/implementation/COLLECTOR-WIRE-COMPATIBILITY-PLAN、ADR-011与当前hostsec-master。基线1934ed4。审查只运行本地fixture与临时证据目录，没有目标主机网络/SSH、认证、上传或主机采集；未修改实现代码。实现代理拥有代码，审查者只写本文与专用review日志。

## 结论

当前有界修复审查PASS，未发现待修复代码问题。修复的是实际Collector输出与严格控制端之间的协议兼容，不是公网/root执行能力或MVP总验收。此前合成SSH响应手写空引用，未覆盖实际producer；本轮用七个真实Linux模块的无害rooted fixture补齐验证。

## 发现与已修复证据

| ID / 等级 | 实际路径与复现 | 修复与回归 |
|---|---|---|
| WC-01 / 高，已修复 | Linux readText把源路径作为RawRefs，七quick模块赋值后standalone直接序列化；decodeSSHCollector拒绝任何非空raw_evidence_refs。实现前实际七模块fixture全部成为failed、captured=0，见implementation/before-real-fixture-wire.log（预期exit1） | collectorcommand.EncodeWireResult只在独立线协议出口清空引用，复制warnings并追加固定来源限制，production run实际调用此函数；decoder继续拒绝peer伪造ID。实际七模块经同一生产函数、严格capture、Evidence/Manifest、关闭并重开存储、OpenRaw及SHA核对通过 |
| WC-02 / 验证环境问题，已恢复 | 独立lint与实施代理lint并行，首轮exit3明确parallel golangci-lint is running；没有代码诊断 | 原lint.log保留；等待实施lint结束后独立串行重跑lint-retry-1.log，exit0、0 issues。没有关闭linters、删除断言或覆盖失败日志 |

源路径提示不是控制端Evidence ID，也不是原始源文件内容。清空此字段避免声称尚未生成的证据对象；接收端保存完整Collector JSON为准确收到的结构化capture Raw，仍不证明源文件原字节或失陷主机输出真实性。

## 实际核对

- EncodeWireResult实际被run调用，未出现仅为测试另造可通过编码器的情况；CLI collect复用同一run链路。
- Linux模块/strict SSH decoder/SSH policy/loopback守卫源码hash与审查前一致；没有为了通过fixture移除root/公网/Host Key/参数/证据引用拒绝。
- 编码替换副本RawRefs为空非nil数组，复制warnings backing slice，不修改模块原结果或记录/状态/版本/时间。canary及输入JSON前后对比、完整结果对比、再次编码幂等测试通过。
- 固定warning明确source path hints未导出/source file bytes未保存，即使无源提示也表达此能力限制。195原warnings+标记=196可编码；已有标记的196条可编码且不重复；196条无标记导致197时明确拒绝，不静默截断覆盖信息。
- 原2MiB编码上限保持；超限、不可JSON编码对象返回nil/error，不写半份JSON；取消、失败结果和safe command既有回归通过。此上限不是JSON编码过程堆内存上限。
- 新TestQuickCollectorWireResultsReachControllerEvidence实际调用policy七模块与linux.CollectModule(rooted fixture,false)，先断言实际RawRefs/Records非空，再经生产EncodeWireResult及collectOverSSHResult。原success/partial状态与records保持；每模块还篡入peer Evidence ID并确认严格拒绝。
- 每模块保存到真实临时SQLite/对象目录，BuildManifest后关闭重开，Verify/GetMetadata/OpenRaw核对完整wire字节与SHA、collection状态和unverified source authenticity。没有以纯内存或手写空refs结果冒充生产链路。
- 新SDD、entrypoint-boundaries、ssh-failure-capture及ADR-011已同步这一区分；主会话负责最终执行报告与整仓27门禁。

## 验证

日志目录docs/05-testing/evidence/collector-wire-compatibility/review，真实命令/cwd/退出记录在各log和final-results.json。初次lint竞争失败没有覆盖。

| cwd | 命令 | 实际结果 |
|---|---|---|
| backend | go test -race -count=1 ./internal/collectorcommand ./internal/orchestrator | exit0，两个包通过；包含七模块真实fixture round-trip及原取消/压力持久化回归 |
| backend | go vet ./internal/collectorcommand ./internal/orchestrator | exit0，含Go编译/类型检查 |
| backend | golangci-lint run ./internal/collectorcommand/... ./internal/orchestrator/... | 首次竞争exit3；串行重试exit0，0 issues |
| 仓库根 | python3 scripts/check_collector.py --deps-only | exit0，本机116包、Linux amd64/arm64各118包；仅五个项目包，无第三方依赖 |
| 仓库根 | python3 scripts/validate_baseline.py | exit0，48节点、22份原始来源、67本地链接 |
| 仓库根 | git diff --check | exit0 |

整仓27门禁由主会话运行并最终记录，本审查未代替该聚合结果。真实目标登录/主机采集、artifact部署、双架构真实运行、完整源文件取证、全进程RSS/IO硬限额均未在本次审查执行或完成。非root巡检账号的具体绑定及单公网目标执行前置由主会话按真实用户授权处理，不由本地兼容修复推断。现有doctor/scan readiness和HOSTSEC-43未因本修复被提升。
