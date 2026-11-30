# SSH失败证据与超时执行报告

日期2026-11-30；当前主控hostsec-master继续，基线7d10ffc，保留前轮独立Collector/MCP未提交变更。范围14/15/16/36/42，执行计划SSH-FAILURE-CAPTURE-PLAN与ADR-010；仅本地合成TCP/SSH服务、fake采集与临时SQLite，无真实主机采集/系统sshd/账号安装/生产或部署。

## 交付

| 内容 | 状态与行为 |
|---|---|
| 网络总预算 | IMPLEMENTED（本轮范围）RunCaptured的配置timeout覆盖拨号/手工握手/通道/命令，默认30s，短父deadline优先；取消关闭连接 |
| 输出与错误 | IMPLEMENTED（本轮范围）Stdout/ExitCode/OutputTruncated与error双通道；stdout/stderr有界，超限填满前缀并停止，不回传stderr；旧Run失败nil,error兼容 |
| 对端响应校验 | IMPLEMENTED（本轮范围）精确module/版本/字段、重复/大小写别名拒绝、单JSON EOF、时间/状态/数组/记录预算、peer raw_refs拒绝 |
| 原始与标准化 | IMPLEMENTED（本轮范围）完整有效stdout准确字节Raw，执行失败Normalized降级，来源unverified；无效/截断只记录失败元数据，失败不能支持检测 |
| 资产绑定 | IMPLEMENTED（lab范围）store/network前核对SSH address/transport/user/port匹配授权asset；principal/认证引用resolver及真实host身份验收不由此完成 |
| 取消收尾 | IMPLEMENTED（协作预算范围）当前/未开始模块元数据及manifest/Verify/List共用单一5s；压力分支续期已修复，实际慢步骤回归保留cancel+deadline，未继续扫描/规则/报告 |
| 完整性集成 | IMPLEMENTED（本轮范围）按Evidence汇总后更新状态；缺raw保持unverified且GetMetadata可读；norm篡改不被有效raw覆盖，DB/目录错误显式返回，不放宽领域双hash要求 |
| 验证/审计 | IMPLEMENTED（本地当前范围）实施retry-4和独立review/retry-2三个包race/vet/lint全部exit0；SC01/02/03均关闭，full-check27项全PASS，最终源码hash一致 |

## 证据与失败记录

新证据docs/05-testing/evidence/ssh-failure-capture-2026-11-30。implementation/before-timeout.log在旧代码复现：配置60ms，命令454ms仍成功，握手等待父450ms。初始lint失败记录保留，retry目录记录修复后结果。review/pressure-cancel-regression.log为隔离Go overlay的预期exit1：压力停止后首次pending Put取消，逐项刷新5s导致6.866s收尾且丢失cleanup deadline。不可将这些预期失败或历史结果混写为当前PASS。

## 剩余边界

网络context/连接关闭与本地5s协作预算不等于所有文件系统阻塞操作可抢占，不增加堆/IO全进程硬限制。磁盘失败可能留下孤立对象，错误如实返回，不保证全扫描证据原子保存。未收到完整有效原文不伪造raw/hash。host_id为控制端请求标签，strict known_hosts绑定所配key而不是主机输出真实性或已认证caller证明。此lab接口未接平台principal/AuthRef/KnownHostsRef resolver；deep/IR继续拒绝，ready=false。

总48节点及36 IMPLEMENTED/11 PARTIAL/1 BLOCKED不变；43等待真实双架构/多主机验收。远端CI已在代码提交ac6d307通过（见后续记录）；本轮真实SSH/生产/部署仍NOT_RUN。

## 当前代码与审查证据

八个Go文件：transport/ssh/client.go、client_test.go、failure_capture_test.go；orchestrator/inspect_local.go、ssh_capture.go、ssh_capture_test.go；evidence/manifest.go、manifest_test.go。没有新运行依赖或外部Result Schema字段。原始/标准化/错误能力仍由Go内核负责，非Skill提示词实现。

独立审查docs/security/SSH-FAILURE-CAPTURE-REVIEW.md：SC-01压力取消多段续期、SC-02测试Close lint、SC-03 normalized-only不可读/完整性覆盖均已修复。来源/状态断言包括：准确raw空白字节与SHA、Normalized failed/partial且SupportsDetection=false、untrusted peer/raw unavailable来源文案、错误私钥认证拒绝、endpoint不匹配无存储/派发、第一/最后模块取消后重开SQLite逐条GetMetadata七项可读、完整性清单、原cancel与append-only/cleanup deadline联合错误。

新旧回归日志分离：旧timeout两失败，旧完整性两失败，压力预算复现exit1；当前实施retry-4及审查retry-2均exit0。规则/工具/AI/报告在取消收尾路径不执行；源一致性与完整gate结果需以full-check/results.json和final-checks.json为准。

## 最终本地验收

full-check/results.json记录27/27门禁PASS，聚合进程exit0。命令从根执行，进程级选择现有Node24.14.0与模块代理，后端Go1.27.4：`PATH=<existing Node24 bin>:$PATH GOPROXY=https://proxy.golang.org HOSTSEC_EVIDENCE_DIR=docs/05-testing/evidence/ssh-failure-capture-2026-11-30/full-check make check`。实际cwd/命令/退出码/时间均在各log/results；verified-files.json记录本轮Go、脚本、Schema、CI源码摘要，final-checks确认没有测试后代码漂移。

覆盖gofmt、mod verify、vet、全仓race、lint、AST边界、Collector本机/Linux双架构依赖、安全命令进程、CLI/Schema、前端安装/lint/typecheck/单测/build、Playwright浏览器及2条真实loopback E2E、未来契约形状、DAG/来源、govulncheck、SBOM、release回归和四Linux制品、diff。未来Schema形状与Linux交叉编译仍不是对应业务/双架构运行验收。Go govulncheck扫描0可达/0导入包命中，模块级GO-2026-5932公告继续按R18保留不可达说明，不宣称组件无风险。

final-checks.json还验证原V1/bootstrap/layout历史字节无变、测试服务18080/4173无残留；环境版本在environment.json。所有新证据独立目录，初始lint与预期失败未覆盖。README/PRD/SDD/spec/ADR010、风险R16/R20、DAG完成证据及相关任务meta同步，交付计数未提高。

收尾采用既有用户Git授权将本轮与前轮可追溯变更提交并推送；具体commit/远端状态以Git实际结果和会话日志为准，不把本报告中的意图写成已发布。hostsec-master仍in_progress，43仍BLOCKED，后续优先资源读取/内存/IO硬预算及MCP协议与平台身份PARTIAL缺口；真实环境验收需实际授权主机/发行版/架构证据。

## 推送后的新增供应链事实

工作提交25428b2与会话提交ac6d307已推送main，GitHub触发质量门禁run46439054356；实际结果已核对为success：Ubuntu24.04的27项配置门禁全部PASS（含两条loopback E2E），证据见remote-ci-46439054356.json。此结论精确绑定ac6d307；后续只有文档/告警盘点变动，不将旧run冒充新提交run。推送响应另报告15项npm开放告警，已用只读Dependabot API及锁文件核实（1critical/3high/10medium/1low，全部dev依赖）；固定Go扫描不覆盖这些告警。来源清单dependency-alerts-2026-11-30/open-alerts.json、R21与FRONTEND-SUPPLY-CHAIN-PLAN已登记，整改/门禁扩展PLANNED，下一切片先处理已确认critical/high；不因dev依赖就忽略风险，不自动合并PR或修改锁文件。
