# 2026-11-30 Collector / MCP 独立审查

审查角色：Trellis check，独立于两个实现代理。范围以 `docs/implementation/CONTINUATION-2026-11-30.md` 为准，基线 `7d10ffc`。本审查没有运行主机采集、SSH、扫描器或生产服务；不能作为 Linux 双架构运行验收。

## 结论

本轮窄切片的 Go 回归、编译类型检查、vet、lint 和三平台依赖树检查通过。Collector 具有独立命令入口，只链接五个项目包与标准库；MCP 超限输入在有界读取后终止流，尾随第二文档在业务分发前拒绝。未发现当前变更引入任意 Shell 或控制端命令跳转路径。

审查期间发现的构建/兼容性问题已反馈主会话修复。整体 MCP 仍为 PARTIAL，HOSTSEC-43 保持 BLOCKED；下述资源与取消证据保留限制不能被本次检查声明为已解决。聚合验证、制品摘要及最终验收由主会话保存在 `docs/05-testing/evidence/continuation-2026-11-30/`。

## 发现与修复

| 编号 / 等级 | 文件与复现 | 影响 / 修复证据 | 回归 |
|---|---|---|---|
| RC-01 / 低，已修复 | `backend/internal/collectorcommand/command.go`：lint 报 staticcheck QF1001 | 审查代理将允许字符表达式命名为 `allowed`，不改变允许字符；修后 lint 为 0 issues | 同包拒绝注入、控制字符、重复参数、未知命令、deep/IR 的测试继续通过 |
| RC-02 / 中，主会话已修复 | `scripts/build_release.py:source_tree_hash`：仅枚举 tracked 后直接 lstat；本轮删除 convert.go 导致 FileNotFoundError，未跟踪的新 Collector 源码不进入摘要 | 主会话改为 tracked + 非忽略 untracked 集合，删除记录显式编码；审查调用 source_identity 成功，返回真实 HEAD、dirty=true 与摘要 | 主会话构建脚本回归及聚合 cross-build；本审查未独立重跑完整 release |
| RC-03 / 低，主会话已修复 | 新 Collector 制品版本曾硬编码为 0.1.0；当前值虽一致，后续易漂移 | 主会话改为编译本机独立 Collector，仅执行安全 version 命令获取版本 | 主会话构建验证；不等于执行采集 |
| RC-04 / 低，主会话已修复 | `backend/internal/asset/record.go`：转换移动后 append 到 nil slice，使旧 cloneStrings 的空数组变成 nil | 主会话改为 append 到空非 nil slice，保持复制与空数组语义 | asset/domain race 测试通过 |
| RC-05 / 中，主会话已修复 | `scripts/check_collector.py`：最初只检查控制端本机依赖，未来 Linux build-tag 可能绕过该检查 | 补充 Linux amd64 与 arm64 的传递依赖检查；审查实跑均通过 | 本机116包，两个 Linux 目标各118包；均只有五个项目包，无第三方包 |
| RC-06 / 低，主会话已修复 | release 本机判定若使用 GOOS/GOARCH 会受交叉环境覆盖，可能尝试执行非本机产物 | 改为 Go 工具链的 GOHOSTOS/GOHOSTARCH；审查核对代码及 regression test，主会话执行两项 Python 回归通过 | `scripts/test_build_release.py` 覆盖交叉环境与新增/删除源码摘要；结果由主会话记录 |

RC-02 的失败条件由删除文件与原函数直接 lstat 路径确认；审查没有为重新制造失败而改回旧脚本。修复前后的 lint 退出码分别为1与0；其他修复由主会话实施，代码与测试分别核对。

## 未修复的已知限制

| 编号 / 等级 | 证据与触发条件 | 影响 / 后续建议 |
|---|---|---|
| RR-01 / 中，范围外 | `collectorcommand.run` 使用 json.Encoder Encode 后才进入 boundedBuffer.Write；JSON 编码器可先分配完整编码。既有 `collector/linux/rootfs.go` 使用 ReadDir(0)，MaxBytes 是单文件上限 | 2MiB 是输出上限，不是堆内存上限；4096记录与30秒 context 也不等于 IO 限速、目录枚举/聚合内存及压力硬限制。后续采集资源任务需在读取/聚合时计量并限制，加入大目录、特殊文件、压力和超时测试。不得因此启用 deep/IR 或将 limits.enforced 改成 true |
| RR-02 / 中，既有传输契约，范围外 | Collector context 取消/超时可写带失败状态的 JSON 后退出非零；`transport/ssh/client.go:Run` 在 session.Run 非零时返回 nil,error | SSH 调用方不会保留该 stdout。保持本次兼容行为，但不能声称 SSH 取消证据已经持久化；后续独立设计结果与传输错误双通道，覆盖超时、取消及部分证据完整性回归 |
| RR-03 / 低，API 限制 | MCP 在碎片边界检查 context；传入的任意 io.Reader 若已阻塞于 Read，Serve 不拥有其关闭权 | 当前测试证明读前/碎片间取消，不证明打断任意阻塞 Read。需要流所有者关闭输入或配置读取期限；不可用泄漏 goroutine 冒充可取消 |

这些限制在本轮没有通过弱化测试或制造成功退出隐藏。普通 partial/failed/not_available 的 typed Collector 响应仍保留真实状态，退出0只表示响应交付，不能解释为 Rule PASS。deep/IR 在 parser 阶段拒绝。

## 本审查实际验证

以下命令由审查代理执行，均使用当前工作区；完整聚合日志由主会话另存。

| cwd | 命令 | 退出码 / 观察 |
|---|---|---|
| 仓库根 | `go -C backend test -race -count=1 ./internal/collectorcommand ./internal/mcp ./internal/asset ./internal/domain ./internal/cli` | 0，五包通过；机械修复后重跑通过 |
| 仓库根 | `go -C backend vet ./internal/collectorcommand ./internal/mcp ./internal/asset ./internal/domain ./internal/cli` | 0 |
| backend | `golangci-lint run --timeout=3m ./internal/collectorcommand/... ./internal/mcp/... ./internal/asset/... ./internal/domain/... ./internal/cli/...` | 修复前1，修复后0，0 issues |
| 仓库根 | `python3 scripts/check_collector.py --deps-only` | 0；本机、Linux amd64、Linux arm64均通过 |
| 仓库根 | import build_release 后调用 `source_identity()` | 0；真实 HEAD=`7d10ffc960ba7fc8f75b4ada9231067e91551616`，dirty=true |
| 仓库根 | `git diff --check` | 0 |

Collector 测试通过注入 fake dispatcher 验证允许模块/架构/预算、取消、输出失败与拒绝路径，没有读取当前主机。MCP 测试验证1MiB前后边界、空白计费、超大无换行最多读取预算+4096、碎片与多帧、超限后不执行后续请求、尾随 JSON/垃圾不创建计划，以及已有授权/幂等用例。Go test 已包含编译和类型检查。真实 Linux 采集、SSH、双架构运行、企业身份/Runner/部署在本审查中均 NOT_RUN。

## 最终证据与 CI 配置复核

主会话完成聚合验证后，审查代理只读复核 `docs/05-testing/evidence/continuation-2026-11-30/retry-2/results.json`：状态 PASS，27项记录全部 exit_code=0/status=PASS，引用日志均存在。实际阅读 frontend-e2e.log，确认两个使用本地 loopback API/fixture 的 Playwright 用例通过；frontend-playwright-install.log 退出0。environment.json 指明本次最终门禁使用已有 Node24.14.0 与 Go1.27.4，进程级 PATH/GOPROXY 调整没有改锁文件或全局运行时。早期下载与 Node26 浏览器安装失败证据保留；Node24 使用同一已下载归档的提取耗时约2.98秒，不能把此诊断推断为所有 Node26 环境普遍缺陷。

聚合完成后的新增变更为 CI 配置与 `frontend/.nvmrc`。审查代理解析 YAML，核对 setup-node 的固定 SHA `249970729cb0ef3589644e2896645e5dc5ba9c38`、node-version-file=`frontend/.nvmrc`、npm cache-dependency-path=`frontend/package-lock.json`，以及 `.nvmrc` 内容24.14.0；退出0。缓存锁文件真实存在，Node步骤在执行聚合门禁前，Collector双架构制品已纳入 artifact 上传路径。官方 action 固定提交依据由主会话执行报告引用，本次复核不另作外部调研。

27项 PASS 是本机执行证据，CI新增配置只有静态与路径检查。没有重跑无变化的 Go/前端测试；未声称远端 GitHub Actions 已运行。Ubuntu Runner 的浏览器系统依赖与整条 CI 成功仍为 NOT_RUN，Linux交叉制品也仍不能替代目标运行验收。上述后续配置不改变当前代码切片审查结论与三项已知限制。
