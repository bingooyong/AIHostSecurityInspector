# 2026-11-30 同步后续做：Collector入口与MCP输入边界

基线：main已由eaffa02快进同步到7d10ffc（远端PR6合并）；工作区同步前干净。当前DAG为36 IMPLEMENTED/11 PARTIAL/1 BLOCKED，以最新代码/证据为准，不重复旧HOSTSEC-04切片。用户要求更新代码后按既有Trellis继续；以下属于03/14/30/42既定命令、依赖、资源与安全契约的有界落实，不新增任务或外部环境。

## 当前证据与行为差距

1. backend/cmd/hostsec/main.go通过argv[0]重命名处理hostsec-collector，但仍import完整cli与SSH transport。cli链接API/Analyzer/SQLite等控制端模块；固定Collector被分流到全量CLI，与REPOSITORY-LAYOUT中的窄依赖契约不符。需要真正独立backend/cmd/hostsec-collector，限制固定collect参数，不能由SSH_ORIGINAL_COMMAND跳转api/preflight/inspect等控制用例。
2. backend/internal/mcp/server.go先ReadBytes整行，后检查1MiB，超大无换行输入先分配无界；顶层只Decode一次，忽略尾随第二份JSON。MCP工具与授权功能保持，只使超限/多文档拒绝及时且确定。

## 范围、所有权与顺序

- Collector实现代理：独占新cmd/hostsec-collector与internal/collectorcommand（纯命令解析/输入合同/采集dispatch），cmd/hostsec/main.go移除argv0特殊执行路径，必要cli的collect分支委托同一parser；无复制规则/采集逻辑。只支持quick/standard且符合已有模块范围，deep/IR缺审批入口拒绝；固定module白名单、ID/版本、单次参数和JSON输出、context/timeout。测试注入/未知/控制端命令/取消，不采集当前Mac。所有Go在backend，不新依赖。
- MCP实现代理：独占internal/mcp，先补回归，修有界分帧和严格单JSON；不扩notification/catalog或工具API、不接IdP。用计数Reader/小片段/超大无换行/第二文档负例证明预算与无副作用。
- 主会话：构建/产物/collector依赖门禁、文档/spec/任务meta与正式新证据。新增collector独立binary的传递依赖检查（禁止cli、api、app、analyzer、storage、数据库、SSH/HTTP client）。审查现有release脚本本机Darwin错误运行Linux产物的问题，仅修平台判定/新制品必须路径；不更改既有release v1格式或触发发布。
- 独立check：全切片接口/安全/回归/真正依赖树，主会话最终测试并记录命令/cwd/exit/范围。

## 兼容、验证与界限

保留hostsec现有离线/实验室功能、doctor false/exit1、scan与mcp serve拒绝、MCP十工具与授权。原实验室重命名完整CLI不再作为Collector部署方法，安装专用artifact；不执行lab_sshd.sh、不创建账号或安装工具。Parser测试可用无害fake dispatch；真实当前主机采集仅后续明确授权lab。跨编译不是双架构运行。

本轮验证新目录docs/05-testing/evidence/continuation-2026-11-30。目标：Go race/vet/lint、Collector输入与transitive deps、MCP预算/单文档/既有用例、CLI Schema/布局/DAG/来源、双Linux产物与摘要；前端若全门禁需要npm依赖按现有锁文件在工程内安装，不升级依赖。历史bootstrap/layout及远端实验室日志保留字节。MCP整体继续PARTIAL，43仍BLOCKED，不借安全修补关闭企业验收。

回滚仅本切片文件改动，不删历史数据或撤销用户/其他代理修改。最终状态与测试结果另附本轮报告；本计划不声称测试已通过。

## 集成发现与兼容修订

- domain.HostRecordFromAsset只有内部测试消费者，却使domain传递导入asset/YAML；转换迁至asset.HostRecordFromAsset，HostRecord留domain/host.go，保留空集合与复制语义并补回归。
- release脚本原来只判断GOARCH；修为GOHOSTOS/GOHOSTARCH并构建本机版本验证程序，Linux交叉制品不执行。source_tree_hash原只枚举跟踪文件且删除时lstat失败；新增未忽略文件与删除标记，dirty仍如实标记。加入真实临时Git仓库回归，不修改主仓库索引。
- collect复用受限parser后必须显式--profile；原完整CLI曾默认quick且接受重复flag，现在缺省profile/重复flag拒绝。SSH生成器本来显式携带profile，原受控调用不受影响；调用方需要按新明确签名传参。
- 实施/检查已由两个trellis-implement和独立trellis-check代理分工；主会话拥有集成、正式门禁、spec/ADR与状态，不擅自重跑实验室。
- 首轮聚合vet因模块源下载超时失败，保留原日志；retry-1重试结果单独记录。依赖版本、全局代理不变。

## 验证暴露的Node运行环境修订

Node26.8.1与锁定Playwright1.56.1解包/清理兼容失败；同一下载包及相同解包库在机器已有Node24.14.0临时目录2.98s成功。选择已有Node24的进程PATH后完成官方浏览器安装，不升级依赖/全局Node。既有CI未固定Node，42质量门禁范围内补固定经实测的24.14.0与npm锁文件缓存；官方setup-node动作SHA/参数须实时核实，再独立核对配置。失败日志保留，不将超时隐去。全部本地门禁使用Node24重跑；远端CI仍NOT_RUN。
