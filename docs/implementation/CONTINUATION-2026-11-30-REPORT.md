# 2026-11-30 同步与续做执行报告

## 基线与范围

工作区同步前干净；git pull --ff-only origin main由eaffa02同步至7d10ffc960ba7fc8f75b4ada9231067e91551616（PR6）。最新DAG48节点：36 IMPLEMENTED、11 PARTIAL、1 BLOCKED。不重做已落地WP1/Collector/规则/证据/AI/本地平台切片；本轮按现有03/14/30/42推进固定入口与输入资源边界，未扩展授权主机、生产、部署或依赖版本。实施计划见CONTINUATION-2026-11-30.md。

## 已实现变更

| 范围 | 状态 | 文件与行为 |
|---|---|---|
| 固定Collector入口 | IMPLEMENTED（本轮范围） | backend/cmd/hostsec-collector与internal/collectorcommand；固定模块/参数、quick/standard、身份/版本/重复flag校验；严格SSH_ORIGINAL_COMMAND；移除控制端basename特殊跳转 |
| 依赖隔离 | IMPLEMENTED（本轮范围） | domain/host.go保留纯模型，asset/record.go转换DTO；scripts/check_collector.py检查本机和Linux双架构依赖，拒绝平台/AI/DB/SSH/第三方及HTTP/exec |
| MCP输入修复 | IMPLEMENTED（本轮范围） | internal/mcp先分片预算后trim，超限立即结束，无无限排空；strict单JSON且EOF，尾随数据不执行业务 |
| 构建与门禁 | IMPLEMENTED（代码） | 专用双架构Collector制品、版本/ELF/摘要记录、GOHOSTOS/GOHOSTARCH本机测试、dirty源码含新增/删除；Makefile/CI新增依赖/进程与release回归 |
| CI运行环境 | IMPLEMENTED（配置；远端NOT_RUN） | frontend/.nvmrc固定24.14.0；官方SHA固定setup-node v6及npm锁文件缓存，配置路径/版本与本地已验证运行时一致 |
| 规范与审计 | IMPLEMENTED（文档） | entrypoint-boundaries spec、ADR-009、Collector/MCP SDD、目录/README/AGENTS、独立CONTINUATION审计 |
| 整仓验证 | IMPLEMENTED（本地本轮范围） | retry-2全部27门禁PASS/exit0；含Go race/vet/lint、CLI/Schema、前端lint/typecheck/单测/build/2条真实loopback E2E、漏洞/SBOM、release回归/四Linux制品；前两轮失败日志保留 |

## 验证索引

新证据目录docs/05-testing/evidence/continuation-2026-11-30。results.json为首轮失败；retry-1/results.json为浏览器安装超时；retry-2/results.json为已有Node24.14.0下完整重跑结果：PASS，27/27门禁退出0。CI配置随后增加Node版本固定，仅作静态/路径验收，见final-checks.json；没有重复运行无关Go测试。

release/result.json单独构建已退出0，四Linux制品ELF/摘要与CLI可重复构建/版本注入通过；新Collector制品约5MB，完整CLI约21–23MB。浏览器诊断和Node24安装见browser-diagnostic、browser-node24，E2E两例使用真实loopback服务和fixture、不连接目标主机。

mcp-before-regression.log使用7d10ffc原始server.go的Go overlay，不修改工作区，预期exit1：旧代码对8MiB无换行无界读取，尾随对象/垃圾仍执行业务；strict只解第一份JSON。当前实现相同回归由unit-race门禁验证。collector-dependency-negative.log注入net/http的Go overlay预期exit1，证明依赖门禁实际拒绝危险import；工作区源码不改。独立审查见docs/security/CONTINUATION-2026-11-30-REVIEW.md。

依赖检查：govulncheck退出0，0可达漏洞/0导入包命中；模块级仍有GO-2026-5932（x/crypto OpenPGP）公告，当前路径不调用，不称为组件无风险，不擅自升级。记录于风险R18。

## CI固定依据与环境

官方actions/setup-node v6解析SHA为249970729cb0ef3589644e2896645e5dc5ba9c38；[固定版本README](https://github.com/actions/setup-node/blob/249970729cb0ef3589644e2896645e5dc5ba9c38/README.md)支持node-version-file与npm cache-dependency-path；[action.yml](https://raw.githubusercontent.com/actions/setup-node/249970729cb0ef3589644e2896645e5dc5ba9c38/action.yml)运行时Node24，Runner需至少v2.327.1。本地测试运行Go1.27.4/Node24.14.0，工具固定版本与进程环境见environment.json。Node26诊断、420s超时及后续成功安装均保留，不升级package-lock或全局运行时。

远端CI尚未执行：新增setup-node配置及Linux runner下Playwright所需系统依赖仍须由远端作实际验收。本机Chromium运行成功不证明Ubuntu镜像环境。制品manifest的source_commit为7d10ffc且dirty=true，source_tree_hash为构建时工作区快照；不是已提交发布。

## 剩余缺口与下一切片

1. MCP保持PARTIAL：本次不是HTTP协议/平台身份/企业端到端完成，notifications/catalog等协议补全仍需后续契约细化。
2. HOSTSEC-43保持BLOCKED：未执行本轮真实Linux/SSH、双架构/多主机巡检、企业授权与资源验收。交叉构建不代替运行。
3. 输出2MiB不是堆硬上限，MaxBytes为单文件读上限；ReadDir与聚合内存/IO/压力守卫、阻塞文件系统取消仍需有界读取资源任务。deep/IR继续拒绝，limits.enforced=false。
4. SSH非零退出会丢弃stdout；context取消/超时需编排端独立保留失败元数据，后续设计双通道结果/错误契约。
5. MCP任意阻塞Reader须由流所有者关闭或期限控制，context仅能在读前/分片间取消。

下轮优先为这些PARTIAL项建立有界实施计划，保持DAG已有依赖与验收；没有新授权时不运行lab_sshd.sh、真实主机采集、安装账号/扫描工具或部署服务。当前源改动尚未提交/推送，本报告不等于发布。

## 最终收尾

原始V1、bootstrap、layout-migration历史证据未变；48节点及36 IMPLEMENTED/11 PARTIAL/1 BLOCKED保持。当前主控任务in_progress，不归档未完成MVP。新增/修改文件分类见本报告表及git工作区，最终源摘要、CI固定静态检查、基线和git diff --check结果由final-checks.json记录。所有真实主机/SSH/双架构运行、部署/发布与远端CI均NOT_RUN；当前没有待确认的本地实施动作。
