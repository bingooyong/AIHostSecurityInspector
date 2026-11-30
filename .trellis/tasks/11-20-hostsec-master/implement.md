# 主控实施计划

1. IMPLEMENTED：读取来源、盘点环境、建立来源manifest。
2. 补齐需求/SDD/ADR/安全/测试与DAG，验证无环、路径和状态。
3. 审查首切片设计后 start HOSTSEC-03A，Trellis implement独立实现，check独立复核。
4. 执行本地测试/Schema/安全/漏洞/SBOM/双架构构建，记录真实日志和限制。
5. 更新状态、风险、README和执行报告；不把MVP整体标完成，不执行生产扫描。

## 当前执行切片：多工程目录
依LAYOUT-MIGRATION-PLAN先锁定行为，再迁移backend工程与构建/CI、同步文档/DAG/spec，独立check及验证，细化WP1近期任务；当前DAG为49节点，业务实现状态必须真实。

本轮用户追加：系统更新AGENTS.md作为工程治理入口，保留Trellis托管块字节；规范位置为.trellis/spec/backend/go，实际配置backend包/go层，目录与AGENTS/spec加入验证。

本轮收尾：目录迁移/AGENTS/spec更新和WP1细化已完成，16门禁PASS+独立审查；见REPOSITORY-LAYOUT-REPORT。03/42完整任务仍PARTIAL，后续04为下一切片。

## 2026-11-30续做
同步main=7d10ffc后执行CONTINUATION-2026-11-30：独立Collector窄入口/依赖树、MCP有界单JSON输入，保留当前产品和实验室权限边界。

2026-11-30集成补充：独立Collector/MCP切片完成代码与独立check；旧MCP overlay回归预期exit1、危险HTTP import门禁预期exit1。首次聚合vet下载超时保留，retry-1继续验证；不得将总MVP标完成。后续事实与门禁以CONTINUATION-2026-11-30-REPORT及其证据为准，替代上文“下一切片04”的历史指引。

2026-11-30验收：retry-2在Node24.14.0下27门禁PASS（含2条loopback E2E），旧下载/浏览器超时保留。CI固定对应Node与官方action SHA，仅配置静态验证，远端NOT_RUN。独立审查与最终记录见CONTINUATION报告；总DAG状态保持36/11/1，后续切片优先资源/SSH取消证据/MCP契约缺口，43保持BLOCKED。

## 当前切片：SSH失败证据
用户继续后依SSH-FAILURE-CAPTURE-PLAN实现配置总超时、结果/错误双通道、严格Collector响应与有界取消证据收尾。仅本地合成服务/fixture，无真实主机/系统账号操作；43保持BLOCKED。

2026-11-30 SSH集成审查：独立check复现压力分支预算续期及缺raw被Verify错误提升/篡改覆盖；必要扩展16在manifest按证据聚合，原domain约束保持。实施retry-4/独立review retry-2三个包race/vet/lint绿，完整27门禁运行中；报告/最终hash为当前验收来源。

SSH最终：full-check27门禁PASS，final-checks源hash/历史保护/端到端测试进程清理通过。spec/ADR/PRD/SDD/风险/任务证据已同步，43保持BLOCKED。按既有Git授权提交推送可追溯本轮变更，主控不归档；后续切片包括资源读取/聚合限制、MCP协议缺口和系统日志审计。

推送后补充：GitHub实际提示15项前端npm依赖告警，API+lock核对已完成；告警盘点/风险R21已落盘，整改PLANNED并调整下轮优先级为FRONTEND-SUPPLY-CHAIN-PLAN。当前源码与lock未变，27门禁只按声明范围解释；远端run46439054356状态另核对。

2026-12-01规划纠偏：复核真实160试点后确认仅采集安全日志配置状态，没有读取/分析auth、sudo、auditd、journald/syslog事件。原设计把log_analysis错误放在deep，且没有独立DAG节点；这与标准主机巡检和R03不一致。新增HOSTSEC-46，要求standard包含有界日志事件审计，deep只扩大时间窗/事件类型/跨源关联；在46完成前不得宣称MVP日志覆盖。

2026-12-01实现推进：HOSTSEC-46已实现固定文本源和live `/usr/bin/journalctl` 适配，standard pilot v2固定10个真实Collector模块，新增确定性 observations sidecar；保留journald留存/轮转、原始日志未保存、工具/漏洞未运行和双架构/真实160复测限制。HOSTSEC-46交付状态仍PARTIAL，不能以fixture/race代替真实主机验收。

## 真实用户主机只读试点收尾
用户明确root只读覆盖本次单主机，固定公钥/制品摘要的内存Collector7模块真实执行，原始数据仅本机私有；Go report-capture沿用证据/规则/报告，结果PARTIAL（3success4partial、8UNKNOWN1NA），14对象摘要核验。默认公网/root guard没有放开，实际loopback QA端口冲突不停止用户Java服务；隔离pinned E2E与28门禁跨运行核验真实通过，失败日志保留。见AUTHORIZED-MEMORY-PILOT-REPORT/ADR012；43仍BLOCKED，下一优先R21依赖风险及R23真实采集限制。
