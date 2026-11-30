# 风险台账

| ID | 风险/影响 | 控制/退出条件 | 当前状态 / 任务 |
|---|---|---|---|
| R01 | 试点资产/OS/SSH/权限未知，无法真实采集验收 | 用户授权测试环境、指纹、最小sudo | OPEN；08/14/43 |
| R02 | Linux双架构只有构建、无运行 | 两架构VM证据和发行版矩阵 | OPEN；43 |
| R03 | rootkit伪造用户态视图/隐藏进程 | 多来源交叉核验、显式盲区 | OPEN；09/10 |
| R04 | 缺可信基线不能判定变化 | 审批基线、首次UNKNOWN | PLANNED；44 |
| R05 | hash可重算，不能证明来源 | 签名/信任根/nonce/反重放 | PLANNED；31/41 |
| R06 | deep资源耗尽/DB目录/网络挂载逃逸 | 强制限额/窗口/压力守卫/路径允许 | PLANNED；32A/36/37 |
| R07 | 第三方工具写入/许可/架构与输出变化 | 固定版本、CLI隔离、审批副作用/许可、真实VM | PLANNED；20–24/40 |
| R08 | YARA维护模式与供应链规则包 | 保留明确版本，YARA-X另评，审签规则 | OPEN；24 |
| R09 | AI泄漏/注入/引用存在但不支持结论 | 默认关、最小视图/ref验证/人工复核 | PLANNED；25–28 |
| R10 | 文档完成被当平台交付 | 每项状态与证据、MVP六项和AC独立 | 本轮持续；01/43 |
| R11 | CI配置与本地通过误当远端通过 | 两种结果分别报告 | 本轮持续；42 |
| R12 | 版本化YAML/SQLite供应链变化 | 固定依赖/漏洞/SBOM；无需求不加驱动 | 本轮/15/42 |
| R13 | 原未跟踪用户文件混入提交 | 保留源字节，显式pathspec，只报告不自动提交用户来源 | 本轮持续 |
| R14 | Go1.27.3标准库GO-2026-6859（net/http MaxBytesReader竞态，1.27.4修复） | 本地 loopback API 引入 `net/http` 后按本台账升级到 Go 1.27.4 并重扫；stdio MCP 仍不使用 net/http | MITIGATED/本轮重扫；25/30/33/42 |
| R15 | Collector输出2MiB/context限时并非堆/IO硬限制；既有ReadDir(0)/单文件MaxBytes仍有聚合资源风险 | 读取/枚举/聚合预算、压力停止及特殊文件超时实测；保持deep/IR拒绝与limits.enforced=false | OPEN；36/37/43；2026-11-30独立审查RR-01 |
| R16 | SSH超时/取消非零退出丢弃stdout，部分证据不能留存 | RunCaptured新增有界输出/错误双通道、严格结果/原字节分离与共享取消收尾；旧Run保持兼容。部分/无效输出无raw，IO不可抢占仍限制 | MITIGATED（本地当前契约）；14/15/16/36；本地27门禁与独立三包测试通过，真实主机NOT_RUN |
| R17 | MCP任意阻塞io.Reader不能仅靠context中断 | 流所有者close/期限控制；禁止泄漏goroutine伪取消 | OPEN；30/37；2026-11-30独立审查RR-03 |
| R18 | golang.org/x/crypto@v0.58.0模块公告GO-2026-5932（OpenPGP维护/设计风险） | govulncheck2026-11-30显示0可达、0导入包命中，1模块公告；当前仅受控SSH路径不使用OpenPGP，不自动升级依赖 | OPEN/不可达说明；14/42；continuation supplemental/vulnerability.log |
| R19 | 当前CI未显式固定Node版本，前端工具链可能随runner镜像漂移 | 本轮用已有Node24.14.0验证并增加frontend/.nvmrc与固定SHA的setup-node配置；远端须独立运行，不能凭本地通过宣称CI通过 | MITIGATED；42；Node24配置在远端run46439054356/ac6d307实际通过；Node26兼容诊断保留 |
| R20 | Verify逐对象提升导致缺raw元数据不可读，篡改失败被后续有效对象覆盖 | 按Evidence汇总后更新，缺raw保持unverified，任一对象失败优先；重复Verify/重开GetMetadata/norm篡改回归 | MITIGATED（本地当前契约）；16；SSH独立审查SC-03 |
| R21 | GitHub15项前端dev依赖告警，含Vitest critical与Vite high；Go扫描不覆盖npm | 已只读核对锁文件/开放告警；升级与npm门禁为PLANNED独立切片，不因dev标记忽略风险 | OPEN；34/42；FRONTEND-SUPPLY-CHAIN-PLAN及dependency-alerts-2026-11-30证据 |
| R22 | 真实Collector内部源路径提示被strictSSH当作非法证据ID拒绝，手写fake未覆盖真实链路 | 生产wire清空refs并显式原始源字节未保存；真实7fixture→strictconsumer→证据/manifest回归，真实单机试点已返回 | MITIGATED（当前wire）；03/14/16；ADR011 |
| R23 | 真实Linux架构来源缺失、exe单文件截断、systemd来源与容器命名空间限制导致partial；不能把所有exe_missing当恶意 | 保留partial/UNKNOWN；后续固定平台API与namespace-safe读取/完整hash和资源预算验证，先不虚增覆盖 | OPEN；08/09/12/36/43；本机私有试点报告 |
| R24 | 日志配置状态被误当日志内容审计；standard若没有登录/提权/服务/审计事件分析会漏掉基础入侵线索 | HOSTSEC-46实现有界多源日志读取、事件白名单、时间窗、解析/缺失/清理线索状态；standard未完成前MVP保持BLOCKED | OPEN；46/36/43 |

2026-11-30续做关闭的窄缺陷：Collector完整CLI链接/原始强制命令面→独立窄入口与三目标依赖门禁；MCP无界行/尾随JSON→有界分片及严格EOF；详见ADR-009及CONTINUATION-2026-11-30-REVIEW。关闭这些缺陷不改变R02/R06与MVP总验收状态。
