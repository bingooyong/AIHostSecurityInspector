# 授权单主机内存Collector试点执行报告

状态：本次真实单主机quick采集与报告链路IMPLEMENTED（试点范围）；通用公网扫描、平台身份、完整资源硬预算及MVP总验收仍PARTIAL/BLOCKED。实际目标、主机公钥、凭据引用、原始响应/完整argv/报告仅在忽略的build/hostsec-private保存，未提交Git或调用模型Provider。本文只记录最小化聚合验收。

## 授权和执行

用户先指定自有主机，后明确表示“直接使用root用户…只读”，覆盖本次单主机quick的root例外；原产品SSH非root/loopback守卫保持，没有合并PR7/放开scan/MCP。当前会话先用已有公钥pin严格核对实际服务，再完成固定id/uname/Python/memfd能力预检。系统已有SSH身份文件0600供OpenSSH使用，不读取/打印私钥内容。

目标没有既有Collector。使用经ELF架构和SHA256验证的Linux amd64专用Collector，经固定SSH stdin投递至Python-I-B-S的封闭memfd loader；精确长度/摘要、只写RAM、seals、execve(fd)与七个固定module argv，无远端文件写入/安装/改账号/配置/服务/防火墙或处置命令。root例外只对本次私有短时plan（15min上限）、固定主机/端口/公钥/制品有效，不是企业审批/IdP证明。

实际7次Collector传输全部exit0，无输出截断；七模块串行，总采集约102秒。结构化capture约390KB，离线report-capture通过同一Go严格接收/证据/规则/报告内核写本机新0700目录，数据0600；AI始终disabled。未做源文件内容原始取证；完整Raw仅为收到的结构化Collector响应。

## 真实聚合结果

- 进程快照195条、socket515条；账号、服务、持久化及安全配置均有实际返回。
- 模块success3、partial4，传输失败0；3/7全成功比例不是整机安全覆盖率。
- 7条Evidence、14个raw/normalized对象逐条重算SHA256/大小与Manifest一致；SQLite/报告/清单可本机复核。
- 规则8 UNKNOWN、1 NOT_APPLICABLE，0 PASS/0 FAIL；不能据此说主机安全/没有木马。首次没有可信端口、管理员、公钥、服务和配置基线；部分采集不能作为完整检测通过证据。
- 内存Collector自身有可能触发deleted-executable信号，PID提示保留人工复核，不自动移除原始证据或调整严重度。

具体机器的配置/监听观察、规则缺证据原因及优先复核建议已写本机私有REVIEW.md；工程库不保存主机原始记录。报告与证据路径由当前私有操作指针记录，operator可审阅；不以匿名聚合替代原始证据。

## 实现与测试

1. collectorcommand.EncodeWireResult修复内部源路径提示/控制端Evidence引用不兼容；7实际fixture→生产wire→严格接收→Evidence/Manifest/rawSHA通过，原编码7模块失败保留。
2. scripts/collect_authorized_pilot.py为明确授权local operator试点传输，固定闭合loader/argv/SSH参数，三路pipe包括8MiB stdin均有界/超时，15min短计划及私有文件检查。10个Python测试通过；独立review通过，执行源码哈希冻结。
3. report-capture为离线命令，完整验证24MiB单JSON/精确字段/重复键/label绑定/24MiB/每模块2MiB canonical base64/exit状态，再独占创建目录；复用Evidence、规则、baseline.Candidate和JSON/MD报告，stdout只计数/路径。实际7fixture、约40个负向/绑定/隐私用例及race/vet/lint通过，Schema7项检查通过；独立review通过。
4. 新增pilot-transport单元测试进入scripts/verify.py，CI现为28个门禁。原标准端口运行被无关Java占18080阻断（不停止其他用户服务）；隔离端口验证副本只调整端口、已支持api query、配置/测试导入路径，不改产品源码/断言。第一份隔离副本误放frontend测试发现范围导致Vitest收集Playwright测试失败，已保留失败，移除仅本会话生成副本并改为frontend之外的忽略目录；不得改写为历史成功。该次失败仍保留。后续隔离配置未固定frontend cwd导致npx临时解析非锁定Vite，主会话已纠正为显式本地pinned二进制/cwd；对应失败日志保留，项目依赖/锁文件没有改变。最终quality-summary.json聚合28个实际门禁的退出结果；两条E2E用同一断言、隔离端口与既有api query在pinned本地环境通过。不是宣称原单次make check成功。

## 真实限制与后续

- Collector架构读取来源在该真实Linux缺失；32个进程可执行文件读取达到单文件上限；服务/持久化34条来源不可读/未解析，保持partial。
- 容器进程路径可存在于容器根而非宿主机根，内核线程也可能无exe；不能把所有exe_missing称为恶意进程。需后续补命名空间/内核线程证据，当前规则已返回UNKNOWN。
- 未执行AV/YARA/ClamAV/全盘/漏洞版本扫描、独立Rootkit视图、云侧防火墙或公网端口可达性验证；无入侵排除结论。
- SHA与固定传输身份不证明已失陷主机内核输出真实；本地operator例外不等于平台RBAC/签名任务认证。OS阻塞IO不可抢占与全进程资源硬上限仍未完成。
- root本次操作由用户明确授权，主机登录审计/读取atime可能发生；没有做全盘前后差分而承诺零状态变化。本次没有整改或永久部署。

48节点36 IMPLEMENTED/11 PARTIAL/1 BLOCKED不变，43仍等待ARM64/多主机和完整MVP证据。工程依赖告警R21/前端供应链整改仍开放，不能被本次主机试点或Go检查覆盖。

## 最终质量与保密核对

quality-summary.json覆盖28个不同配置门禁：前次聚合中已通过的20项、隔离pinned E2E重试、7项后续检查（包括release契约），全部真实exit0；具体命令、cwd、log与失败/重试来源逐项列出。CI默认端口不受本次测试副本影响；原前端源码/断言/锁文件未改，原始失败继续存在。既有28门禁以当前源码独立实跑，新增Python gate已纳入正式verify.py。

真实试点：传输7/7返回、capture/报告校验真实执行，本机逐对象验证14项SHA与大小，规则报告无PASS结论。用户可读本机REVIEW.md/JSON/Markdown及私有SQLite/manifest，人工review仍pending。匿名工程报告不提交目标地址、主机名称/原始记录/密钥/业务参数。

提交暂存复核补充：完整 `git diff --cached --check` 对三份原样保存的隔离补丁context空行和一份失败测试日志报空白提示；为保护原始执行记录不改写这些字节。显式排除这四份证据后的源码/配置/文档暂存检查exit0。此前工作区检查未覆盖未跟踪文件，不能冒充完整暂存检查通过。
