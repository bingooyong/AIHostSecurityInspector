# SSH超时与失败证据保留切片

2026-11-30；主控hostsec-master续做，限现有HOSTSEC-14/15/16/36/42。前一Collector/MCP切片27本地门禁已通过，未提交改动原样保留。用户“继续”授权当前本地实现/测试，不授权运行lab_sshd.sh或访问真实主机。

## 需求与现状

ssh.Run失败返回nil,error，collectOverSSH不能保留远端完整失败JSON；ctx取消后InspectLocal用已取消ctx写证据会直接失败。DialConfig.Timeout仅设置TCP拨号和未实际覆盖的ClientConfig.Timeout，原始NewClientConn/命令无父deadline时可无限等待。远端输出仅Unmarshal且空module被补齐，不能将错误/伪造结果提升为可信记录。

## 设计与所有权

单个trellis-implement拥有backend/internal/transport/ssh/client.go及测试、backend/internal/orchestrator/inspect_local.go及新测试；可在这些包新增窄辅助文件。共享工作区，禁止撤销前一切片。主会话拥有文档/spec/DAG/evidence/集成；独立trellis-check只审当前新增diff与交互。无新依赖、CLI参数、Schema/规则DSL/任意命令或网络授权。

1. SSH新增RunCaptured(ctx,cfg)(CommandResult,error)，CommandResult至少Stdout []byte、ExitCode *int、OutputTruncated bool；不公开stderr文本。错误与已收输出并存，不把输出视为可信。旧Run保持失败nil,error兼容。cfg.Timeout默认30s，较短父deadline优先，总预算覆盖拨号/握手/session建立/运行；取消主动关闭连接。采集stdout先截断保留有界前缀，stderr独立有界，任一超限ErrOutput；先关连接/等待写入结束再快照，禁止数据竞争和无界排空。ErrTimeout匹配context.DeadlineExceeded（或errors.Join）；父cancel保留context.Canceled。参数/身份/hostkey不放宽。
2. collectOverSSH从RunCaptured读取；严格单JSON/EOF、拒绝未知字段（按collector.Result）、模块精确匹配、版本/时间/状态/完整性/集合及最大记录校验，不能补module伪造成功。输出超限/无效/截断不解析为有效记录。传输失败时有效完整JSON可保留记录，但status强制failed/timeout/cancelled、completeness最多partial，追加固定失败警告；绝不将远端success在传输错误时当通过。不回显stderr/原始host输出错误。
3. 取消发生后只执行有界本地证据收尾：5s cleanup context脱离取消，仅保存已收模块/未开始模块的失败元数据、manifest与完整性/索引；不再执行采集、工具、规则、AI或报告，不改已有证据、不吞取消错误。模块级超时而父仍有效可按原流程继续；每模块应用req.Limits.Timeout。父取消/超时结果JobCancelled/JobFailed、ready=false，并返回原ctx错误。磁盘/数据库收尾失败也返回错误，不声称证据落盘成功。尽量局部实现，不搭车重构fixture/全部编排。

## 验收与自动化

先补旧代码失败回归并保留日志，再实现。测试使用Go本地127.0.0.1临时SSH服务/原始TCP黑洞和fake传输、临时SQLite证据目录；无系统sshd、真实账户、私钥来源或主机采集。覆盖：仅配置Timeout握手/命令均终止；父取消短截止；非零输出+exit状态保留；超限前缀/强制停止/并发race；严格hostkey/认证拒绝；失败JSON保留真实记录但规则不PASS；module不符/多JSON/未知字段/恶意stderr不采信；取消清理后重开证据库核对状态/原始内容/manifest，返回cancel错误且无后续派发；取消前未授权不产生证据。实测退出码、elapsed/清理边界。

定向race/vet/lint、三架构Collector依赖（控制端改动不能污染）、CLI/Schema/现有回归；重大完成后独立审查+本地27门禁。新证据docs/05-testing/evidence/ssh-failure-capture-2026-11-30，失败记录独立不覆盖旧目录。远端CI、真实SSH/双架构多主机与完整资源硬限制NOT_RUN。DAG仍36IMPLEMENTED/11PARTIAL/1BLOCKED，43不解除。

## 顺序/回滚

需求设计→实现代理先回归再修→主会话验收→独立check→spec/ADR/风险/任务证据→提交与会话记录。新增API兼容旧Run；无结果Schema新增字段。回滚只撤本切片改动，前一切片和历史日志保留；不对共享树执行reset/clean。待明确的实现细节由实现代理在上述约束内裁量并记录，涉及越权或契约扩大上报。

## 实施前对抗设计修订

独立critic指出原始字节与规范化不能混同，以及父ctx第一次Put取消后重试可能留下对象/ID冲突。修订为：每次模块返回后的本地证据写入从一开始就使用context.WithTimeout(context.WithoutCancel(ctx),5s)，不先用父ctx写再重试；检查父ctx.Err并停止后续派发，保留原始错误并errors.Join收尾失败。取消收尾逐项保存所有未开始模块元数据、manifest、Verify、List；只证明正常本地FS上协作期限，不承诺物理阻塞fsync可被抢占。无法保存时明确失败，不能宣称原子保存全部证据。

SSH结果内部同时携带valid完整原始stdout与降级规范化结果；Raw对象必须保存准确收到字节（含合法空白），不能以json.Marshal(demotedResult)冒充远端原文；normalized记失败status/partial与固定来源/传输警告。可新增窄SSH-specific persister，不搭车重构fixture。无效/截断数据只记本地失败元数据，不标成完整原始证据；stderr不落原始对象或日志。未采到原文可无raw/hash，manifest能验证元数据对象，不表示源真实性。

对端校验固定：module精确匹配、Version等于当前collector.Version、TimeLayout时间顺序有效、三数组必须非nil并有界（records<=请求maxrecords，warnings<=200，rawrefs必须为空，peer不能制造控制端证据ID）、success=>complete、非success不能complete，error_code有值时必须safeID（已有partial允许空）；总字节以有界stdout控制。重复键/跨请求身份的限制按当前Result格式说明：Result不含scan/host/attempt，SSH受控请求绑定不等于远端签名来源证明，不能声称阻止恶意主机伪造。

传输错误不相互覆盖：父cancel匹配context.Canceled；父/配置deadline匹配context.DeadlineExceeded，内部配置timeout同时ErrTimeout；stdout或stderr任一超限设置OutputTruncated且匹配ErrOutput，并主动关闭；remoteExit仅*ssh.ExitError提供ExitCode，握手/通道错误nil。errors.Join保留并发错误分类；关闭连接并等待writer结束后再快照。有界前缀填满剩余预算。每模块deadline取min(req.Limits.Timeout,cfg.Timeout,parent)，父未取消可继续，传输失败+合法success必须降级且SupportsDetection=false。

取消测试须覆盖模块返回与Put之间竞争、实际重新打开SQLite核验原始字节/失败状态/全未开始模块/manifest，规则/工具/AI/报告未执行；收尾失败测试保留原cancel与cleanup错误。只有内存结果或自证helper不算落盘验收。

### 第二次设计复核冻结

- 正常每模块本地提交可有独立5s；一旦观察父取消，当前模块Put开始的同一个cleanupCtx必须继续用于全部pending Put、BuildManifest、Verify、List，总共5s，不逐项/每pending重新计时。中途deadline/磁盘失败返回errors.Join并明确部分收尾；没有本轮同ID重试，未来重开Store.Recover隔离孤立对象而非覆盖。
- 在任何store.Open或SSH派发前，将req.SSH配置绑定到已选授权资产：host.Connection.Transport必须ssh，Address属于host.Addresses，User/Port精确匹配host.Connection。严格hostkey保持，但AuthRef/KnownHostsRef resolver及已认证caller principal尚未实现；本接口只lab，host_id为控制端请求标签，不是远端/操作者身份声明已验证。
- RawSummary/固定警告/Result.Limitations明确untrusted SSH peer bytes/source authenticity unverified；完整有效原文+传输错误与本地生成失败元数据/无原文分开。测试重开SQLite核对原字节/hash、summary/limitations；配置不匹配拒绝且无网络/文件副作用。

### 取消元数据完整性集成修复（必要范围）

独立check通过实际取消落盘路径发现：只有Normalized无Raw的pending失败元数据被Store.Verify逐对象标为verified，导致GetMetadata领域校验失败。Verify还存在先失败normalized对象、后正常raw对象覆盖failed状态的顺序风险。本轮必要扩展HOSTSEC-16，仅evidence/manifest.go及测试：全部对象核验后按Evidence汇总标记；任一缺失/篡改失败不能被后续成功覆盖；完整性valid但无raw/hash的失败元数据保持unverified、可正常GetMetadata，manifest对象字节验证报告可OK但不提升SupportsDetection。DB标记失败须返回错误，不能忽略。不放宽domain“verified需双hash”约束，不制造raw/hash、不扩大为manifest全架构重写。新增normalized-only重复Verify/重开GetMetadata、norm-tamper与raw-tamper顺序回归；取消全七证据逐条GetMetadata验收。
