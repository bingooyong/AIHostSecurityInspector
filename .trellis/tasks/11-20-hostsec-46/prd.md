# HOSTSEC-46 — Linux系统日志与安全事件审计

## 目标与范围

实现固定日志源、固定安全事件类型和有界时间窗的确定性日志审计。配置状态与日志内容分离；standard必须读取近期日志摘要，deep/IR按审批扩大范围。

## 前置任务

HOSTSEC-08、HOSTSEC-11、HOSTSEC-13、HOSTSEC-14。父子结构不代表依赖；以 `docs/implementation/task-dag.json` 为准。

## 输入

- `docs/01-product/PRD.md`
- `docs/03-sdd/COLLECTOR-SDD.md`
- `docs/03-sdd/EVIDENCE-SDD.md`
- `docs/04-security/SECURITY-BOUNDARIES.md`
- `.trellis/spec/backend/go/log-analysis.md`

## 交付

- `backend/internal/collector/linux/logs.go`
- `backend/internal/collector/linux/logs_test.go`
- 固定日志源/事件类型/预算契约及测试证据

## 验收

SSH认证、sudo/su、账号/密钥/组变化、服务异常、auditd/防火墙/内核事件和日志轮转线索可结构化输出；缺失、权限不足、解析失败、截断和超时显式 PARTIAL/UNKNOWN；禁止任意路径、Shell、SQL和外部网络；Evidence 引用真实且同 host/scan。

## 风险

日志格式和发行版差异、容器日志与宿主机视图混淆、敏感日志泄露、日志轮转导致历史不完整、读取日志引发 atime/审计副作用。

状态：PARTIAL；固定文本源、journalctl适配和本地负向测试已完成，真实Linux/目标主机/留存范围验收未完成。
