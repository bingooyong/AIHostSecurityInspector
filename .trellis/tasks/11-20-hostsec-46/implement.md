# HOSTSEC-46 实施计划

1. 冻结固定 source ID、事件枚举、时间窗和行/字节/IO预算；禁止把路径或正则暴露给调用方。
2. 实现 journald、auth_log、syslog、auditd、kernel_log 的平台探测和有界读取；journald仅通过固定 `/usr/bin/journalctl` 适配器，package_manager_log按平台可选，缺失保持明确状态。
3. 解析并稳定排序安全事件，分离 raw/normalized evidence，记录 source state、解析失败、轮转/截断和覆盖分母。
4. 将 profile 契约接入：quick元数据、standard近期摘要、deep审批扩展、IR精确范围；失败不得PASS。
5. 编写fixture、权限/缺失/恶意长行/轮转/时间窗/取消/资源压力/路径注入测试，并在Linux x86_64与ARM64 VM运行。
6. 独立审计任意读取、敏感信息外泄、命名空间混淆和证据引用；更新PRD/SDD/ADR/风险/报告和完成证据。

并行：设计与fixture可并行；Collector接口、状态更新和DAG验收串行。未完成真实Linux运行证据前保持PLANNED/PARTIAL。
