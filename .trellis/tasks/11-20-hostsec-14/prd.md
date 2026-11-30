# HOSTSEC-14 — SSH固定Collector Transport

## 目标与范围
严格known_hosts、专用账号、固定部署二进制与参数，禁止任意exec

## 前置任务
HOSTSEC-08, HOSTSEC-32A。父子结构不代表依赖；以 task-dag.json 为准。

## 输入
- docs/01-product/PRD.md
- docs/04-security/SECURITY-BOUNDARIES.md
- docs/05-testing/ACCEPTANCE-CRITERIA.md

## 验收
严格known_hosts、专用账号、固定部署二进制与参数，禁止任意exec。所有交付有真实完成证据，PLANNED 不等于 IMPLEMENTED。

## 风险
SSH远端本质命令字符串需封闭常量构造

状态按task.json的delivery_status与DAG完成证据解释：既有严格loopback SSH实现已有测试/单环境实验室记录，不代表企业或双架构验收。2026-11-30新增失败捕获/总超时切片见docs/implementation/SSH-FAILURE-CAPTURE-PLAN.md，实施前明确输入/失败/证据契约，不扩大授权范围。

## 模块接口输入
- docs/02-architecture/SECURITY-ARCHITECTURE.md
- docs/03-sdd/COLLECTOR-SDD.md
