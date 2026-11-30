# Journal - lvyong (Part 1)

> AI development session journal
> Started: 2026-11-20

---



## Session 1: HostSec bootstrap baseline and offline CLI slice
<!-- trellis-session: v=2 fp=e32d8b0d400f1cec -->

**Date**: 2026-11-20
**Task**: HostSec bootstrap baseline and offline CLI slice
**Branch**: `main`

### Summary

WP0 baseline complete; 48-node DAG; offline CLI HOSTSEC-03A implemented and independently checked. MVP overall PARTIAL. No host scan, production connection, model call, Git commit or push.

### Main Changes

- Preserved 22 V1 source files and existing untracked workspace; filled backend contracts and wrote PRD/SDD/security/ADR/CI.

### Git Commits

(No commits - planning session)

### Testing

- [OK] 13 local gates PASS; 27 CLI processes/schema; two adversarial findings fixed; Linux cross-build only, no Collector runtime acceptance.

### Status

[OK] **Completed**

### Next Steps

- Continue remaining MVP-1 domain/CLI/asset/policy/local-approval contracts, then Linux native collector plus evidence chain.


## Session 2: HostSec backend monorepo migration and engineering contracts
<!-- trellis-session: v=2 fp=da4ca3a6dbec64ea -->

**Date**: 2026-11-20
**Task**: HostSec backend monorepo migration and engineering contracts
**Package**: backend
**Branch**: `main`

### Summary

Moved all Go sources/module/lint into backend; preserved CLI behavior. Systematically updated AGENTS and backend/go specs, registered Trellis package/layer, refined 7 WP1 tasks into 62 ordered checklist items without adding task records.

### Main Changes

- Updated root build/CI/scripts and current docs/DAG/imports; preserved 22 V1 files, 33 bootstrap evidence files and Trellis managed instruction block.

### Git Commits

(No commits - planning session)

### Testing

- [OK] 16 local gates PASS; 11 CLI cases byte-identical on same environment; 27 process/schema checks; independent review PASS; cross-build only.

### Status

[OK] **Completed**

### Next Steps

- Implement HOSTSEC-04 domain/schema/ExecutionIntent from detailed WP1 plan; 03/42 remain partial, MVP overall partial.


## Session 3: Collector MCP 与 SSH 失败证据边界修复
<!-- trellis-session: v=2 fp=cc14282b88ef676d -->

**Date**: 2026-11-30
**Task**: Collector MCP 与 SSH 失败证据边界修复
**Package**: backend
**Branch**: `main`

### Summary

独立Collector/有界MCP、SSH总超时与失败原始证据、共享取消收尾及按证据聚合完整性；27本地门禁与独立审查通过，主控与43验收保持未完成。

### Main Changes

- Collector独立入口/依赖门禁、MCP有界单JSON、固定Node24 CI
- SSH输出错误双通道、严格对端结果、取消证据落盘与完整性聚合修复

### Git Commits

| Hash | Message |
|------|---------|
| `25428b2` | fix(hostsec): isolate collectors and retain bounded failure evidence |

### Testing

- [OK] 27本地门禁PASS，2条loopback E2E；旧代码回归和失败日志分别保留

### Status

[OK] **Completed**

### Next Steps

- 继续资源读取/聚合/IO硬预算与MCP协议PARTIAL缺口；43等待双架构多主机实际验收

### 推送后验证补充（Session 3）

- 工作25428b2/会话ac6d307已推送；ac6d307的GitHub run46439054356实际27项PASS（Ubuntu24.04），与本地门禁分开记录。
- GitHub15项前端dev依赖告警已只读核实，含1critical/3high；锁文件未升级。minimatch匹配嵌套9.0.9而非根3.1.5，原始告警与路径/版本匹配证据保留。
- 下一优先切片改为FRONTEND-SUPPLY-CHAIN-PLAN（修复/门禁扩展PLANNED），随后资源硬预算/MCP缺口；主控in_progress、43BLOCKED。


## Session 4: Authorized read-only memory Collector pilot
<!-- trellis-session: v=2 fp=5bf726fe8be3d49b -->

**Date**: 2026-11-30
**Task**: Authorized read-only memory Collector pilot
**Package**: backend
**Branch**: `main`

### Summary

Completed one explicitly authorized root quick pilot through fixed RAM Collector; raw host data remains private and ignored. Shared wire and offline capture fixes independently reviewed.

### Main Changes

- Fixed seven-module Collector wire provenance compatibility and added strict offline report-capture.
- Recorded anonymized pilot acceptance; master remains in progress and MVP acceptance remains partial.

### Git Commits

| Hash | Message |
|------|---------|
| `eb9d862` | feat(hostsec): add authorized memory collector pilot and offline reports |

### Testing

- [OK] 28 distinct quality gates passed across aggregate and documented retries; isolated pinned E2E 2 passed. Original failures retained.
- [OK] Actual capture: 7 modules returned, 3 success and 4 partial; 14 manifest objects verified; 8 UNKNOWN and 1 NOT_APPLICABLE.
- [OK] Staged source/docs whitespace check passed excluding four unchanged raw patch/log records; full staged warnings disclosed in execution report.

### Status

[OK] **Completed**

### Next Steps

- Address R21 frontend dependency advisories, then R23 collector completeness; do not expand real host scope or remediate without authorization.
