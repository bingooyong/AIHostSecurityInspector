# Comprehensive repair independent review

日期：2026-12-01；范围：当前 HostSec 采集事实完整性修复、HOSTSEC-46 日志审计、standard v2 operator capture、确定性 observations。审查未连接主机、未读取 build/hostsec-private、未读取凭据或原始目标数据。

## 结论

当前有界实现通过定向安全回归，未发现会把截断哈希、权限失败、跨主机证据或失败传输误报为安全通过的新增阻塞。standard 复测链路已具备固定十个真实 Collector 模块和两个明确未执行的虚拟评估模块；全平台 MVP 仍不完成。

## Findings（未修复）

| 等级 | 位置 | 证据 / 影响 | 建议 |
|---|---|---|---|
| 中 | `docs/03-sdd/CLI-SDD.md`、`.trellis/spec/backend/go/entrypoint-boundaries.md`、`.trellis/spec/backend/go/pilot-capture.md` | 部分契约仍写 standard 只有 package/file、默认 policy 1.0、capture 只有 v1 七模块；当前实现已加入 log_analysis、policy 1.1、capture v2 十模块。会误导后续代理和复核者。 | 主控整合前同步当前契约；不要改历史证据。 |
| 中 | `.trellis/spec/backend/go/log-analysis.md`、`.trellis/tasks/11-20-hostsec-46/prd.md`、`docs/07-decisions/ADR/ADR-013.md` | 仍有“PLANNED/实现前”措辞；代码和测试已进入 PARTIAL 实现状态。状态漂移会导致任务误判。 | 更新为 PARTIAL，补 journalctl 适配器和真实 Linux 验收缺口。 |
| 中 | `docs/implementation/TASK-DAG.md`、`docs/implementation/task-dag.json` | HOSTSEC-46 仍 PLANNED，36 已 PARTIAL；实现已存在但尚无 x86_64/ARM64 与目标机验收。保留 PLANNED 可避免过早完成，但应显式改为 PARTIAL 并列完成证据。 | 主控完成真实证据后更新状态，不能直接 IMPLEMENTED。 |
| 中 | `backend/internal/collector/linux/journal.go` / `scripts/check_collector.py` | journalctl 例外由固定路径、参数文本和单调用计数门禁保护；仍依赖运行时 `/usr/bin/journalctl` 元数据检查和系统版本。没有真实目标版本/权限/24小时保留证据时，结果只能 PARTIAL。 | 160 standard 复测记录 journalctl 版本、stderr、源状态、2000上限和 retention 未证明。 |
| 低 | `backend/internal/report/observations.go` | observations 是补充观察，不修改 RuleResult/Finding；当前主要由 pilot importer 写 sidecar，普通 InspectLocal 报告未统一包含 sidecar。 | 后续报告契约统一接入 observations 字段或明确所有入口都生成 sidecar。 |

## Verification

- `go -C backend test -race -count=1 ./internal/report ./internal/collector/linux ./internal/orchestrator`：PASS。
- `go -C backend test -race -count=1 ./internal/collector/linux ./internal/orchestrator ./internal/collectorcommand ./internal/policy`：PASS。
- `go -C backend vet ./...`：PASS。
- `go -C backend run ./tools/check-boundaries`：PASS。
- `python3 scripts/check_collector.py --deps-only`：PASS（local、Linux amd64、Linux arm64 dependency graph）。
- `python3 scripts/validate_baseline.py`：PASS（49 acyclic task contracts）。
- `python3 -m unittest discover -s scripts -p test_collect_authorized_pilot.py`：PASS（12 tests）。
- `git diff --check` 与 gofmt 检查：PASS。

这些是本地代码和 fixture 证据，不是目标主机 standard 复测证据。真实复测仍需使用新的 scan/attempt 和私有输出目录，并保留之前 quick 结果。
