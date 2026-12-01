# PR7 前端开发依赖告警评估与有界升级

日期：2026-12-01（Asia/Taipei）。工作分支 `lab/authorized-host-collection`，起点 `cee8267f0f1c5fb3c127f46f7412b3da5d81688d`。未触碰用户电脑、未启动云代理、未访问非 loopback 目标，未合并、未发表 PR 评论。

## 上一轮提交的远端 CI（只查一次）

PR 7 仍 OPEN、未合并，head 仍为 `cee8267f0f1c5fb3c127f46f7412b3da5d81688d`（本轮改动推送前）。
run https://github.com/bingooyong/AIHostSecurityInspector/actions/runs/45530631757
job https://github.com/bingooyong/AIHostSecurityInspector/actions/runs/45530631757/job/138924740785

结论已完成而非 pending：`offline-cli` status=completed，conclusion=success。
开始 2026-11-25 10:07:06（Asia/Taipei），结束 2026-11-25 10:09:20（Asia/Taipei）。

GitHub 当前标 PR 7 为 mergeable_state=dirty：`origin/main` 已从 PR base `7d10ffc` 前进到 `376d872`。与本分支冲突的既有文件为 AGENTS.md、README.md、backend/internal/cli/cli.go、cli_test.go、orchestrator/inspect.go、inspect_local.go、docs/03-sdd/CLI-SDD.md。本轮不把 main 合入本分支，也不解决这些冲突。frontend/package.json 在升级前两边相同，本次锁文件升级不在上述冲突列表中。

## 15 条 Dependabot 告警（默认分支，全部 frontend/package-lock.json、scope=development）

GitHub 提示的 15 条均在前端开发工具链，不在 Go 运行时，也不在生产 runtime 依赖（仅 react/react-dom）。不能因 dev 或 govulncheck 未覆盖 npm 就视为无风险：CI 会跑 `vite build` / `vitest run`，E2E 会在 127.0.0.1 启动 `vite preview`。默认测试命令是 `vitest run`，未开启 Vitest UI；部分 Vite 公告针对 dev server / launch-editor / Windows 路径。本轮未做漏洞利用。

审查了已有 Dependabot PR 2（vite 7.3.8）、PR 4（vitest/@vitest/mocker 4.1.12）、PR 5（typescript-eslint 8.73.0 + minimatch 11.0.9），均未自动合并。

| # | 包（锁路径） | 严重度 | CVE / GHSA | 原锁版本 | 修复版本 | 结论 |
|---|---|---|---|---|---|---|
| 4 | vitest | critical | CVE-2026-47429 / GHSA-5xrq-8626-4rwp | 4.0.8 | 4.1.0 | **需修复**。Vitest UI 监听时可读/执行任意文件。CI 默认 `vitest run` 不启 UI，但该包已安装，本地也可被启动。已升到 4.1.12。 |
| 1 | vite | high | CVE-2026-39363 / GHSA-p9ff-h696-f583 | 7.2.4 | 7.3.2 | **需修复**。Vite dev server WebSocket 任意文件读取。E2E 使用 loopback `vite preview`。已升到 7.3.8。 |
| 2 | vite | high | CVE-2026-39364 / GHSA-v2wj-q39q-566r | 7.2.4 | 7.3.2 | **需修复**。`server.fs.deny` 可被 query 绕过。已升到 7.3.8。 |
| 10 | vite | high | CVE-2026-112942 / GHSA-587h-7wmj-h5pm | 7.2.4 | 7.3.7 | **需修复**。launch-editor 在 Windows 上可绕过 `fs.existsSync()`。已升到 7.3.8（含 7.3.7 的 launch-editor 2.14.2）。 |
| 3 | vite | medium | CVE-2026-39365 / GHSA-4w7w-66w2-5vf9 | 7.2.4 | 7.3.2 | **需修复**。优化依赖 `.map` 路径穿越。随 vite 7.3.8 一并覆盖。 |
| 5 | vite | medium | CVE-2026-53571 / GHSA-fx2h-pf6j-xcff | 7.2.4 | 7.3.5 | **需修复**。Windows 备用路径绕过 `server.fs.deny`。随 7.3.8 覆盖。 |
| 6 | vite | medium | CVE-2026-53632 / GHSA-v6wh-96g9-6wx3 | 7.2.4 | 7.3.5 | **需修复**。Windows UNC / NTLMv2 哈希泄露。随 7.3.8 覆盖。 |
| 9 | vite | medium | CVE-2026-112943 / GHSA-698v-4r3x-3vcv | 7.2.4 | 7.3.7 | **需修复**。launch-editor 在 Windows 上未转义 `%`。随 7.3.8 覆盖。 |
| 11 | vite | medium | CVE-2026-112944 / GHSA-r825-w8mm-5pxw | 7.2.4 | 7.3.7 | **需修复**。部分编辑器 CLI 参数被误解析导致命令执行。随 7.3.8 覆盖。 |
| 12 | vite | medium | CVE-2026-112946 / GHSA-rq7h-c2jc-7f22 | 7.2.4 | 7.3.7 | **需修复**。非 Windows 上项目路径若与系统路径重合，可能提供 `server.fs.allow` 外文件。随 7.3.8 覆盖。 |
| 13 | vite | low | CVE-2026-112945 / GHSA-9jrq-w75r-8gcw | 7.2.4 | 7.3.7 | **需修复**。自定义中间件跨源脚本执行。随 7.3.8 覆盖。 |
| 7 | @vitest/mocker | medium | CVE-2026-84373 / GHSA-82fw-gwwq-j7x9 | 4.0.8 | 4.1.11 | **需修复**。redirect mock 路径穿越/任意文件读取。随 vitest 4.1.12 覆盖。 |
| 8 | vitest | medium | CVE-2026-84373 / GHSA-82fw-gwwq-j7x9 | 4.0.8 | 4.1.11 | **需修复**。与 #7 同一公告的祖先包。已升到 4.1.12。 |
| 14 | @vitest/mocker | medium | CVE-2026-112949 / GHSA-qxg6-89mg-rqv8 | 4.0.8 | 4.1.12 | **需修复**。未认证 manual mock 注册可导致代码注入。已升到 4.1.12。 |
| 15 | minimatch（嵌套于 typescript-estree 的 9.0.9） | medium | CVE-2026-118764 / GHSA-g3hv-75wg-m249 | 9.0.9 | 11.0.1 | **需修复**。glob 放大可能导致 DoS。根 `node_modules/minimatch@3.1.5` **不在该范围**（不是本条攻击面）。官方修复需要 typescript-eslint 8.73.0（typescript-estree 从此要求 minimatch ^11.0.1）。已升到 typescript-eslint 8.73.0，嵌套 minimatch 11.0.10。未使用会破坏 ^9 API 的强制 override。 |

额外发现（不在上述 15 条中）：升级后 `npm audit` 仍报 **cross-spawn@7.0.6** critical GHSA-ghv9-86vm-4v8m（Windows 批处理命令注入，范围 >=7.0.0 <7.1.0）。由 eslint 9.39.1 以 `^7.0.6` 引入。已将传递依赖锁到 7.1.2，未把 cross-spawn 或 eslint 提升为直接依赖，也未为告警做 eslint 大升级。完成后本地 `npm audit` 为 0。这不等于 GitHub 默认分支告警已消失，也不等于已做利用验证。

未做：升级 React/Node/Go、放开监听、改 CI triggers/concurrency、合并 Dependabot PR、把 npm audit 网络门禁写成必过安全证明。

## 本地验证

`PATH` 含隔离 venv（jsonschema==4.26.0）与 `build/tools` 固定工具。
`make check HOSTSEC_EVIDENCE_DIR=docs/05-testing/evidence/hostsec-wp6-2026-12-01-frontend-advisories/check`：23/23 PASS，结果时间 2026-12-01 22:19:38（Asia/Taipei）。
前端：eslint（recommended 在 typescript-eslint 8.73.0 下无新失败）、typecheck、vitest 4.1.12 下 2 文件/9 测试、vite 7.3.8 构建、loopback Playwright E2E 均通过。
冻结契约：doctor exit 1 且 collector_available=false、scan_ready=false；scan 与 mcp serve exit 2；非 loopback / 未授权 / deep 拒绝及意图账本重放测试通过。verified-files.json 与当前源码摘要一致。

本分支 Trellis 计数仍为 IMPLEMENTED 36 / PARTIAL 11 / BLOCKED 1，HOSTSEC-43 仍 BLOCKED。未因本切片改 DAG 状态。
