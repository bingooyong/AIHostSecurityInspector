# Restricted Collector and bounded MCP input

## 1. Scope / Trigger

Executable contracts for the independent Linux Collector and existing local stdio MCP. Implements ADR-008 dependency isolation and request budgets; does not authorize a host, start a service, or complete enterprise acceptance. Decision rationale: docs/07-decisions/ADR/ADR-009.md.

## 2. Signatures

- `make build-collector`: builds `build/hostsec-collector` from `backend/cmd/hostsec-collector`.
- `hostsec-collector version`: JSON `collector_version`; help/version never collect.
- `hostsec-collector collect --module ID --scan-id ID --attempt-id ID --host-id ID --profile quick|standard [--policy-version VERSION] [--json]`.
- `collectorcommand.Run(ctx, args, stdout, stderr) int`; `RunSSH(ctx, original, stdout, stderr) int`.
- `mcp.Server.Serve(ctx, in io.Reader, out io.Writer) error`: existing LF-delimited local JSON-RPC stream.

## 3. Contracts

Collector accepts one occurrence of each flag, validated identities and version, known modules only. quick includes the seven fixed system inventories; standard additionally permits package_inventory/targeted_file_scan/log_analysis. Default policy version is 1.1; timeout30s, records4096, read budget1MiB, encoded output2MiB. Root is fixed `/`, no caller path/command/environment arguments. Only Linux amd64/arm64 dispatches. deep/IR have no approval endpoint and are refused. `log_analysis` uses fixed source and journalctl contracts, never arbitrary process execution.

When SSH_ORIGINAL_COMMAND exists (including empty), the binary uses it exclusively. Accepted grammar is `hostsec-collector collect ...`, single ASCII spaces, no quoting/control characters, max2048 bytes. No fallback to argv. Control-side hostsec no longer interprets its basename or this environment as an execution instruction. Deployment uses the dedicated binary, never a renamed CLI.

Collector returns typed module JSON unchanged for partial/failed/not_available results: exit0 means response delivery, never PASS. Legacy SSH Run discards stdout on nonzero; the current orchestrator uses explicit RunCaptured and validates/stores exact complete raw bytes separately from failure-demoted normalized metadata (see ssh-failure-capture.md). Invalid arguments exit2; unsupported platform, context timeout/cancellation, invalid result/output failure exit1. Context cancellation can leave partial or absent output; the captured path only preserves complete valid bytes, and cancellation cleanup must retain separate failure metadata. These budgets are not proof of process RSS, blocking-filesystem deadlines, or full deep-scan resource enforcement.

Dependency gate `python3 scripts/check_collector.py --deps-only` checks the local and both Linux target transitive graphs: only cmd/hostsec-collector, collectorcommand, collector, collector/linux, domain plus allowed standard library. All third-party packages and other project packages are refused, as are net/http, database/sql, plugin and os/exec outside the single reviewed `internal/collector/linux/journal.go` journalctl adapter. That adapter has its own source contract and AST check; no general process runner is allowed. Domain cannot import asset; DTO-to-domain mapping is asset.HostRecordFromAsset. Same module/internal visibility is not an OS privilege boundary.

MCP counts all input bytes before trimming, excluding only LF, max1MiB per frame. CR/whitespace count. Reads use4KiB fragments; overlimit consumes at most budget+4KiB, emits the existing -32600 request-too-large response and terminates without draining arbitrary input. JSON must be exactly one document (a second decode must return EOF), at the top-level and in strict parameter decoders. Invalid/trailing data never invokes the service. Existing protocol error mapping retained. Context is checked between reads; an arbitrary blocked io.Reader cannot be interrupted without caller-owned close/deadline. Notification/catalog/platform identity work remains PARTIAL.

## 4. Validation & Error Matrix

| Input | Required outcome |
|---|---|
| Collector api/preflight/execute_shell/unknown/duplicate flags, IP host_id | exit2, no dispatch/stdout, structured generic stderr |
| forced-command environment empty or controller command | exit2 even if argv is version |
| valid input on Darwin/unsupported architecture | exit1, no dispatch |
| partial module result | JSON status remains partial, no security PASS |
| Collector imports CLI, YAML, SQLite, HTTP, arbitrary exec, or an os/exec file outside the fixed journal adapter | dependency gate fails |
| MCP exact budget, single valid JSON | normal existing handling |
| MCP oversized whitespace/no newline | bounded consumption, one error, stream ends |
| MCP second object or trailing garbage | parse rejection, no business side effect |

## 5. Good / Base / Bad Cases

Good: build standalone artifact, verify digest and narrow dependencies before controlled lab installation. Base: main CLI collect delegates to the same restricted parser for compatibility. Bad: copy hostsec to hostsec-collector and dispatch arbitrary SSH_ORIGINAL_COMMAND through full CLI.

Good: count frame bytes before parsing, then require JSON EOF. Bad: ReadBytes an unlimited line, trim it, check length afterward or decode only the first object.

## 6. Tests Required

collectorcommand tests inject a fake dispatcher and assert no dispatch for unsafe input/platform/cancelled context, fixed budgets, exact typed failure semantics and bounded output. Process gate only executes help/version/rejections on the workstation/CI; no valid collection. Check dependencies for local/Linux amd64/Linux arm64. Mapping tests preserve nonnil empty slices and independent copies. MCP counting-reader, fragmented-frame, cancellation, boundary-size and plan-side-effect tests cover the rejection behavior. Release builds validate ELF architecture/hash and use a host-native CLI for injected-version tests; CROSS_BUILD_ONLY is not dual-architecture runtime acceptance.

## 7. Wrong vs Correct

Wrong: hostsec basename decides whether the entire controller becomes a privileged Collector. Correct: separately linked narrow cmd/hostsec-collector.

Wrong: assume Linux arm64 runs on Darwin arm64 because GOARCH matches. Correct: execute only a native GOOS/GOARCH artifact; Linux cross artifacts retain CROSS_BUILD_ONLY.

## Collector source hints on the SSH wire

Linux Result.RawRefs currently contains internal source path hints, not persisted controller Evidence IDs. The standalone production wire encoder must copy the result, export raw_evidence_refs as an empty array, and append a fixed source-file-bytes-not-preserved warning (idempotently, including results with no hints). Preserve caller-owned RawRefs/warnings/records and statuses. Enforce the resulting196warning and2MiB encoded limits, fail closed on overflow. Do not make the SSH decoder accept forged peer Evidence IDs to conceal a producer mismatch. See ADR-011 and the actual seven-module fixture round-trip; received JSON raw is a structured collection record, not original source files.
