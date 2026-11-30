> 版本化副本已将实际目标地址/端口/别名脱敏；具体绑定与公钥预检仅保存在忽略的私有操作目录。

# Research: Authorized single-public-host quick inspection gap

- Query: Can current HostSec safely inspect the explicitly requested AUTHORIZED_TARGET_ADDRESS, and what is the smallest real integration needed?
- Scope: internal, read-only repository research. No target connection, real SSH, host collection, credentials inspection, deployment, Git operation, or code modification.
- Date: 2026-11-30
- Active task: .trellis/tasks/11-20-hostsec-master
- Base context supplied by leader: main1934ed4; SSH alias authorized-host-001 uses root/AUTHORIZED_SSH_PORT; root exception is pending. Stored host keys were found by the leader under the unbracketed IP, not the configured nondefault port.

## Findings

### 1. The current public-host path is deliberately unavailable

Four independent checks prevent simply passing the target to the existing command:

| File / location | Current behavior |
|---|---|
| backend/internal/cli/cli.go:402 | inspect-local refuses assets that are not LoopbackOnly before building SSH config |
| backend/internal/orchestrator/inspect_local.go:76 | InspectLocal independently requires all asset addresses to be loopback |
| backend/internal/transport/ssh/client.go:35 | DialConfig.Validate calls ParseLoopbackAddress |
| backend/internal/transport/ssh/loopback.go:10 | literal IP must be loopback |
| backend/internal/transport/ssh/policy.go:29 | SSH user must be nonempty and not root |

Do not delete or weaken these lab gates to scan one user host. The user has explicitly identified the target; that does not make the existing lab entrypoint a public-host implementation. The latest supplied AGENTS.md retains root-direct prohibition, strict HostKey checks, fixed Collector commands, read-only mode and explicit target/profile authorization.

A separate guarded authorized-remote path is needed, with an exact asset/host_id/profile/endpoint allowlist checked before credential reads, network access and evidence creation. The existing `InspectLocal` guard remains the lab guard. The leader's PR7 body review says its inspect-authorized path is also loopback-only; this researcher has not independently read or merged that branch and treats it as an unmerged possible reuse source, not available capability.

### 2. Critical real producer/consumer mismatch: RawRefs

The new strict SSH decoder and the actual standalone Collector are currently incompatible for normal successful real collection.

- `collector.Result.RawRefs` is serialized as `raw_evidence_refs` in backend/internal/collector/module.go:37.
- `readText` sets `ref := name` and returns that source path on successful file reads, backend/internal/collector/linux/system.go:300-308. These are source-path strings, **not controller evidence IDs and not per-source file hashes**.
- `System.Collect` assigns the source references to Result.RawRefs at system.go:109-110; `readIdentity` compacts OS/proc/system file paths at system.go:215.
- Other quick modules also assign nonempty source refs: process.go:82-83, network.go:111-112, accounts.go:112-113, persistence.go:112-113 and144-145, security.go:102-103. Process refs include proc/PID/stat,status,cmdline,exe (process.go:159-188); network refs include proc/net/tcp/tcp6/udp/udp6 and DNS/routes (network.go:140-180).
- Standalone `collectorcommand.collect` returns `linux.CollectModule` without converting RawRefs at collectorcommand/command.go:46-47. `run` then directly encodes the result at command.go:162,175-180.
- `decodeSSHCollector` rejects **any** nonempty RawRefs at orchestrator/ssh_capture.go:131.
- Current cross-boundary tests use a hand-created `validSSHResult` with empty RawRefs at ssh_capture_test.go:26-27; the negative test rejects peer references at line124. These tests do not prove the real Collector output can pass the decoder.

**Implication:** Removing loopback/root restrictions or connecting successfully is insufficient. A real quick Collector result with valid source reads will become `ssh_collect_output_invalid`, lose its useful records and become failed metadata. This was established by source tracing, not a real target run; do not describe it as a live reproduction.

**Smallest compatible repair:** At the standalone wire boundary set `RawRefs=[]string{}` before encoding, with a comment that the controller creates its own raw object from the complete Collector JSON. Retain the existing decoder rejection of arbitrary peer-created evidence IDs. Local fixture collection may continue using its internal source references. If source-path provenance must cross the wire, add a separately named, versioned, bounded source_refs contract and validate it as untrusted source metadata; do not overload controller evidence IDs or silently loosen the current decoder. This is more work than clearing the accidental field and is not required to create the controller's full-response raw evidence.

Add a real producer/consumer regression: call `linux.CollectModule` on the harmless fixture for each of the seven quick modules, pass that result through the same standalone serialization function, then through the actual strict SSH decoder and local evidence/report flow. The test must assert nonempty fixture RawRefs before normalization, empty wire evidence refs, accepted records/status, exact wire raw bytes, normalized state and usable metadata. Fake responses with manually empty refs are insufficient. No local workstation `/` or real SSH is needed for this regression.

### 3. Existing narrow Collector is a suitable remote runtime once the wire contract is fixed

- Separate backend/cmd/hostsec-collector/main.go loads only collectorcommand; it does not expose full controller commands.
- `collect --module --scan-id --attempt-id --host-id --profile [--policy-version] [--json]` uses validated identities/known modules and quick/standard only (collectorcommand/command.go:66-132).
- Fixed root is `/` (command.go:46-47), and execution is Linux amd64/arm64 only (line157).
- Module timeout30s, MaxRecords4096, per-file MaxBytes1MiB (line67); encoded output2MiB. These are not global heap/IO/pressure hard limits.
- SSH forced-command environment is accepted only through a strict parser (main.go:15-18 and command.go:38-43), with no arbitrary Shell SQL or caller path.
- SSH command construction currently fixes binary name to `hostsec-collector` (transport/ssh/command.go:9,46-58). It does not support an arbitrary absolute temporary executable path.

This last detail matters for deployment: an uploaded `/tmp/.../hostsec-collector` cannot simply be supplied to current `JoinCommand`. Either provision the dedicated binary at its approved fixed endpoint or add a narrowly constrained, validated deployment endpoint contract. Do not add a general binary/path/command argument for convenience. A raw system-ssh shell string invoking arbitrary tempfile paths would bypass the product's fixed endpoint contract.

### 4. Reuse the controller evidence/rules/report chain; do not install full CLI on the target

After proper authorization, the desired controller-side sequence already exists in InspectLocal:

1. Fresh scan/attempt IDs; sequential seven quick modules (`policy/profile.go:30`; quick has no external Tools).
2. Existing `collectOverSSHResult` provides response budget, per-module timeout, strict JSON/EOF/field/version/time/state validation and failure demotion (`orchestrator/ssh_capture.go:26-63,91-154`).
3. Existing `persistLocalModuleWithContext` writes exact complete validated Collector response bytes as raw and independent normalized failure-aware records (`ssh_capture.go:212-235`). This raw object is the received structured capture, not the raw bytes of each source file named by Linux RawRefs.
4. Local manifest/Verify/List, rules.Evaluate and report.BuildFromInput/Write (`inspect_local.go:180-223`). Report.Write makes local JSON+Markdown0600 files (`report/report.go:182-198`).
5. Cancellation uses existing shared bounded local finalization; failure or unavailable data stays UNKNOWN/uncovered.

The minimal remote implementation should factor or reuse this lifecycle after a separate authorization boundary, with no local-filesystem fallback when SSH settings fail. A remote mode must require SSH, exact endpoint binding, a real non-IP host_id and quick Profile; it must not run the operator Mac's `/` or import hypothetical future modules. Keep product readiness flags false while this remains one-host pilot capability.

### 5. Concrete authorized-remote execution contract recommended for this request

For the leader's design, bind a one-host execution object to:

- stable host_id such as authorized-host-001 (not the IP as ID), exact literal addressAUTHORIZED_TARGET_ADDRESS, portAUTHORIZED_SSH_PORT, chosen user, quick only;
- per-host strict known_hosts material and explicit identity/agent auth binding;
- scan_id/attempt_id, current asset snapshot/profile/policy/version and expiry;
- seven module IDs only, finite overall/per-module/output budget, no scanner install/deep/profile expansion;
- local output directory with0700/0600 evidence/report permissions and no AI external provider.

Reject empty allowlists, unknown/changed host, address/CIDR/DNS substitution, cross-host trust/identity references, root unless a specifically documented current user exception exists, and all caller-provided arbitrary commands/paths/args. A local config boolean named allow_remote or allow_root with no target-bound authorization validation would not provide this boundary. Existing lab defaults must continue to reject external targets.

Per-host key pinning: the leader found stored keys for unbracketedAUTHORIZED_TARGET_ADDRESS. For portAUTHORIZED_SSH_PORT, use a task-local known_hosts entry derived from those already trusted public-key bytes and scoped to `[AUTHORIZED_TARGET_ADDRESS]:AUTHORIZED_SSH_PORT`, then strict verification against the actual server key; a mismatch stops. This is a local trust mapping of an existing pin, not permission to auto-enroll an unseen key. Do not run ssh-keyscan and accept its result as trusted, disable verification, or modify global known_hosts to force a pass.

Authentication limitation: current loadIdentity parses an unencrypted private-key file only (`client.go:182-204`), with0600/non-symlink checks. It does not use the system SSH alias, ssh-agent or macOS Keychain automatically. If the operator's existing alias relies on password/agent/encrypted key, that is a concrete integration gap. Inspect only identity metadata/availability; never print private keys/passwords/tokens. Do not claim that finding an SSH alias proves Go transport can authenticate.

### 6. Deployment and read-only boundary

Preinstalled, verified dedicated Collector at the fixed endpoint is the least invasive path. A preliminary fixed `version` invocation could establish version/availability, but the current BuildCollectorArgs/forced-command path only admits collect; version needs a distinct closed bootstrap operation if used through that path. It must not become a generic exec endpoint.

If absent, a one-time dedicated Collector copy is a real remote filesystem write/deployment, even if subsequent collection is read-only. Before doing it, the leader must have a concrete authorized account and artifact placement/lifecycle scope. Use a verified Linux architecture artifact and digest; do not copy the full hostsec controller binary or run scripts/lab_sshd.sh. Do not create users, change SSH/sudo/firewall/services or install packages as a side effect of this scan. If the account lacks required reads, preserve partial/unavailable coverage rather than silently escalating.

A temporary binary lifecycle needs explicitly bounded paths, ownership/permissions, non-overwrite behavior and cleanup evidence. Automatic remote deletion is prohibited by the product READ_ONLY contract unless deployment cleanup is separately approved; the safer first pilot can leave an explicitly disclosed dedicated artifact for operator removal. Do not claim zero host changes: login audit and atime are expected possible effects, plus the explicitly authorized artifact if copied.

## Files Found

| Path | Responsibility |
|---|---|
| backend/cmd/hostsec-collector/main.go | Separate Collector executable and forced SSH dispatch |
| backend/internal/collectorcommand/command.go | Closed collect args, platform/module limits, current unchanged encoding |
| backend/internal/collector/module.go | Collector request/result and overloaded raw_evidence_refs field |
| backend/internal/collector/linux/system.go | Host identity, source-path reference production/readText |
| backend/internal/collector/linux/{process,network,accounts,persistence,security}.go | Remaining six quick modules and source references |
| backend/internal/transport/ssh/{client,policy,loopback,command}.go | Current strict loopback transport and fixed endpoint |
| backend/internal/orchestrator/{inspect_local,ssh_capture}.go | Controller lifecycle, strict response validation, persistence/cancellation |
| backend/internal/orchestrator/ssh_capture_test.go | Current fake response coverage, no real producer/decoder bridge |
| backend/internal/policy/profile.go | Seven quick modules; no external tools |
| backend/internal/report/report.go | JSON+Markdown local output |

## Related Specs / External References

- .trellis/spec/backend/go/index.md
- .trellis/spec/backend/go/entrypoint-boundaries.md
- .trellis/spec/backend/go/ssh-failure-capture.md
- docs/03-sdd/COLLECTOR-SDD.md
- docs/03-sdd/EVIDENCE-SDD.md
- docs/07-decisions/ADR/ADR-009.md
- docs/07-decisions/ADR/ADR-010.md
- No new external API/library/version decision was researched. This is repository-source analysis, not live platform validation.

## Caveats / Not Found

- No target connection, architecture/OS discovery, remote Collector availability check, authentication attempt or scan occurred during this research.
- Root exception/account authorization was still pending in the dispatch context. Current user-supplied AGENTS.md still forbids root direct access; the leader owns any later user override interpretation.
- No production consumer of arbitrary peer RawRefs was found; the strict decoder rejection is intentional and should not be removed to mask the producer mismatch.
- `System.readIdentity` reads `proc/sys/kernel/arch` (`system.go:151`), which is not universally available on real Linux. Missing architecture produces partial coverage, not proof of wrong architecture. Choose the artifact from verified asset/platform data or a separately defined fixed bootstrap operation, not a guessed successful output.
- The actual resource-pressure observer is supplied by controller Request; plan limits.enforced remains false. Seven quick modules may be partial on non-root account and dynamic /proc races.
- Source trace establishes the RawRefs mismatch, but no fixture round-trip test was executed in this researcher slice (no code/test additions allowed). A required implementation regression must establish the repaired production boundary before the real scan.

## 主控后续状态补充

用户已明确选择现有非root账号，但未填写用户名/SSH别名，主控正在等待该必要信息，不再请求root例外。主控只对显式目标AUTHORIZED_SSH_PORT做公钥查询并与既有IP pin匹配，未认证、未执行主机命令、未投递制品。当前localwire修复独立于账号问题继续；公网singlehost执行入口/凭据绑定仍不能由fixture或公钥查询宣称可用。
