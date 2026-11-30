# Research: Comprehensive HostSec plan and implementation audit

- Query: Audit the HostSec planning baseline against the actual deterministic collector, evidence, rules, report, and the authorized single-host pilot; identify the minimum repairs before a credible standard read-only rescan.
- Scope: internal repository only; no host access and no private pilot payloads read.
- Date: 2026-12-01

## Findings

### 1. The log requirement was planned incorrectly and is currently absent from the pilot

The product baseline requires system log/security event coverage in R03 and the V1 source describes auth, sudo, audit and system-log summaries as standard/deep capabilities. The baseline before the current uncommitted corrective changes in `docs/03-sdd/COLLECTOR-SDD.md` and `docs/03-sdd/CLI-SDD.md` placed `log_analysis` only in deep. `backend/internal/collector/linux/security.go:221-244` only records logging configuration file metadata (`rsyslog.conf`/`syslog.conf`), while `backend/internal/collector/linux/accounts.go:359-389` parses a small auth-log login subset as an account record. At the audit start there was no dedicated `log_analysis` module, no auditd/journald/syslog event parser, and no log-specific rules; an independent implementation lane is now working on this gap.

The corrective planning change adds HOSTSEC-46, makes bounded log analysis mandatory for standard, keeps quick at source-health metadata, and reserves larger windows/cross-source correlation for approved deep/IR runs. Until HOSTSEC-46 is implemented and tested, the standard profile is not a complete host security inspection.

### 2. Profile and execution contracts are inconsistent with the intended standard inspection

`backend/internal/policy/profile.go:29-50` adds package/file modules to standard but only adds `log_analysis` to deep. `backend/internal/collectorcommand/command.go:124-134` accepts only the existing seven quick modules plus package/file modules; an actual collector request cannot execute `log_analysis`. `backend/internal/orchestrator/inspect_local.go:106-167` iterates the policy module list, so once the profile is corrected, dispatch and evidence persistence must also recognize the new module. Deep and IR remain refused by this lab path, correctly preventing false readiness.

### 3. Several existing collectors report data with material completeness limitations

- Process hashing: `backend/internal/collector/linux/process.go:238-253` reads through a bounded reader and still computes a SHA-256 over the truncated prefix when `errTruncated` is returned; it marks a warning but emits `exe_exists=true` and a hash. A prefix digest must never be presented as the executable's full hash. The result should be `hash_status=truncated` with no authoritative SHA-256.
- Process identity/namespace: `process.go:159-188` records PID/PPID/start ticks but does not capture namespace identity or re-check start ticks after reading `/proc/PID/exe`, so PID reuse/container-vs-host ambiguity remains. The pilot report correctly kept these cases partial/unknown.
- Persistence: `backend/internal/collector/linux/persistence.go:317-333` skips any cron line containing `=`, which can discard a valid command/environment assignment interaction, and does not model `@reboot`/special schedules. It reads unit files but not drop-ins, enablement, runtime state, or generator output.
- Security configuration: `backend/internal/collector/linux/security.go:247-307` resolves includes but does not model OpenSSH `Match`/effective configuration semantics. `CompletePolicy` can be true while runtime-effective settings remain unverified. This is a configuration snapshot, not an effective `sshd -T` result.
- File scan: `backend/internal/collector/linux/files.go:176-188` treats non-permission read errors and truncation weakly; a bounded prefix must not be promoted to a full file digest. The module's current allowlist is shallow and is not a whole-host malware scan.
- Network: `backend/internal/collector/linux/network.go:191-229` maps socket inodes through `/proc/PID/fd` but does not provide namespace-aware cross-view coverage; unresolved mappings correctly produce partial status. It does not test external reachability or cloud firewall policy.

### 4. Rules and reports are deterministic but do not yet produce a full security verdict

`backend/internal/rules/bundle.yaml:5-121` contains nine deterministic rules, all baseline-oriented except process/path signals. `backend/internal/rules/engine.go:145-181` correctly leaves failed/partial evidence as UNKNOWN and requires trusted baselines for baseline predicates. `backend/internal/report/report.go:112-169` downgrades incomplete/unknown collections to PARTIAL and adds a limitation; this is safer than claiming clean, but it is a coverage/result state rather than an incident verdict. No rule currently consumes normalized security log events, and no deterministic correlation rule links authentication, privilege, persistence, and network events.

The future AI layer must remain advisory. A standard report should state collection coverage, unresolved sources, event-window coverage, and an explicit conclusion such as “no confirmed finding in evaluated scope; compromise not excluded,” rather than a binary secure/insecure claim.

### 5. Evidence and transport boundaries are stronger than runtime coverage

`backend/internal/evidence` and `backend/internal/orchestrator` preserve raw/normalized lineage, manifest SHA verification, same-host/scan references, and UNKNOWN on failed evidence. The pilot importer (`backend/internal/orchestrator/pilot_capture.go:85-190`) is offline and intentionally does not prove remote source authenticity. The fixed wire encoder and bounded operator transport are useful delivery controls, but they do not add log coverage or establish a trusted host identity.

The actual pilot used seven quick modules and therefore could not have audited logs. Its report must remain historical PARTIAL evidence; it must not be edited to claim log review after the fact.

### 6. Task status labels need a completion audit before MVP claims

The machine DAG currently contains many nodes marked IMPLEMENTED with fixture/lab evidence while the acceptance document still says AC04–AC15 are PLANNED and HOSTSEC-43 is BLOCKED. This is an acceptable distinction only if every report and task metadata keeps implementation status separate from real Linux multi-architecture acceptance. Before the 160 rescan, review each IMPLEMENTED node's completion evidence and downgrade any node whose evidence is only synthetic, single-architecture, or non-production lab coverage to PARTIAL where its wording implies runtime completeness.

The newly updated DAG makes HOSTSEC-36 depend on HOSTSEC-46 (PLANNED) while 36 remains IMPLEMENTED. Since 36 now promises a standard scan including logs, that is no longer a coherent current completion state; preserve historical completion evidence but mark the expanded task PARTIAL until its new dependency is accepted. HOSTSEC-43 correctly remains BLOCKED. The task-level PRDs/implement plans also contain bootstrap-era `状态 PLANNED` wording while task meta says IMPLEMENTED; do not resolve this by deleting history, add an authoritative current acceptance matrix with exact supported scope and remaining gates.

### 7. Minimum P0/P1 repairs for a credible authorized standard rescan

P0:

1. Implement HOSTSEC-46 and wire `log_analysis` into standard; fixed source IDs, recent window, SSH/sudo/account/service/auditd/kernel/firewall events, rotation/truncation/permission states, bounded raw and normalized evidence, and tests.
2. Fix truncated executable/file reads so prefix hashes are never authoritative; add `hash_status` and regression tests.
3. Add effective SSH semantics (at least explicit “configuration snapshot only” status; ideally a fixed `sshd -T` read-only adapter with no arbitrary args) and keep root/password risk visible.
4. Make the 160 rescan use the corrected standard profile and produce a new scan/attempt, preserving the prior pilot as historical evidence.

P1:

1. Add namespace IDs and PID start-time revalidation for process/socket attribution.
2. Expand persistence coverage to cron special schedules, systemd drop-ins/enablement/runtime state, and explicitly mark unsupported sources.
3. Add package/version evidence and a signed offline vulnerability catalog; until catalog freshness is verified, vulnerability status remains UNKNOWN.
4. Add deterministic log correlation rules and report sections for event-window coverage, missing sources, and suspicious sequences.
5. Run the corrected collector on Linux x86_64 and ARM64 fixtures/VMs, then execute the authorized 160 standard rescan with strict host-key pin, bounded transport, no remediation, and a fresh evidence directory.

### 8. Vulnerability/tool output is not integrated into the user report

`backend/internal/orchestrator/inspect_local.go:209-218` produces tool reports and invokes `intel.Correlate(items, nil)`, which is necessarily UNKNOWN (`backend/internal/intel/correlate.go:17-20`). `backend/internal/orchestrator/report_input.go:15-20` does not pass ToolReports or Intel into `report.Input`, and `backend/internal/report/report.go:24-69` has no dedicated tool/vulnerability result fields. Thus a successful adapter or a missing vulnerability feed is not explained in the actual report contract; listing modules alone is insufficient.

The signed catalog library is a lab foundation, not a production feed. `backend/internal/vulnerability/catalog.go:157-165` matches package and an optional OS string but ignores catalog Distribution/Release fields, while `Package` at lines 182-186 has no release/architecture/source-package fields. A catalog for the wrong release/backport can therefore be inappropriate even when signed. `catalog.go:128-144` also uses unbounded ReadFile and permissive JSON decode without strict EOF/unknown/duplicate-key handling, unlike the current evidence intake contract. Before connecting this to 160, define a reviewed vendor-feed transform, fixed trust root, freshness, distribution/release/architecture applicability, bounded strict parsing, and explicit no-feed UNKNOWN. Do not create a self-signed toy feed and call it vulnerability coverage.

### 9. Required inspection domains and observed scope

| Domain | Standard product expectation | Current repository / pilot distinction | Required disposition |
|---|---|---|---|
| Host identity/resource/time | Real architecture, boot, OS/release, disks/mounts and view identity | identity collector exists; architecture reads a nonportable proc source (`system.go:151`) and pilot was partial | Fix real architecture source and report container/view context |
| Processes | PID/start identity, parent chain, user, namespaces, executable provenance/hash, suspicious/deleted indicators | inventory and two predicates exist; no independent hidden-process/rootkit view | Fix hash/race/namespace claims; preserve unknown rootkit coverage |
| Network | Listeners/connections/PID, routes/DNS, firewall rules and policy context | sockets/routes/DNS exist; ip_tables names are not effective firewall rules; local snapshot is not public exposure | Add fixed read-only firewall state adapter or explicit unsupported; no target probing |
| Accounts/authentication | UID0, admin groups/sudo, effective SSH policy, keys, successful/failed login events | passwd/group/key metadata exist; sudo parser is a simplified snapshot, auth log subset lacks timestamp/address/window | Add supported-semantics flags, effective SSH and log-event correlation |
| Persistence | system+user services/drop-ins/timers/cron/at/rc/profile/module/preload mechanisms | top-level unit/cron/profile/module inventory; no full user services/initramfs/LD_PRELOAD/loader coverage | Correct cron parsing and enumerate supported sources with gaps |
| Files/integrity | Scope-approved SUID/SGID/capabilities/world writable, trusted package integrity and critical hashes | shallow `/usr/local/bin` and `/usr/local/sbin` scan, no capabilities or full file-integrity dispatch | Expand bounded scope by explicit policy; never imply whole-disk coverage |
| Logs/security events | Auth/sudo/audit/kernel/service/package/firewall events and retention/rotation coverage | no dedicated module at audit start; HOSTSEC-46 now planned | P0 standard requirement; source/window coverage and negative tests |
| Vulnerability/lifecycle | Vendor release/backport-aware package+kernel assessment, intel freshness, EOS/EOL status | signed catalog library and version ordering exist; current orchestrator passes nil catalog | Integrate trusted applicable feed or clearly state NOT_COVERED |
| Malware/rootkit | Installed AV/YARA signatures/rule provenance, scoped file hashes, independent rootkit limits | adapters PARTIAL; pilot did not run them | Report tool availability/versions/signature age and NOT_RUN; do not install/update automatically |
| Security baseline | Runtime audit/firewall/LSM controls, auth/PAM/permissions/kernel/sysctl hardening | config file snapshots only, nine minimum rules largely baseline dependent | Add policy-based absolute misconfiguration rules; absence remains UNKNOWN |
| Drift/history | Trusted approved baseline and previous-attempt comparison | baseline candidate flow exists; first pilot intentionally untrusted | No automatic approval of current potentially compromised state |
| Evidence/report | Source/scan/attempt identity, raw/normalized lineage, per-domain coverage, supported conclusions | local SHA lineage works; source authenticity unverified; report omits tool/intel details | Version report contract and expose all unavailable/partial outcomes |

This is a product coverage checklist, not a claim that every optional domain must run on every quick inspection. Mandatory standard domains and policy-dependent add-ons must be explicit before a plan is executed.

## Recommended dependency sequence

`HOSTSEC-46` → collector wire/dispatch and evidence tests → hash/namespace/persistence hardening → standard profile end-to-end → deterministic log rules/report fields → independent adversarial check → authorized 160 standard rescan → human-readable conclusion. Do not call the rescan a clean bill of health if any required log source is unavailable or any core module is partial.

## Required 160 retest checklist

1. Reuse only the explicit single-host root read-only authorization, fixed SSH host-key pin, and reviewed new Collector digest. Fresh scan/attempt/output; preserve the previous quick snapshot.
2. Execute actual standard Collector modules: host identity, process, network, account, service, persistence, security configuration, bounded package and targeted-file metadata, and dedicated bounded log analysis. Unsupported virtual modules must not be invoked and presented as completed collectors.
3. Log evidence must identify requested/actual time window, first/last observed event, source availability, read bytes/lines, truncation/rotation/parse errors, SSH success/failure, sudo/su and service/audit/security-control events. No matches is meaningful only within this evidenced scope.
4. Confirm root SSH/password observations are explicitly snapshot or effective-policy results; include parsed control flags and any unresolved Match/Include semantics. Do not test password login or weaken SSH trust.
5. Confirm executable hashes represent complete files, process identity is guarded against PID reuse, namespace ambiguity is explicit, cron special schedules/equality-containing commands are not silently dropped, and systemd unsupported states stay gaps.
6. Persist tool and vulnerability execution status, version/feed provenance or explicit NOT_RUN/UNKNOWN in JSON and Markdown. A missing tool/feed is an incomplete domain, not zero risk.
7. Recompute all new evidence SHA/size entries, verify same-host/scan references, keep sensitive records local0600/dirs0700, and ensure normalized event summaries reveal no credentials or full command lines to AI.
8. Deliver an evidence-backed plain-language conclusion: confirmed suspicious events/findings and their severity, high-risk configurations separately from compromise evidence, urgent proposed actions, and the exact unresolved blind spots. Do not describe a rescan with unavailable required sources as fully passed.

## Caveats / Not Found

- No raw pilot capture, target address, key fingerprint, argv or private report was read for this audit.
- No external documentation or live host state was used; this is a repository implementation audit. Other implementation lanes are concurrently changing these files; findings describe the read snapshot and must be rechecked after integration. A newly appearing test is not itself proof that its fix has passed.
- A standard rescan remains credential/production-bound and must use the already established explicit single-host authorization and strict pin; no broader target authorization is inferred.
