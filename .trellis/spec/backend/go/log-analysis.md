# Linux log analysis code-spec

状态：PARTIAL，HOSTSEC-46。固定文本源和 live journalctl 适配已实现并有 fixture/race 证据；目标发行版版本、日志保留、双架构和真实主机验收仍未完成。

## 1. Scope / Trigger

触发：复核真实主机试点时发现 `security_config` 只采集 audit/syslog/journald 配置状态，未读取事件内容。标准主机巡检必须审计近期认证、提权、账号、服务和审计事件；不能把配置检查当日志审计。

`quick` 只检查日志源健康元数据；`standard` 执行固定近期时间窗的有界事件摘要；`deep` 在批准的更长时间窗内扩展事件类型并跨源关联；`incident-response` 只执行审批中明确的定向时间窗和事件类型。

## 2. Signatures

```go
type LogAnalysisRequest struct {
    Profile       string
    Sources       []LogSourceID // fixed IDs only; no arbitrary path
    Since, Until  time.Time
    Limits        LogLimits
}

type LogAnalysisResult struct {
    Status       domain.CollectionStatus
    Completeness domain.Completeness
    SourceStates []LogSourceState
    Events       []NormalizedSecurityEvent
    Summaries    []EventSummary
    Warnings     []string
}
```

The Collector receives the request through the existing typed module contract. It does not receive shell, SQL, regex, arbitrary path, or executable arguments.

## 3. Contracts

Fixed source IDs are `journald`, `auth_log`, `syslog`, `auditd`, `kernel_log`, and `package_manager_log` where supported by the platform. The resolver maps IDs to approved platform paths/APIs; callers cannot supply paths. On a live Linux root, `journald` uses only the reviewed `/usr/bin/journalctl` adapter with a frozen UTC 24-hour window, JSON output, `--no-pager`, fixed fields and a 2,000-row cap. Rooted fixtures never execute it; unsupported/missing versions remain partial.

For a live Linux root, `journald` is read only through the fixed `/usr/bin/journalctl` adapter. Its frozen UTC query is `--no-pager --output=json --utc --since=<until-24h UTC> --until=<until UTC> --lines=2000 --output-fields=<closed list>`. It uses a minimal environment, 30-second process budget, bounded stdout/stderr, and process-group cleanup. The only `os/exec` import allowed in the Collector is `backend/internal/collector/linux/journal.go`; rooted fixtures use a fake executor and never execute a host process.

Required normalized event fields are `event_type`, `observed_at` (when parseable), `source_id`, `actor_hash_or_redacted`, `target`, `outcome`, `record_fingerprint`, and `evidence_id` after evidence persistence. Raw lines remain local evidence and are never sent to an AI provider.

The event allowlist covers SSH authentication success/failure, sudo/su and privilege changes, account/key/group changes, service start/stop/failure, audit configuration changes, firewall changes, kernel/module events, and log rotation/truncation/clock anomalies. Parsing is deterministic; AI is not used for event extraction.

`standard` uses a fixed default recent window and bounded line/byte budgets. `deep` and IR may use a larger window only when approval binds the time range, source set, host, profile, and budgets.

## 4. Validation & Error Matrix

| Condition | Result |
|---|---|
| Unknown source ID or caller-provided path | Reject request; exit/config error |
| `until <= since`, future window, or window exceeds profile budget | Reject request |
| Source missing or permission denied | Source `unavailable`/`permission_denied`; module PARTIAL or UNKNOWN |
| Malformed or unparseable records | Preserve bounded parse warning; never infer PASS |
| Log rotation/truncation or clock discontinuity detected | Emit explicit limitation/event; do not claim complete history |
| Line/byte/time/resource limit reached | PARTIAL with omitted count and limit evidence |
| No matching events | PASS only for the evaluated source/window with complete evidence; never means host is clean |

## 5. Good / Base / Bad Cases

- Good: fixed `auth_log` and `auditd` sources, bounded 24-hour window, complete parse, counts and evidence references agree.
- Base: journald is present but auditd is absent; report source absence and keep unrelated rules UNKNOWN.
- Bad: caller passes `/var/log/*`, a shell pipeline, or a regex; reject before any read.
- Bad: permission denied or a rotated file is treated as an empty clean log; return PARTIAL/UNKNOWN.
- Bad: invoking `journalctl` through PATH, a shell, caller-supplied filters, `--vacuum`, `--rotate`, or `--sync`; reject the operation.
- Bad: `journalctl --all`, `--file`, `--directory`, `--vacuum-*`, `--rotate`, `--sync`, `--flush`, or a caller-provided executable is accepted; reject the operation.

## 6. Tests Required

- Fixture tests for SSH brute-force, successful root login, sudo escalation, account/key change, service failure, audit rule change, firewall change, log rotation and clock skew.
- Source availability tests for journald-only, auth.log-only, auditd missing, permission denied, malformed lines and compressed/rotated files.
- Bounds tests assert maximum lines/bytes/window, deterministic ordering, cancellation, no symlink escape and no arbitrary path/command execution.
- Evidence tests assert raw bytes stay local, normalized events reference real same-host/scan evidence, and incomplete sources cannot yield PASS.
- Profile tests assert quick metadata-only, standard bounded audit, deep approval/time-window expansion and IR exact scope.

## 7. Wrong vs Correct

### Wrong

Treat `auditd=enabled` or `syslog_config_present=true` as proof that authentication and privilege events were reviewed.

### Correct

Record configuration state separately, read only fixed authorized sources, summarize the bounded event window, preserve missing/permission/rotation limitations, and leave unsupported conclusions UNKNOWN.
