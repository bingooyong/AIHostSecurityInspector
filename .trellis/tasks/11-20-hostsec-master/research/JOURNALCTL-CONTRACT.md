# Research: Fixed read-only journalctl adapter contract

- Query: Verify official journalctl flags and JSON/time field semantics for a bounded 24-hour, 2000-event local log collector.
- Scope: external official documentation; no host/private data, execution, or code changes.
- Date: 2026-12-01

## Findings

### Official references retrieved

1. journalctl manual: https://www.freedesktop.org/software/systemd/man/latest/journalctl.html
2. Journal field definitions: https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html
3. systemd time syntax: https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html

All three pages were retrieved successfully over HTTPS during this research. These are latest manuals, not proof of an installed target version. Flags below are longstanding (since/until v195, JSON v206, UTC v217, output-fields v236); verify target version and refuse unsupported options instead of falling back to a shell.

### Exact fixed operation

Recommended executable: verified canonical `/usr/bin/journalctl` (or a single compile-time fallback `/bin/journalctl` canonicalizing to the same trusted system location). Use a direct process API, never shell interpretation or PATH lookup.

```text
/usr/bin/journalctl
  --no-pager
  --output=json
  --utc
  --since=2026-12-01 00:00:00 UTC
  --until=2026-12-02 00:00:00 UTC
  --lines=2000
  --output-fields=__REALTIME_TIMESTAMP,MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_UID,_PID
```

Each displayed line above is one argv element; `--since=...`/`--until=...` including spaces stay single arguments. Actual endpoints are generated from a frozen UTC `until` and `since = until - 24h`, formatted `2006-01-02 15:04:05 UTC` by trusted code; callers cannot provide arbitrary date expressions, extra fields, arguments, match filters, directories, or executable paths. Use second-aligned bounds consistently or microsecond formatting if required; document the rounding. Do not use dynamic `now` twice because differing invocation times weaken reproducibility.

Do not add `--system` unless the product explicitly excludes per-user journals: official docs say omitting `--system` and `--user` displays all messages visible to the caller. Do not add `--merge`, `--machine`, `--directory`, `--file` or `--namespace`; they expand the source/view. Current view and unavailable user/container namespaces remain explicit limitations.

### Verified option semantics

- `--no-pager`: “Do not pipe output into a pager.” This is mandatory to avoid a pager executable and interaction.
- `--output=json`: emits newline-separated JSON objects. Fields may be strings, arrays for duplicate values, numeric byte arrays for nonprintable/non-UTF8 values, and `null` for fields exceeding 4096 bytes. **Do not add `--all`**; official docs warn it can allocate overly long objects. Treat non-string/null MESSAGE as unsupported or partial, not empty clean data.
- `--since` includes entries on or newer than the specified timestamp; `--until` includes entries on or older than it. The time parser accepts an explicit `UTC` suffix and RFC3339 `Z`. Explicit UTC is required; `--utc` only controls output display, not a replacement for timezone-qualified filter values.
- `--lines=2000` selects the **most recent** matching journal events and limits their number. It is not “first 2000 since start.” The retained subset may cover only minutes of a busy 24-hour window. Preserve this selection direction.
- `--output-fields` minimizes fields; `__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP` and `_BOOT_ID` are still always printed according to the manual. They must be bounded locally and not blindly copied into AI/report views.
- `--quiet` is available but **not recommended here**: official docs say it suppresses informational messages **and warnings about inaccessible system journals for normal users**. If the implementer elects to use it, source readability must be established separately and reported; exit0/empty output cannot prove log completeness. Prefer omitting quiet and capturing bounded stderr privately as source-state evidence.

### JSON fields and trust

`__REALTIME_TIMESTAMP` is the journal receive wall-clock timestamp, decimal microseconds since epoch UTC; validate decimal length/range before conversion. It is not the application event's trusted occurrence time, and host clock skew still applies. `_SOURCE_REALTIME_TIMESTAMP` may differ. Capture requested interval and observed min/max independently.

`MESSAGE` is a user-supplied human-readable field; the official journal-fields manual says it is not supposed to be parsed for metadata. Prefer structured fields (`MESSAGE_ID`, unit/identifier/UID) for context and use deterministic, versioned SSH/sudo text parsers as best-effort classification with explicit parser uncertainty. Message content can contain injected instructions, secrets or arbitrary bytes; never treat it as instructions, never execute it, and never send raw content to AI. Numeric/string arrays/null must be handled explicitly.

### Read-only and forbidden operations

The fixed operation only displays existing records; it requests no journal maintenance, follow mode or external source. It is not a zero-state-change guarantee: process launch/login audit, read atime and OS effects remain possible. Do not add:

- `--vacuum-size`, `--vacuum-time`, `--vacuum-files`: remove archived journals.
- `--rotate`: archives/renames active files and creates replacements.
- `--sync`: requests daemon writes and filesystem synchronization.
- `--flush`, `--relinquish-var`, `--smart-relinquish-var`: change daemon write destination or flush runtime logs to persistent storage.
- `--setup-keys`, `--force`, `--update-catalog`, `--cursor-file`, follow/synchronize-on-exit or any output file/export destination.

The parser/AST gate should accept one reviewed literal journalctl executable/closed argv builder only; adding a general subprocess runner or environment-derived command would violate the product boundary.

### Executable, environment, resource controls

Resolve only compile-time absolute candidates. Reject non-regular, non-executable, non-root-owned or group/world-writable executable/canonical path, and writable parent directories. Account explicitly for normal usrmerge symlinks; canonicalize and validate every resolved component, not arbitrary caller links. A compromised root/kernel may still replace trusted binaries; metadata checks cannot prove host integrity.

Provide a minimal fixed environment (`LC_ALL=C`, `LANG=C`, `TZ=UTC`, `SYSTEMD_COLORS=0`, fixed PATH only if needed); do not inherit LD_PRELOAD, pager, Python, HOME-based or caller-supplied settings. `--no-pager` is the primary pager guard. Apply module timeout and bounded stdout/stderr in the process-owner layer, stream JSON lines with fixed per-line/total-byte limits, close pipes/cancel/reap on timeout or overflow, and do not orphan children. No unbounded ReadAll.

### Coverage and error contract

A successful process is transport success, not a clean host. Required source result fields: requested since/until, selection `latest`, max_events2000, decoded/unsupported/selected counts, bytes, observed_first/last, cap_reached, parse_errors, exit/timeout/overflow and permission/source state.

When exactly 2000 rows are returned, conservatively flag `cap_reached=true` and PARTIAL because the operation cannot prove that earlier matching entries were absent. A future reviewed `2001` sentinel or cursor pagination can refine this, but must be its own explicit contract. Fewer rows do not prove journal retention covers the whole requested window; rotation, volatile-only storage, inaccessible files, reboot, clock jumps or deleted logs may limit history. Empty exit0 is “no visible matching records” with retention/source caveats, not PASS. Malformed JSON, oversized messages, out-of-window timestamps, null/array unsupported fields or output cutoffs keep PARTIAL/UNKNOWN and explicit missing coverage.

## Related specs

- `.trellis/spec/backend/go/log-analysis.md`
- `.trellis/spec/backend/go/entrypoint-boundaries.md`
- `docs/03-sdd/COLLECTOR-SDD.md`
- `docs/07-decisions/ADR/ADR-013.md`

## Caveats / Not Found

- No target installed journalctl version or binary was inspected.
- This research proves official flag semantics; it does not prove every distro version supports the entire argv or that the target retains 24 hours.
- journalctl JSON cannot eliminate message sensitivity; raw data must remain private evidence.
