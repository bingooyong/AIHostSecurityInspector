package linux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

const (
	ModuleLogAnalysis       = "log_analysis"
	logWindow               = 24 * time.Hour
	maxLogBytes       int64 = 1 << 20
	maxLogSourceBytes int64 = 128 << 10
	maxLogEvents            = 256
	maxLogLines             = 12000
	maxLogLineBytes         = 8192
)

// Logs audits fixed local Linux text sources and, on a live root, the reviewed
// bounded journalctl adapter. Raw messages and command arguments are never
// exported: each selected event retains a source/line digest.
type Logs struct {
	Root    string
	Now     func() time.Time
	Live    bool
	reader  logReader
	journal journalExecutor
}
type logSource struct{ id, file string }

var fixedLogSources = []logSource{
	{"auth_log", "auth.log"}, {"auth_log", "auth.log.1"}, {"auth_log", "secure"}, {"auth_log", "secure.1"},
	{"auditd", "audit/audit.log"}, {"auditd", "audit/audit.log.1"},
	{"syslog", "syslog"}, {"syslog", "messages"}, {"kernel_log", "kern.log"}, {"package_manager_log", "dpkg.log"},
}

type logRead struct {
	data       []byte
	readBytes  int
	readSHA256 string
	size       int64
	modified   time.Time
	tail       bool
	changed    bool
}
type logReader interface {
	Read(context.Context, string, int64) (logRead, error)
	JournalState() string
	Close() error
}
type rootedLogReader struct {
	root     *os.Root
	hostRoot *os.Root
}

var errLogFileRejected = errors.New("log source is not a regular non-symlink file")

func openLogReader(root string) (*rootedLogReader, error) {
	host, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"var", "var/log"} {
		st, e := host.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
			_ = host.Close()
			if e != nil {
				return nil, e
			}
			return nil, errLogFileRejected
		}
	}
	logInfo, err := host.Lstat("var/log")
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	logs, err := host.OpenRoot("var/log")
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	openedInfo, err := logs.Stat(".")
	if err != nil || !os.SameFile(logInfo, openedInfo) {
		_ = logs.Close()
		_ = host.Close()
		return nil, errLogFileRejected
	}
	return &rootedLogReader{root: logs, hostRoot: host}, nil
}
func (r *rootedLogReader) Close() error { return errors.Join(r.root.Close(), r.hostRoot.Close()) }
func (r *rootedLogReader) JournalState() string {
	for _, p := range []string{"var/log/journal", "run/log/journal"} {
		if s, e := r.hostRoot.Lstat(p); e == nil && s.IsDir() {
			return "unsupported_binary_journal"
		} else if isPermission(e) {
			return "permission_denied"
		}
	}
	return "not_available"
}
func (r *rootedLogReader) Read(ctx context.Context, name string, limit int64) (logRead, error) {
	var out logRead
	if err := ctx.Err(); err != nil {
		return out, err
	}
	// Names originate only in fixedLogSources. Reject links and special files
	// before opening; O_NONBLOCK/O_NOFOLLOW close the final-component FIFO/link race.
	for _, p := range []string{strings.Split(name, "/")[0], name} {
		st, e := r.root.Lstat(p)
		if e != nil {
			return out, e
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return out, errLogFileRejected
		}
	}
	st, e := r.root.Lstat(name)
	if e != nil {
		return out, e
	}
	if !st.Mode().IsRegular() {
		return out, errLogFileRejected
	}
	f, e := r.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return out, e
	}
	defer func() { _ = f.Close() }()
	before, e := f.Stat()
	if e != nil {
		return out, e
	}
	if !before.Mode().IsRegular() || !os.SameFile(st, before) {
		return out, errLogFileRejected
	}
	out.size = before.Size()
	out.modified = before.ModTime()
	offset := int64(0)
	if out.size > limit {
		offset = out.size - limit
		out.tail = true
	}
	if _, e = f.Seek(offset, io.SeekStart); e != nil {
		return out, e
	}
	out.data, e = io.ReadAll(io.LimitReader(f, limit))
	if e != nil {
		return out, e
	}
	out.readBytes = len(out.data)
	out.readSHA256 = logDigest(out.data)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	after, e := f.Stat()
	if e != nil {
		return out, e
	}
	current, e := r.root.Lstat(name)
	out.changed = e != nil || !os.SameFile(before, current) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime())
	if out.tail {
		if n := bytes.IndexByte(out.data, '\n'); n >= 0 {
			out.data = out.data[n+1:]
		} else {
			out.data = nil
		}
	}
	return out, nil
}

type logSourceState struct {
	SourceID      string `json:"source_id"`
	File          string `json:"source_file"`
	Status        string `json:"status"`
	BytesRead     int    `json:"bytes_read"`
	FileBytes     int64  `json:"file_bytes"`
	SHA256        string `json:"read_bytes_sha256,omitempty"`
	Lines         int    `json:"lines"`
	ParseErrors   int    `json:"parse_errors"`
	OutsideWindow int    `json:"outside_window"`
	EventCount    int    `json:"event_count"`
	Oldest        string `json:"oldest_observed_at,omitempty"`
	Newest        string `json:"newest_observed_at,omitempty"`
	TailLimited   bool   `json:"tail_limited"`
	Changed       bool   `json:"changed_during_read"`
	Selection     string `json:"selection,omitempty"`
	RowLimit      int    `json:"row_limit,omitempty"`
	Retention     string `json:"retention,omitempty"`
	ToolVersion   string `json:"tool_version,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	StderrBytes   int    `json:"stderr_bytes,omitempty"`
	StderrSHA256  string `json:"stderr_sha256,omitempty"`
	OutputLimited bool   `json:"output_limited,omitempty"`
	TimedOut      bool   `json:"timed_out,omitempty"`
	RowCapReached bool   `json:"row_cap_reached,omitempty"`
	Unsupported   int    `json:"unsupported_records,omitempty"`
	EventsLimited bool   `json:"events_limited,omitempty"`
}
type securityLogEvent struct {
	EventType   string `json:"event_type"`
	ObservedAt  string `json:"observed_at"`
	SourceID    string `json:"source_id"`
	SourceFile  string `json:"source_file"`
	Outcome     string `json:"outcome"`
	ActorHash   string `json:"actor_hash,omitempty"`
	PeerHash    string `json:"peer_hash,omitempty"`
	RootActor   bool   `json:"root_actor"`
	AuthMethod  string `json:"authentication_method,omitempty"`
	Target      string `json:"target"`
	Fingerprint string `json:"record_fingerprint"`
	TimeAssumed bool   `json:"year_timezone_assumed"`
}
type logInventory struct {
	Since       string             `json:"since"`
	Until       string             `json:"until"`
	Sources     []logSourceState   `json:"sources"`
	Events      []securityLogEvent `json:"events"`
	EventCounts map[string]int     `json:"event_counts"`
	Limits      map[string]int64   `json:"limits"`
	Caveats     []string           `json:"caveats"`
}

func (l Logs) Collect(ctx context.Context, req collector.Request) (collector.Result, error) {
	system := System{Root: l.Root, Now: l.Now, Live: l.Live}
	started := system.now().UTC()
	result := collector.Result{ModuleID: ModuleLogAnalysis, Version: collector.Version, StartedAt: started.Format(domain.TimeLayout), Status: domain.CollectionFailed, Completeness: domain.CompletenessUnavailable, Records: []map[string]any{}, RawRefs: []string{}, Warnings: []string{}}
	if e := ctx.Err(); e != nil {
		return system.finish(result, started, statusForContext(e), "MODULE_CANCELLED"), e
	}
	if e := req.Validate(); e != nil {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), e
	}
	if req.ModuleID != ModuleLogAnalysis || req.Profile != domain.ProfileStandard {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), &domain.Error{Code: domain.CodeInvalidID, Message: "log audit requires the standard profile"}
	}
	if req.Limits.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Limits.Timeout)
		defer cancel()
	}
	if e := validateRootMode(l.Root, l.Live); e != nil {
		return system.finish(result, started, domain.CollectionNotAvailable, "ROOT_REJECTED"), nil
	}
	reader := l.reader
	if reader == nil {
		opened, e := openLogReader(l.Root)
		if e != nil {
			result.Warnings = append(result.Warnings, "log_root_unavailable")
			return system.finish(result, started, domain.CollectionNotAvailable, "LOG_ROOT_UNAVAILABLE"), nil
		}
		reader = opened
		defer func() { _ = opened.Close() }()
	}
	total := maxLogBytes
	if req.Limits.MaxBytes > 0 && req.Limits.MaxBytes < total {
		total = req.Limits.MaxBytes
	}
	eventMax := maxLogEvents
	if req.Limits.MaxRecords > 0 && req.Limits.MaxRecords < eventMax {
		eventMax = req.Limits.MaxRecords
	}
	inv := logInventory{Since: started.Add(-logWindow).Format(domain.TimeLayout), Until: started.Format(domain.TimeLayout), Sources: []logSourceState{}, Events: []securityLogEvent{}, EventCounts: map[string]int{}, Limits: map[string]int64{"total_read_bytes": total, "source_read_bytes": maxLogSourceBytes, "events": int64(eventMax), "lines": maxLogLines, "line_bytes": maxLogLineBytes, "window_seconds": int64(logWindow / time.Second)}, Caveats: []string{"raw_log_lines_and_command_arguments_not_exported", "read_bytes_sha256_is_not_preserved_source_evidence", "missing_events_do_not_exclude_intrusion", "syslog_without_year_uses_host_local_timezone_and_inferred_year", "binary_journald_not_decoded", "compressed_rotations_not_read", "no_trusted_baseline_for_log_deletion", "window_completeness_not_proven_by_first_last_record"}}
	if !l.Live {
		inv.Sources = append(inv.Sources, logSourceState{SourceID: "journald", Status: reader.JournalState()})
	} else {
		for i, caveat := range inv.Caveats {
			if caveat == "binary_journald_not_decoded" {
				inv.Caveats[i] = "journal_retention_and_source_authenticity_not_proven"
			}
		}
		inv.Caveats = append(inv.Caveats, "journal_message_text_classification_is_best_effort", "journal_and_text_sources_may_duplicate_events", "journal_query_bounds_truncated_to_utc_seconds")
	}
	remaining := total
	lineCount := 0
	readable := 0
	for _, source := range fixedLogSources {
		if e := ctx.Err(); e != nil {
			result.Completeness = domain.CompletenessPartial
			return system.finish(result, started, statusForContext(e), "MODULE_"+strings.ToUpper(statusForContext(e))), nil
		}
		state := logSourceState{SourceID: source.id, File: source.file, Status: "not_available"}
		if remaining <= 0 || lineCount >= maxLogLines {
			state.Status = "budget_exhausted"
			inv.Sources = append(inv.Sources, state)
			continue
		}
		limit := min(remaining, maxLogSourceBytes)
		got, e := reader.Read(ctx, source.file, limit)
		if e != nil {
			switch {
			case isContext(e):
				return system.finish(result, started, statusForContext(e), "MODULE_"+strings.ToUpper(statusForContext(e))), nil
			case isPermission(e):
				state.Status = "permission_denied"
			case isNotExist(e):
				state.Status = "not_available"
			case errors.Is(e, errLogFileRejected):
				state.Status = "rejected_file"
			default:
				state.Status = "read_failed"
			}
			inv.Sources = append(inv.Sources, state)
			continue
		}
		readable++
		remaining -= int64(got.readBytes)
		state.Status = "success"
		state.BytesRead = got.readBytes
		state.FileBytes = got.size
		state.SHA256 = got.readSHA256
		state.TailLimited = got.tail
		state.Changed = got.changed
		if got.tail || got.changed {
			state.Status = "partial"
		}
		for _, raw := range bytes.Split(got.data, []byte{'\n'}) {
			if len(raw) == 0 {
				continue
			}
			if e := ctx.Err(); e != nil {
				break
			}
			if lineCount >= maxLogLines {
				state.Status = "partial"
				break
			}
			lineCount++
			state.Lines++
			if len(raw) > maxLogLineBytes {
				state.ParseErrors++
				state.Status = "partial"
				continue
			}
			at, assumed, ok := parseLogTime(string(raw), started)
			if !ok {
				state.ParseErrors++
				state.Status = "partial"
				continue
			}
			stamp := at.UTC().Format(domain.TimeLayout)
			if state.Oldest == "" || stamp < state.Oldest {
				state.Oldest = stamp
			}
			if stamp > state.Newest {
				state.Newest = stamp
			}
			if at.Before(started.Add(-logWindow)) || at.After(started) {
				state.OutsideWindow++
				continue
			}
			event, ok := parseSecurityLogEvent(string(raw))
			if !ok {
				continue
			}
			event.ObservedAt = stamp
			event.TimeAssumed = assumed
			event.SourceID = source.id
			event.SourceFile = source.file
			event.Fingerprint = logDigest(raw)
			state.EventCount++
			inv.EventCounts[event.EventType+":"+event.Outcome]++
			if len(inv.Events) < eventMax {
				inv.Events = append(inv.Events, event)
			} else {
				state.Status = "partial"
			}
		}
		inv.Sources = append(inv.Sources, state)
		result.RawRefs = append(result.RawRefs, "var/log/"+source.file)
	}
	if l.Live {
		journal := l.journal
		if journal == nil {
			journal = runFixedJournal
		}
		jr := collectJournal(ctx, started, journal, eventMax-len(inv.Events))
		inv.Sources = append(inv.Sources, jr.state)
		inv.Events = append(inv.Events, jr.events...)
		for name, count := range jr.counts {
			inv.EventCounts[name] += count
		}
		result.RawRefs = append(result.RawRefs, "journald:journalctl")
		if jr.state.BytesRead > 0 || jr.state.ExitCode != nil && *jr.state.ExitCode == 0 && jr.state.ToolVersion != "" {
			readable++
		}
		if jr.state.Status != "success" {
			result.Warnings = append(result.Warnings, "journald_"+jr.state.Status)
		}
	}
	sort.SliceStable(inv.Events, func(i, j int) bool {
		a, b := inv.Events[i], inv.Events[j]
		if a.ObservedAt != b.ObservedAt {
			return a.ObservedAt < b.ObservedAt
		}
		if a.SourceFile != b.SourceFile {
			return a.SourceFile < b.SourceFile
		}
		return a.Fingerprint < b.Fingerprint
	})
	encoded, e := toRecordMap(inv)
	if e != nil {
		return system.finish(result, started, domain.CollectionFailed, "ENCODE_FAILED"), nil
	}
	result.Records = []map[string]any{encoded}
	result.Completeness = domain.CompletenessPartial
	result.Warnings = append(result.Warnings, "log_sources_and_window_coverage_incomplete", "raw_log_bytes_not_preserved", "compressed_rotations_not_supported")
	if !l.Live {
		result.Warnings = append(result.Warnings, "journald_not_executed_for_rooted_fixture")
	}
	if readable == 0 {
		result.Completeness = domain.CompletenessUnavailable
		return system.finish(result, started, domain.CollectionNotAvailable, "NO_READABLE_LOG_SOURCE"), nil
	}
	if e := ctx.Err(); e != nil {
		return system.finish(result, started, statusForContext(e), "MODULE_"+strings.ToUpper(statusForContext(e))), nil
	}
	return system.finish(result, started, domain.CollectionPartial, "PARTIAL_LOG_ANALYSIS"), nil
}
func logDigest(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }

func parseLogTime(raw string, now time.Time) (time.Time, bool, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return time.Time{}, false, false
	}
	if v, e := time.Parse(time.RFC3339Nano, fields[0]); e == nil {
		return v, false, true
	}
	if strings.HasPrefix(raw, "type=") {
		if i := strings.Index(raw, "audit("); i >= 0 {
			part := raw[i+6:]
			if j := strings.IndexByte(part, ':'); j >= 0 {
				seconds, e := strconv.ParseFloat(part[:j], 64)
				if e == nil && seconds > 0 {
					return time.Unix(int64(seconds), int64((seconds-float64(int64(seconds)))*1e9)), false, true
				}
			}
		}
	}
	if len(raw) >= 19 {
		if v, e := time.ParseInLocation("2006-01-02 15:04:05", raw[:19], time.Local); e == nil {
			return v, true, true
		}
	}
	if len(raw) >= 15 {
		if v, e := time.ParseInLocation("Jan _2 15:04:05", raw[:15], time.Local); e == nil {
			v = time.Date(now.Year(), v.Month(), v.Day(), v.Hour(), v.Minute(), v.Second(), 0, time.Local)
			if v.After(now.Add(24 * time.Hour)) {
				v = v.AddDate(-1, 0, 0)
			}
			return v, true, true
		}
	}
	return time.Time{}, false, false
}
func parseSecurityLogEvent(raw string) (securityLogEvent, bool) {
	low := strings.ToLower(raw)
	e := securityLogEvent{Outcome: "observed", Target: "host"}
	switch {
	case strings.Contains(low, "sshd") && (strings.Contains(low, "failed password") || strings.Contains(low, "invalid user") || strings.Contains(low, "authentication failure")):
		e.EventType = "ssh_authentication"
		e.Outcome = "failure"
		e.Target = "sshd"
	case strings.Contains(low, "sshd") && (strings.Contains(low, "accepted publickey") || strings.Contains(low, "accepted password") || strings.Contains(low, "accepted keyboard-interactive")):
		e.EventType = "ssh_authentication"
		e.Outcome = "success"
		e.Target = "sshd"
	case strings.Contains(low, "sudo:") || strings.Contains(low, "sudo[") || strings.Contains(low, "su[") || strings.Contains(low, "su:"):
		e.EventType = "privilege_use"
		e.Target = "sudo_su"
		if strings.Contains(low, "authentication failure") || strings.Contains(low, "not in the sudoers") || strings.Contains(low, "incorrect password") {
			e.Outcome = "failure"
		}
	case strings.Contains(low, "useradd[") || strings.Contains(low, "userdel[") || strings.Contains(low, "usermod[") || strings.Contains(low, "groupadd[") || strings.Contains(low, "groupdel[") || strings.Contains(low, "passwd[") || strings.Contains(low, "authorized_keys"):
		e.EventType = "account_or_key_change"
		e.Target = "account_control"
	case strings.Contains(low, "type=user_auth") || strings.Contains(low, "type=user_login") || strings.Contains(low, "type=user_acct"):
		e.EventType = "audit_authentication"
		e.Target = "auditd"
		if strings.Contains(low, "res=failed") || strings.Contains(low, "res=no") {
			e.Outcome = "failure"
		} else if strings.Contains(low, "res=success") {
			e.Outcome = "success"
		}
	case strings.Contains(low, "type=config_change") || strings.Contains(low, "auditd") && (strings.Contains(low, "stopping") || strings.Contains(low, "terminated") || strings.Contains(low, "starting")):
		e.EventType = "audit_control_change"
		e.Target = "auditd"
	case strings.Contains(low, "ufw ") || strings.Contains(low, "iptables") || strings.Contains(low, "nftables"):
		e.EventType = "firewall_event"
		e.Target = "firewall"
	case strings.Contains(low, "systemd[") && (strings.Contains(low, "started ") || strings.Contains(low, "stopped ") || strings.Contains(low, "failed ") || strings.Contains(low, "starting ") || strings.Contains(low, "stopping ")):
		e.EventType = "service_state"
		e.Target = "systemd"
		if strings.Contains(low, "failed ") {
			e.Outcome = "failure"
		}
	case strings.Contains(low, "kernel:") && (strings.Contains(low, "module") || strings.Contains(low, "segfault") || strings.Contains(low, "out of memory") || strings.Contains(low, "oom-kill") || strings.Contains(low, "apparmor=") || strings.Contains(low, "avc:")):
		e.EventType = "kernel_security"
		e.Target = "kernel"
	case strings.Contains(low, "logrotate") || strings.Contains(low, "journal") && (strings.Contains(low, "rotat") || strings.Contains(low, "corrupt") || strings.Contains(low, "vacuum") || strings.Contains(low, "time jumped")) || strings.Contains(low, "rsyslog") && strings.Contains(low, "truncat"):
		e.EventType = "log_integrity_signal"
		e.Target = "logging"
	case strings.Contains(low, "time has been changed") || strings.Contains(low, "clock change") || strings.Contains(low, "time jumped"):
		e.EventType = "clock_change"
		e.Target = "clock"
	case strings.Contains(low, " install ") || strings.Contains(low, " upgrade ") || strings.Contains(low, " remove "):
		e.EventType = "package_change"
		e.Target = "package_manager"
	default:
		return e, false
	}
	// Values never interpreted as instructions and never exported verbatim.
	fields := strings.Fields(raw)
	for i, f := range fields {
		if (f == "for" || f == "user") && i+1 < len(fields) {
			name := fields[i+1]
			if name == "invalid" && i+3 < len(fields) && fields[i+2] == "user" {
				name = fields[i+3]
			}
			e.ActorHash = logDigest([]byte("actor:" + name))
			e.RootActor = name == "root"
		}
		if f == "from" && i+1 < len(fields) {
			e.PeerHash = logDigest([]byte("peer:" + fields[i+1]))
		}
	}
	if e.EventType == "ssh_authentication" {
		switch {
		case strings.Contains(low, "password"):
			e.AuthMethod = "password"
		case strings.Contains(low, "publickey"):
			e.AuthMethod = "publickey"
		case strings.Contains(low, "keyboard-interactive"):
			e.AuthMethod = "keyboard-interactive"
		default:
			e.AuthMethod = "unknown"
		}
	}
	return e, true
}
