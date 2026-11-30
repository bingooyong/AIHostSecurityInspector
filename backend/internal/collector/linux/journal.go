package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const journalRows = 2000
const journalStdoutBytes = 1 << 20
const journalStderrBytes = 16 << 10
const journalLineBytes = 32 << 10
const journalTimeFormat = "2006-01-02 15:04:05 UTC"
const journalOutputFields = "--output-fields=__REALTIME_TIMESTAMP,MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_UID,_PID"

type journalRun struct {
	stdout, stderr     []byte
	exitCode           int
	err                error
	overflow, timedOut bool
}

// journalExecutor is internal test injection, not a product command interface.
// The only production executor accepts frozen time plus a version-query boolean.
type journalExecutor func(context.Context, time.Time, bool) journalRun

type journalResult struct {
	state  logSourceState
	events []securityLogEvent
	counts map[string]int
}

// journalQueryArgs is closed and checked structurally by the AST boundary gate.
func journalQueryArgs(until time.Time) []string {
	until = until.UTC().Truncate(time.Second)
	return []string{"--no-pager", "--output=json", "--utc", "--since=" + until.Add(-logWindow).Format(journalTimeFormat), "--until=" + until.Format(journalTimeFormat), "--lines=2000", journalOutputFields}
}

func trustedJournalBinary() error {
	canonical, err := filepath.EvalSymlinks("/usr/bin/journalctl")
	if err != nil {
		return err
	}
	if canonical != "/usr/bin/journalctl" {
		return errors.New("unapproved journalctl canonical path")
	}
	for _, name := range []string{"/", "/usr", "/usr/bin", "/usr/bin/journalctl"} {
		st, e := os.Lstat(name)
		if e != nil {
			return e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || st.Mode().Perm()&0022 != 0 || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("untrusted journalctl metadata")
		}
		if name == "/usr/bin/journalctl" {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
				return errors.New("journalctl is not an executable regular file")
			}
		} else if !st.IsDir() {
			return errors.New("journalctl parent is not a directory")
		}
	}
	return nil
}

func runFixedJournal(ctx context.Context, until time.Time, version bool) journalRun {
	if err := trustedJournalBinary(); err != nil {
		return journalRun{exitCode: -1, err: err}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := journalQueryArgs(until)
	if version {
		args = []string{"--version"}
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	cmd.Env = []string{"LC_ALL=C", "LANG=C", "TZ=UTC", "SYSTEMD_COLORS=0"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	stdout := &journalBoundedWriter{limit: journalStdoutBytes, cancel: cancel}
	if version {
		stdout.limit = 4096
	}
	stderr := &journalBoundedWriter{limit: journalStderrBytes, cancel: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return journalRun{stdout: stdout.data(), stderr: stderr.data(), exitCode: code, err: err, overflow: stdout.exceeded() || stderr.exceeded(), timedOut: errors.Is(ctx.Err(), context.DeadlineExceeded)}
}

type journalBoundedWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	limit  int
	over   bool
	cancel context.CancelFunc
}

func (w *journalBoundedWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	room := w.limit - w.buf.Len()
	if len(b) > room {
		if room > 0 {
			_, _ = w.buf.Write(b[:room])
		}
		w.over = true
		w.cancel()
		return 0, errors.New("journal output budget reached")
	}
	return w.buf.Write(b)
}
func (w *journalBoundedWriter) data() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte{}, w.buf.Bytes()...)
}
func (w *journalBoundedWriter) exceeded() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.over }

func collectJournal(ctx context.Context, until time.Time, run journalExecutor, eventMax int) journalResult {
	until = until.UTC().Truncate(time.Second)
	out := journalResult{state: logSourceState{SourceID: "journald", File: "journalctl", Status: "partial", Selection: "latest", RowLimit: journalRows, Retention: "not_proven"}, events: []securityLogEvent{}, counts: map[string]int{}}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	version := run(ctx, until, true)
	if version.err != nil || version.exitCode != 0 || version.overflow || len(version.stdout) > 4096 {
		out.state.Status = "version_unavailable"
		out.state.ExitCode = &version.exitCode
		out.state.OutputLimited = version.overflow
		out.state.TimedOut = version.timedOut
		return out
	}
	fields := strings.Fields(string(version.stdout))
	if len(fields) < 2 || fields[0] != "systemd" {
		out.state.Status = "version_unsupported"
		return out
	}
	number, e := strconv.Atoi(fields[1])
	if e != nil || number < 236 || number > 9999 {
		out.state.Status = "version_unsupported"
		return out
	}
	out.state.ToolVersion = strconv.Itoa(number)
	if ctx.Err() != nil {
		out.state.Status = "timeout"
		out.state.TimedOut = true
		return out
	}
	got := run(ctx, until, false)
	out.state.BytesRead = len(got.stdout)
	out.state.SHA256 = logDigest(got.stdout)
	out.state.ExitCode = &got.exitCode
	out.state.StderrBytes = len(got.stderr)
	out.state.OutputLimited = got.overflow
	out.state.TimedOut = got.timedOut
	if len(got.stderr) > 0 {
		out.state.StderrSHA256 = logDigest(got.stderr)
	}
	if got.timedOut || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		out.state.Status = "timeout"
	} else if got.overflow || len(got.stdout) > journalStdoutBytes || len(got.stderr) > journalStderrBytes {
		out.state.Status = "output_limit"
	} else if got.err != nil || got.exitCode != 0 {
		out.state.Status = "query_failed"
	} else if len(got.stderr) > 0 {
		out.state.Status = "query_diagnostics"
	}
	// Never classify an overflowing/failed transport as a complete source. Complete
	// JSON rows may still support bounded observations, with explicit source state.
	payload := got.stdout
	if len(payload) > journalStdoutBytes {
		payload = payload[:journalStdoutBytes]
	}
	rows := bytes.Split(payload, []byte{'\n'})
	for _, row := range rows {
		if len(bytes.TrimSpace(row)) == 0 {
			continue
		}
		if ctx.Err() != nil {
			out.state.Status = "timeout"
			out.state.TimedOut = true
			break
		}
		if out.state.Lines >= journalRows {
			out.state.RowCapReached = true
			break
		}
		out.state.Lines++
		if len(row) > journalLineBytes {
			out.state.ParseErrors++
			continue
		}
		fields, ok := decodeJournalRow(row)
		if !ok {
			out.state.ParseErrors++
			continue
		}
		stamp, ok := journalTimestamp(fields["__REALTIME_TIMESTAMP"])
		if !ok {
			out.state.ParseErrors++
			continue
		}
		if stamp.Before(until.Add(-logWindow)) || stamp.After(until) {
			out.state.OutsideWindow++
			continue
		}
		formatted := stamp.UTC().Format("2006-01-02T15:04:05.999999999Z")
		if out.state.Oldest == "" || formatted < out.state.Oldest {
			out.state.Oldest = formatted
		}
		if formatted > out.state.Newest {
			out.state.Newest = formatted
		}
		message, ok := fields["MESSAGE"].(string)
		if !ok {
			out.state.Unsupported++
			continue
		}
		identifier, _ := fields["SYSLOG_IDENTIFIER"].(string)
		unit, _ := fields["_SYSTEMD_UNIT"].(string)
		if len(identifier) > 256 || len(unit) > 256 {
			out.state.Unsupported++
			continue
		}
		// Prefix only validated structured context; message classification remains
		// best effort and does not confer trusted journal metadata to message text.
		prefix := identifier
		if prefix == "" {
			prefix = unit
		}
		if prefix == "systemd" {
			prefix = "systemd[journal]"
		}
		event, ok := parseSecurityLogEvent(prefix + ": " + message)
		if !ok {
			continue
		}
		event.SourceID = "journald"
		event.SourceFile = "journalctl"
		event.ObservedAt = formatted
		event.Fingerprint = logDigest(row)
		event.TimeAssumed = false
		out.state.EventCount++
		out.counts[event.EventType+":"+event.Outcome]++
		if len(out.events) < eventMax {
			out.events = append(out.events, event)
		} else {
			out.state.EventsLimited = true
		}
	}
	if out.state.Lines >= journalRows {
		out.state.RowCapReached = true
	}
	return out
}

func journalTimestamp(value any) (time.Time, bool) {
	s, ok := value.(string)
	if !ok || len(s) < 1 || len(s) > 17 {
		return time.Time{}, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return time.Time{}, false
		}
	}
	v, e := strconv.ParseInt(s, 10, 64)
	if e != nil || v < 0 || v > 253402300799999999 {
		return time.Time{}, false
	}
	return time.UnixMicro(v).UTC(), true
}
func decodeJournalRow(row []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(row))
	token, e := dec.Token()
	if e != nil || token != json.Delim('{') {
		return nil, false
	}
	out := map[string]any{}
	for dec.More() {
		key, e := dec.Token()
		if e != nil {
			return nil, false
		}
		name, ok := key.(string)
		if !ok {
			return nil, false
		}
		if _, dup := out[name]; dup {
			return nil, false
		}
		var value any
		if e = dec.Decode(&value); e != nil {
			return nil, false
		}
		out[name] = value
	}
	if token, e = dec.Token(); e != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, e = dec.Token(); e != io.EOF {
		return nil, false
	}
	return out, true
}
