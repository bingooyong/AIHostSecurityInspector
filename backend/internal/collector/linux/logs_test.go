package linux

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func logReq() collector.Request {
	return collector.Request{ScanID: "scan-log-fixture", AttemptID: "attempt-log-fixture", HostID: "linux-test-001", ModuleID: ModuleLogAnalysis, Profile: domain.ProfileStandard, PolicyVersion: "1.0"}
}
func logNow() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }
func logRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "var/log"), 0700); e != nil {
		t.Fatal(e)
	}
	for n, s := range files {
		p := filepath.Join(root, "var/log", n)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return root
}
func logRecord(t *testing.T, r collector.Result) logInventory {
	t.Helper()
	if len(r.Records) != 1 {
		t.Fatalf("records=%d status=%s", len(r.Records), r.Status)
	}
	b, e := json.Marshal(r.Records[0])
	if e != nil {
		t.Fatal(e)
	}
	var inv logInventory
	if e = json.Unmarshal(b, &inv); e != nil {
		t.Fatal(e)
	}
	return inv
}
func sourceState(t *testing.T, inv logInventory, file string) logSourceState {
	t.Helper()
	for _, s := range inv.Sources {
		if s.File == file {
			return s
		}
	}
	t.Fatalf("missing source %s", file)
	return logSourceState{}
}

func TestLogAuditActualRootedFilesAndPrivacy(t *testing.T) {
	root := logRoot(t, map[string]string{"auth.log": strings.Join([]string{
		"2026-12-01T10:00:00Z host sshd[1]: Failed password for root from 192.0.2.10 port 1234 ssh2",
		"2026-12-01T10:01:00Z host sshd[1]: Accepted publickey for fixturealice from 192.0.2.10 port 1234 ssh2",
		"2026-12-01T10:02:00Z host sudo: fixturealice : USER=root ; COMMAND=/usr/bin/echo SYNTHETIC_SECRET_TOKEN",
		"2026-12-01T10:03:00Z host usermod[2]: add fixturealice to shadow group",
		"2026-11-29T10:03:00Z host sshd[1]: Failed password for old from 198.51.100.9 port 1234 ssh2", ""}, "\n"),
		"syslog":          "2026-12-01T10:04:00Z host systemd[1]: Failed to start nginx.\n2026-12-01T10:05:00Z host kernel: module verification failed\n2026-12-01T10:06:00Z host rsyslogd: log file truncated\n",
		"audit/audit.log": "type=USER_AUTH msg=audit(1796119200.000:12): res=failed\ntype=CONFIG_CHANGE msg=audit(1796119201.000:13): op=remove_rule\n"})
	r, e := (Logs{Root: root, Now: logNow}).Collect(context.Background(), logReq())
	if e != nil {
		t.Fatal(e)
	}
	if r.Status != domain.CollectionPartial || r.Completeness != domain.CompletenessPartial {
		t.Fatalf("unavailable sources must prevent complete: %+v", r)
	}
	inv := logRecord(t, r)
	if len(inv.Events) != 9 {
		t.Fatalf("events=%d counts=%v", len(inv.Events), inv.EventCounts)
	}
	if inv.EventCounts["ssh_authentication:failure"] != 1 || inv.EventCounts["privilege_use:observed"] != 1 || inv.EventCounts["audit_control_change:observed"] != 1 {
		t.Fatalf("counts=%v", inv.EventCounts)
	}
	rootPassword := false
	for _, event := range inv.Events {
		rootPassword = rootPassword || event.EventType == "ssh_authentication" && event.RootActor && event.AuthMethod == "password"
	}
	if !rootPassword {
		t.Fatal("root/password classification omitted")
	}
	if sourceState(t, inv, "auth.log").OutsideWindow != 1 {
		t.Fatal("outside window retained")
	}
	for _, event := range inv.Events {
		if !domain.ValidSHA256(event.Fingerprint) {
			t.Fatalf("bad fingerprint %+v", event)
		}
	}
	raw, _ := json.Marshal(r)
	for _, secret := range []string{"SYNTHETIC_SECRET_TOKEN", "192.0.2.10", "fixturealice", "COMMAND=", "res=failed"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("raw log leaked %s", secret)
		}
	}
	for i := 1; i < len(inv.Events); i++ {
		if inv.Events[i].ObservedAt < inv.Events[i-1].ObservedAt {
			t.Fatal("events unsorted")
		}
	}
}

func TestLogLimitsTailLongLinesAndEventBound(t *testing.T) {
	root := logRoot(t, map[string]string{"auth.log": strings.Repeat("X", int(maxLogSourceBytes)) + "\n2026-12-01T11:00:00Z host sshd[1]: Accepted password for root from 192.0.2.20 port 12 ssh2\n" + strings.Repeat("a", maxLogLineBytes+1) + "\n2026-12-01T11:01:00Z host sshd[1]: Failed password for root from 192.0.2.20 port 12 ssh2\n"})
	req := logReq()
	req.Limits.MaxRecords = 1
	req.Limits.MaxBytes = maxLogSourceBytes
	r, e := (Logs{Root: root, Now: logNow}).Collect(context.Background(), req)
	if e != nil {
		t.Fatal(e)
	}
	inv := logRecord(t, r)
	s := sourceState(t, inv, "auth.log")
	if !s.TailLimited || s.ParseErrors != 1 || len(inv.Events) != 1 || s.EventCount != 2 || s.Status != "partial" {
		t.Fatalf("source=%+v events=%d", s, len(inv.Events))
	}
	bytes := 0
	for _, s := range inv.Sources {
		bytes += s.BytesRead
	}
	if int64(bytes) > req.Limits.MaxBytes {
		t.Fatalf("aggregate read %d", bytes)
	}
}

func TestLogSourcesMissingJournalOnlyMalformedAndPermission(t *testing.T) {
	root := logRoot(t, map[string]string{})
	if e := os.Mkdir(filepath.Join(root, "var/log/journal"), 0700); e != nil {
		t.Fatal(e)
	}
	r, e := (Logs{Root: root, Now: logNow}).Collect(context.Background(), logReq())
	if e != nil {
		t.Fatal(e)
	}
	inv := logRecord(t, r)
	if r.Status != domain.CollectionNotAvailable || inv.Sources[0].Status != "unsupported_binary_journal" {
		t.Fatalf("r=%+v inv=%+v", r, inv)
	}
	reader := &testLogReader{err: fs.ErrPermission}
	r, e = (Logs{Root: root, Now: logNow, reader: reader}).Collect(context.Background(), logReq())
	if e != nil {
		t.Fatal(e)
	}
	inv = logRecord(t, r)
	if sourceState(t, inv, "auth.log").Status != "permission_denied" || r.Status == domain.CollectionSuccess {
		t.Fatal("permission silently passed")
	}
	reader = &testLogReader{content: []byte("malformed sshd Failed password for root\n"), file: "auth.log"}
	r, e = (Logs{Root: root, Now: logNow, reader: reader}).Collect(context.Background(), logReq())
	if e != nil {
		t.Fatal(e)
	}
	inv = logRecord(t, r)
	if len(inv.Events) != 0 || sourceState(t, inv, "auth.log").ParseErrors != 1 {
		t.Fatal("unparseable time generated event")
	}
}

func TestLogFixedNamesSymlinkAndNonRegularDenied(t *testing.T) {
	root := logRoot(t, map[string]string{})
	outside := filepath.Join(t.TempDir(), "secret")
	if e := os.WriteFile(outside, []byte("TOP_SECRET"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(root, "var/log/auth.log")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, "var/log/secure"), 0700); e != nil {
		t.Fatal(e)
	}
	r, e := (Logs{Root: root, Now: logNow}).Collect(context.Background(), logReq())
	if e != nil {
		t.Fatal(e)
	}
	inv := logRecord(t, r)
	if sourceState(t, inv, "auth.log").Status != "rejected_file" || sourceState(t, inv, "secure").Status != "rejected_file" {
		t.Fatal("link or directory accepted")
	}
	if len(inv.Events) != 0 {
		t.Fatal("read external secret")
	}
	reader := &testLogReader{}
	_, e = (Logs{Root: root, Now: logNow, reader: reader}).Collect(context.Background(), collector.Request{ScanID: "scan-a", AttemptID: "attempt-a", HostID: "host-a", ModuleID: "../../etc/shadow", Profile: "standard", PolicyVersion: "1.0"})
	if e == nil || len(reader.readNames) != 0 {
		t.Fatal("arbitrary path dispatched")
	}
}

func TestLogProfilesCancelledAndClockParsing(t *testing.T) {
	for _, profile := range []string{"quick", "deep", "incident-response"} {
		req := logReq()
		req.Profile = profile
		reader := &testLogReader{}
		_, e := (Logs{Root: logRoot(t, nil), reader: reader}).Collect(context.Background(), req)
		if e == nil || len(reader.readNames) != 0 {
			t.Fatalf("profile %s bypassed audit scope", profile)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := (Logs{}).Collect(ctx, logReq())
	if e == nil || r.Status != domain.CollectionCancelled {
		t.Fatal("cancellation lost")
	}
	at, assumed, ok := parseLogTime("Dec 31 23:59:59 host sshd: failure", time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC))
	if !ok || !assumed || at.Year() != 2026 {
		t.Fatal("year rollover")
	}
	if _, _, ok = parseLogTime("not a timestamp", logNow()); ok {
		t.Fatal("bad timestamp")
	}
}

func TestLogEventTaxonomy(t *testing.T) {
	tests := map[string]string{
		"sshd: Failed password for root":            "ssh_authentication",
		"sshd: Accepted password for root":          "ssh_authentication",
		"sudo: user : not in the sudoers file":      "privilege_use",
		"usermod[1]: changed user":                  "account_or_key_change",
		"type=USER_AUTH msg=audit(1:2) res=success": "audit_authentication",
		"type=CONFIG_CHANGE msg=audit(1:2)":         "audit_control_change",
		"kernel: [UFW BLOCK]":                       "firewall_event",
		"systemd[1]: Failed to start unit":          "service_state",
		"kernel: module verification failed":        "kernel_security",
		"systemd-journald: Time jumped backwards":   "log_integrity_signal",
		"clock change detected":                     "clock_change",
		"2026-12-01 00:00:01 install foo 1.0":       "package_change",
	}
	for raw, want := range tests {
		e, ok := parseSecurityLogEvent(raw)
		if !ok || e.EventType != want {
			t.Errorf("%s got %+v", raw, e)
		}
	}
	if _, ok := parseSecurityLogEvent("ordinary health log"); ok {
		t.Fatal("ordinary line invented security event")
	}
}

func TestLogAggregateLineBudgetAndChangedSource(t *testing.T) {
	line := "2026-12-01T10:00:00Z\n"
	root := logRoot(t, map[string]string{"auth.log": strings.Repeat(line, 6000), "auth.log.1": strings.Repeat(line, 6000), "secure": strings.Repeat(line, 6000)})
	r, err := (Logs{Root: root, Now: logNow}).Collect(context.Background(), logReq())
	if err != nil {
		t.Fatal(err)
	}
	inv := logRecord(t, r)
	lines := 0
	for _, source := range inv.Sources {
		lines += source.Lines
	}
	if lines != maxLogLines || sourceState(t, inv, "secure").Status != "budget_exhausted" {
		t.Fatalf("lines=%d", lines)
	}
	reader := &testLogReader{file: "auth.log", content: []byte(line), changed: true}
	r, err = (Logs{Root: root, Now: logNow, reader: reader}).Collect(context.Background(), logReq())
	if err != nil {
		t.Fatal(err)
	}
	if state := sourceState(t, logRecord(t, r), "auth.log"); !state.Changed || state.Status != "partial" {
		t.Fatal("read race was hidden")
	}
}

type testLogReader struct {
	file      string
	content   []byte
	err       error
	readNames []string
	changed   bool
}

func (r *testLogReader) Read(_ context.Context, name string, limit int64) (logRead, error) {
	r.readNames = append(r.readNames, name)
	if r.err != nil {
		return logRead{}, r.err
	}
	if name != r.file {
		return logRead{}, fs.ErrNotExist
	}
	b := r.content
	if int64(len(b)) > limit {
		b = b[:limit]
	}
	return logRead{data: b, readBytes: len(b), readSHA256: logDigest(b), size: int64(len(r.content)), changed: r.changed}, nil
}
func (*testLogReader) JournalState() string { return "not_available" }
func (*testLogReader) Close() error         { return nil }
