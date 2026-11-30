package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func journalRow(t *testing.T, at time.Time, message any, identifier string) []byte {
	t.Helper()
	b, e := json.Marshal(map[string]any{"__REALTIME_TIMESTAMP": strconv.FormatInt(at.UnixMicro(), 10), "MESSAGE": message, "SYSLOG_IDENTIFIER": identifier})
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}
func fakeJournal(t *testing.T, payload []byte) journalExecutor {
	t.Helper()
	return func(ctx context.Context, at time.Time, version bool) journalRun {
		if ctx.Err() != nil {
			return journalRun{err: ctx.Err(), exitCode: -1}
		}
		if version {
			return journalRun{stdout: []byte("systemd 249 (249.11)\n"), exitCode: 0}
		}
		if at.Nanosecond() != 0 || at.Location() != time.UTC {
			t.Error("nonfrozen journal end")
		}
		return journalRun{stdout: payload, exitCode: 0}
	}
}

func TestJournalClosedQueryUTCAndForbiddenOperations(t *testing.T) {
	at := logNow().Add(900 * time.Millisecond)
	args := journalQueryArgs(at)
	want := []string{"--no-pager", "--output=json", "--utc", "--since=2026-11-30 12:00:00 UTC", "--until=2026-12-01 12:00:00 UTC", "--lines=2000", journalOutputFields}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv=%q", args)
	}
	for _, arg := range args {
		for _, bad := range []string{"--quiet", "--all", "--follow", "--file=", "--directory=", "--vacuum", "--rotate", "--sync", "--flush", "--cursor-file"} {
			if strings.Contains(arg, bad) {
				t.Fatal("unsafe flag", arg)
			}
		}
	}
}

func TestJournalParsesStructuredRowsAndDoesNotLeakMessage(t *testing.T) {
	at := logNow()
	payload := append(journalRow(t, at.Add(-time.Minute), "Accepted password for root from 192.0.2.1 port 1234 SECRET_TOKEN", "sshd"), journalRow(t, at.Add(-2*time.Minute), "Failed to start fixture.service", "systemd")...)
	r := collectJournal(context.Background(), at, fakeJournal(t, payload), 10)
	if r.state.Status != "partial" || r.state.Retention != "not_proven" || r.state.ToolVersion != "249" || len(r.events) != 2 || r.counts["ssh_authentication:success"] != 1 || !r.events[0].RootActor {
		t.Fatalf("got %+v events %+v", r.state, r.events)
	}
	b, _ := json.Marshal(r.events)
	for _, s := range []string{"SECRET_TOKEN", "192.0.2.1", "fixture.service"} {
		if strings.Contains(string(b), s) {
			t.Fatal("raw message leak", s)
		}
	}
	if r.state.SHA256 != logDigest(payload) || r.state.Oldest == "" || r.state.Newest == "" {
		t.Fatal("source metadata absent")
	}
}

func TestJournalMalformedUnsupportedOutsideWindowAndDuplicateKeys(t *testing.T) {
	at := logNow()
	payload := bytes.Join([][]byte{journalRow(t, at, []int{1, 2}, "sshd"), journalRow(t, at, nil, "sshd"), journalRow(t, at.Add(-25*time.Hour), "Failed password for root", "sshd"), []byte(`{"MESSAGE":"x","MESSAGE":"y"}`), []byte(`malformed`), []byte(`{"__REALTIME_TIMESTAMP":"abc","MESSAGE":"x"}`), []byte(strings.Repeat("x", journalLineBytes+1))}, []byte{'\n'})
	r := collectJournal(context.Background(), at, fakeJournal(t, payload), 10)
	if r.state.Unsupported != 2 || r.state.OutsideWindow != 1 || r.state.ParseErrors != 4 || len(r.events) != 0 {
		t.Fatalf("state %+v", r.state)
	}
}

func TestJournalRowEventAndOutputLimits(t *testing.T) {
	at := logNow()
	row := journalRow(t, at, "Failed password for root", "sshd")
	r := collectJournal(context.Background(), at, fakeJournal(t, bytes.Repeat(row, journalRows+1)), 1)
	if !r.state.RowCapReached || r.state.Lines != journalRows || len(r.events) != 1 || !r.state.EventsLimited {
		t.Fatalf("state %+v events=%d", r.state, len(r.events))
	}
	run := func(_ context.Context, _ time.Time, version bool) journalRun {
		if version {
			return journalRun{stdout: []byte("systemd 249"), exitCode: 0}
		}
		return journalRun{stdout: bytes.Repeat([]byte{'x'}, journalStdoutBytes+1), stderr: []byte("permission SECRET_TOKEN"), exitCode: 1, overflow: true}
	}
	r = collectJournal(context.Background(), at, run, 1)
	if r.state.Status != "output_limit" || !r.state.OutputLimited || r.state.StderrSHA256 == "" {
		t.Fatalf("state %+v", r.state)
	}
	b, _ := json.Marshal(r.state)
	if bytes.Contains(b, []byte("SECRET_TOKEN")) {
		t.Fatal("stderr leaked")
	}
}

func TestJournalMissingUnsupportedVersionPermissionAndCancelled(t *testing.T) {
	for _, version := range []journalRun{{err: errors.New("not installed"), exitCode: -1}, {stdout: []byte("systemd 235"), exitCode: 0}, {stdout: []byte("untrusted"), exitCode: 0}} {
		calls := 0
		r := collectJournal(context.Background(), logNow(), func(context.Context, time.Time, bool) journalRun { calls++; return version }, 1)
		if calls != 1 || r.state.Status != "version_unavailable" && r.state.Status != "version_unsupported" {
			t.Fatal("bad version allowed query")
		}
	}
	r := collectJournal(context.Background(), logNow(), func(_ context.Context, _ time.Time, version bool) journalRun {
		if version {
			return journalRun{stdout: []byte("systemd 249"), exitCode: 0}
		}
		return journalRun{stdout: []byte{}, stderr: []byte("Hint: not seeing messages from other users"), exitCode: 0}
	}, 1)
	if r.state.Status != "query_diagnostics" || r.state.Retention != "not_proven" {
		t.Fatal("permission diagnostics silently passed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = collectJournal(ctx, logNow(), fakeJournal(t, nil), 1)
	if len(r.events) != 0 || r.state.Status != "version_unavailable" {
		t.Fatalf("cancelled %+v", r.state)
	}
}

func TestJournalBoundedWritersCancelWithoutRetainingOverflow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := journalBoundedWriter{limit: 8, cancel: cancel}
	if _, e := w.Write([]byte("12345")); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte("6789SECRET")); e == nil || ctx.Err() == nil || !w.exceeded() || string(w.data()) != "12345678" {
		t.Fatal("output was unbounded or not cancelled")
	}
}

func TestJournalTimestampRejectsNonDecimalAndOutOfRange(t *testing.T) {
	for _, bad := range []any{nil, 1, []string{"1"}, "-1", "1.0", "+1", "999999999999999999999", "123x"} {
		if _, ok := journalTimestamp(bad); ok {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, ok := journalTimestamp("1796119200000000"); !ok {
		t.Fatal("valid micros rejected")
	}
}

func TestLiveLogJournalSeamNeverExecutesForFixture(t *testing.T) {
	root := logRoot(t, map[string]string{})
	calls := 0
	run := func(ctx context.Context, at time.Time, v bool) journalRun {
		calls++
		return fakeJournal(t, journalRow(t, at, "Accepted publickey for root from 192.0.2.1", "sshd"))(ctx, at, v)
	}
	_, e := (Logs{Root: root, Now: logNow, journal: run}).Collect(context.Background(), logReq())
	if e != nil || calls != 0 {
		t.Fatal("fixture invoked host journal")
	}
	r, e := (Logs{Root: "/", Live: true, Now: logNow, reader: &testLogReader{}, journal: run}).Collect(context.Background(), logReq())
	if e != nil || calls != 2 {
		t.Fatal("fake live query not used")
	}
	inv := logRecord(t, r)
	if len(inv.Events) != 1 || r.Status != "partial" || sourceState(t, inv, "journalctl").Status != "partial" {
		t.Fatalf("r=%+v", r)
	}
}
