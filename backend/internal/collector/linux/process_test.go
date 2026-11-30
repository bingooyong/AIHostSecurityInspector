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
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func processReq() collector.Request {
	return collector.Request{
		ScanID: "scan-fixture-001", AttemptID: "attempt-fixture-001", HostID: "linux-test-001",
		ModuleID: ModuleProcessInventory, Profile: domain.ProfileQuick, PolicyVersion: "0.1.0",
	}
}

func TestProcessInventoryClassifiesExeReasons(t *testing.T) {
	col := Process{Root: fixtureRoot(t, "host"), Now: func() time.Time { return time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC) }}
	result, err := col.Collect(context.Background(), processReq())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != domain.CollectionSuccess && result.Status != domain.CollectionPartial {
		t.Fatalf("status=%s warnings=%v", result.Status, result.Warnings)
	}
	byPID := map[int]map[string]any{}
	for _, rec := range result.Records {
		pid := int(rec["pid"].(float64))
		byPID[pid] = rec
	}
	systemd := byPID[1]
	if systemd == nil || systemd["exe_reason"] != "exe_exists" || systemd["ppid"].(float64) != 0 || systemd["uid"].(float64) != 0 {
		t.Fatalf("pid 1 %+v", systemd)
	}
	want := sha256.Sum256([]byte("fake-systemd-elf\n"))
	if systemd["exe_sha256"] != hex.EncodeToString(want[:]) {
		t.Fatalf("pid 1 hash %v", systemd["exe_sha256"])
	}
	kthread := byPID[2]
	// This legacy fixture has neither PF_KTHREAD nor Kthread:1. Its name and
	// absent cmdline alone must not excuse a missing executable as a kernel
	// thread. The positive kernel-thread case is covered separately below.
	if kthread == nil || kthread["exe_reason"] != "exe_unavailable" || kthread["kernel_thread"] != false {
		t.Fatalf("insufficient kernel thread evidence was trusted %+v", kthread)
	}
	missing := byPID[99]
	if missing == nil || missing["exe_reason"] != "path_unresolved" {
		t.Fatalf("unresolved path must not prove missing binary %+v", missing)
	}
	demo := byPID[10]
	if demo == nil || demo["uid"].(float64) != 1000 || demo["start_ticks"].(float64) != 999 {
		t.Fatalf("pid 10 %+v", demo)
	}
}

func TestPermissionDeniedIsNotMissing(t *testing.T) {
	col := Process{Root: fixtureRoot(t, "host"), view: permView{deny: "proc/7/exe"}, Now: time.Now}
	req := processReq()
	// permView lists only pid 7
	result, err := col.Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Records) != 1 {
		t.Fatalf("records=%v warnings=%v", result.Records, result.Warnings)
	}
	rec := result.Records[0]
	if rec["exe_reason"] != "permission_denied" || rec["exe_exists"].(bool) {
		t.Fatalf("EACCES treated as missing %+v", rec)
	}
}

type permView struct{ deny string }

func (p permView) ReadFile(name string) ([]byte, error) {
	switch name {
	case "proc/7/stat":
		return []byte("7 (secret) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"), nil
	case "proc/7/status":
		return []byte("Uid:\t0\t0\t0\t0\n"), nil
	case "proc/7/cmdline":
		return []byte("secret\x00"), nil
	default:
		return nil, fs.ErrNotExist
	}
}
func (p permView) Lstat(name string) (fs.FileInfo, error) {
	if name == p.deny {
		return nil, fs.ErrPermission
	}
	return nil, fs.ErrNotExist
}
func (p permView) Readlink(name string) (string, error) {
	if name == p.deny {
		return "", os.ErrPermission
	}
	return "", fs.ErrNotExist
}
func (permView) ReadDir(string) ([]fs.DirEntry, error) {
	return []fs.DirEntry{fakeDir("7")}, nil
}
func (permView) Close() error { return nil }

type fakeDir string

func (f fakeDir) Name() string             { return string(f) }
func (fakeDir) IsDir() bool                { return true }
func (fakeDir) Type() fs.FileMode          { return fs.ModeDir }
func (fakeDir) Info() (fs.FileInfo, error) { return nil, errors.New("unused") }

func TestDeletedBinaryReason(t *testing.T) {
	view := deletedView{}
	col := Process{Root: fixtureRoot(t, "host"), view: view, Now: time.Now}
	result, err := col.Collect(context.Background(), processReq())
	if err != nil {
		t.Fatal(err)
	}
	if result.Records[0]["exe_reason"] != "deleted" || result.Records[0]["exe_exists"].(bool) {
		t.Fatalf("deleted binary %+v", result.Records[0])
	}
}

func TestTruncatedBinaryDoesNotClaimHash(t *testing.T) {
	path, exists, reason, hash, warning := classifyExe(truncatedExeView{}, "proc/12", false)
	if path != "/usr/bin/worker" || exists || reason != "exe_truncated" || hash != "" || warning != "proc/12/exe_truncated" {
		t.Fatalf("truncated executable was treated as complete: path=%q exists=%v reason=%q hash=%q warning=%q", path, exists, reason, hash, warning)
	}
}

func TestKernelThreadNeedsExplicitKernelEvidence(t *testing.T) {
	base := "7 (kworker/u8:0) S 2 7 7 0 -1 %d 0 0 0 0 0 0 0 0 20 0 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
	for _, tc := range []struct {
		name, stat, status string
		want               bool
	}{
		{"flag", strings.Replace(base, "%d", "2097152", 1), "", true},
		{"status", strings.Replace(base, "%d", "0", 1), "Kthread:\t1\n", true},
		{"name_is_not_proof", strings.Replace(base, "%d", "0", 1), "", false},
		{"malformed_flag", strings.Replace(base, "%d", "bad", 1), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isKernelThread(tc.stat, tc.status); got != tc.want {
				t.Fatalf("kernel thread=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestStreamingExecutableHashOnlyReturnsCompleteDigest(t *testing.T) {
	data := bytes.Repeat([]byte("harmless-test-image"), 100000)
	want := sha256.Sum256(data)
	hash, status, n, err := streamExecutableHash(context.Background(), bytes.NewReader(data), int64(len(data)))
	if err != nil || status != "complete" || n != int64(len(data)) || hash != hex.EncodeToString(want[:]) {
		t.Fatalf("full stream: status=%s bytes=%d err=%v", status, n, err)
	}
	hash, status, n, err = streamExecutableHash(context.Background(), bytes.NewReader(data), 1024)
	if err != nil || hash != "" || status != "limit_reached" || n != 1025 {
		t.Fatalf("prefix advertised as executable hash: status=%s bytes=%d hash=%q err=%v", status, n, hash, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hash, status, n, err = streamExecutableHash(ctx, bytes.NewReader(data), int64(len(data)))
	if !errors.Is(err, context.Canceled) || hash != "" || status != "cancelled" || n != 0 {
		t.Fatalf("cancel: status=%s bytes=%d err=%v", status, n, err)
	}
}

func TestStreamingExecutableHashRejectsNonProgressAndReadFailure(t *testing.T) {
	for _, reader := range []io.Reader{nonProgressReader{}, failureReader{}} {
		hash, status, _, err := streamExecutableHash(context.Background(), reader, 1024)
		if err == nil || hash != "" || status != "read_failed" {
			t.Fatalf("unreadable executable produced hash: hash=%q status=%s err=%v", hash, status, err)
		}
	}
}

type nonProgressReader struct{}

func (nonProgressReader) Read([]byte) (int, error) { return 0, nil }

type failureReader struct{}

func (failureReader) Read(p []byte) (int, error) {
	copy(p, "prefix")
	return 6, errors.New("fixture failure")
}

func TestExecutableIdentityCacheDoesNotMatchDifferentInodes(t *testing.T) {
	dir := t.TempDir()
	one, two := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	if err := os.WriteFile(one, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(two, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1700000000, 0)
	if err := os.Chtimes(one, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(two, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(one)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(two)
	if err != nil {
		t.Fatal(err)
	}
	if sameExecutable(first, second) {
		t.Fatal("different executable inodes shared cache identity")
	}
	again, err := os.Stat(one)
	if err != nil {
		t.Fatal(err)
	}
	if !sameExecutable(first, again) {
		t.Fatal("unchanged executable identity not recognized")
	}
}

func TestInvalidUIDDoesNotBecomeRoot(t *testing.T) {
	if uid := parseUID("Uid:\tnot-a-number\n"); uid != -1 {
		t.Fatalf("malformed UID became %d", uid)
	}
}

func TestFixedLiveExecutableSourceRejectsPathInjection(t *testing.T) {
	for _, base := range []string{"proc/../1", "proc/self", "proc/1/root/tmp", "proc/-1", "proc/01", "etc/passwd"} {
		if file, err := openLiveProcessExecutable(base); err == nil {
			_ = file.Close()
			t.Fatalf("accepted invalid source %q", base)
		}
	}
}

func TestPIDReuseClearsExecutableDigest(t *testing.T) {
	opened, err := openView(fixtureRoot(t, "host"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	view := &changingProcessView{fileView: opened}
	rec, _, warnings, err := readOneProcess(context.Background(), view, 1, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ExeSHA256 != "" || rec.ExeExists || rec.ExeReason != "pid_reused" || rec.ExeHashStatus != "identity_unverified" || len(warnings) == 0 {
		t.Fatalf("PID reuse retained wrong digest: %+v", rec)
	}
}

type changingProcessView struct {
	fileView
	reads int
}

func (v *changingProcessView) ReadFile(name string) ([]byte, error) {
	b, err := v.fileView.ReadFile(name)
	if name == "proc/1/stat" && err == nil {
		v.reads++
		if v.reads > 1 {
			end := strings.LastIndex(string(b), ")")
			fields := strings.Fields(string(b)[end+1:])
			fields[19] = "999999"
			b = []byte(string(b)[:end+1] + " " + strings.Join(fields, " ") + "\n")
		}
	}
	return b, err
}

func TestProcessNamespaceDifferenceIsRecorded(t *testing.T) {
	v := namespaceView{deletedView: deletedView{}}
	different, status := processNamespace(v, "proc/11")
	if !different || status != "different" {
		t.Fatalf("namespace status=%s different=%v", status, different)
	}
}

type namespaceView struct{ deletedView }

func (namespaceView) Readlink(name string) (string, error) {
	if name == "proc/1/ns/mnt" {
		return "mnt:[1]", nil
	}
	if name == "proc/11/ns/mnt" {
		return "mnt:[2]", nil
	}
	return "/usr/bin/gone (deleted)", nil
}

func TestParseProcStatRejectsInvalidIdentityFields(t *testing.T) {
	raw := "7 (worker) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 8 0 0\n"
	end := strings.LastIndex(raw, ")")
	for _, index := range []int{1, 19} {
		fields := strings.Fields(raw[end+1:])
		fields[index] = "invalid"
		if _, _, _, _, err := parseProcStat(raw[:end+1] + " " + strings.Join(fields, " ")); err == nil {
			t.Fatalf("accepted malformed stat field %s", strconv.Itoa(index))
		}
	}
}

type truncatedExeView struct{}

func (truncatedExeView) ReadFile(string) ([]byte, error)       { return []byte("prefix"), errTruncated }
func (truncatedExeView) Lstat(string) (fs.FileInfo, error)     { return nil, fs.ErrNotExist }
func (truncatedExeView) Readlink(string) (string, error)       { return "/usr/bin/worker", nil }
func (truncatedExeView) ReadDir(string) ([]fs.DirEntry, error) { return nil, fs.ErrNotExist }
func (truncatedExeView) Close() error                          { return nil }

type deletedView struct{}

func (deletedView) ReadFile(name string) ([]byte, error) {
	switch name {
	case "proc/11/stat":
		return []byte("11 (gone) S 1 11 11 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"), nil
	case "proc/11/status":
		return []byte("Uid:\t1\t1\t1\t1\n"), nil
	case "proc/11/cmdline":
		return []byte("gone\x00"), nil
	default:
		return nil, fs.ErrNotExist
	}
}
func (deletedView) Lstat(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }
func (deletedView) Readlink(string) (string, error)   { return "/usr/bin/gone (deleted)", nil }
func (deletedView) ReadDir(string) ([]fs.DirEntry, error) {
	return []fs.DirEntry{fakeDir("11")}, nil
}
func (deletedView) Close() error { return nil }

func TestProcessTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	col := Process{Root: fixtureRoot(t, "host"), view: hangView{ctx: ctx}, Now: time.Now}
	result, err := col.Collect(ctx, processReq())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != domain.CollectionTimeout {
		t.Fatalf("status=%s", result.Status)
	}
}
