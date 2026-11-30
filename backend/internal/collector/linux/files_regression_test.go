package linux

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func TestFileReadFailuresAndTruncationCannotLookComplete(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{{errTruncated, "truncated"}, {fs.ErrPermission, "permission_denied"}, {fs.ErrNotExist, "disappeared"}, {errors.New("read failed"), "read_failed"}} {
		t.Run(tc.reason, func(t *testing.T) {
			v := &failedFileView{err: tc.err}
			rec, _, warning := inspectFile(v, "usr/local/bin/tool", "tool")
			if rec.SHA256 != "" || rec.Rejected != tc.reason || warning == "" {
				t.Fatalf("failed read looked complete: %+v warning=%q", rec, warning)
			}
		})
	}
}

func TestFileNonRegularEntriesAreNeverRead(t *testing.T) {
	for _, mode := range []fs.FileMode{fs.ModeDir | 0o755, fs.ModeNamedPipe | 0o600, fs.ModeDevice | 0o600, fs.ModeSocket | 0o600} {
		v := &failedFileView{mode: mode}
		rec, _, warning := inspectFile(v, "usr/local/bin/special", "special")
		if v.read || rec.SHA256 != "" || rec.Rejected != "non_regular_not_read" || warning == "" {
			t.Fatalf("special file read %+v %q", rec, warning)
		}
	}
}

func TestTruncatedOptionalMetadataDoesNotPublishWholeFileHash(t *testing.T) {
	meta, _, warning, err := readOptionalMeta(context.Background(), &failedFileView{err: errTruncated}, "etc/profile")
	if err != nil || meta != nil || warning == "" {
		t.Fatalf("prefix promoted to whole-file hash: %+v %q %v", meta, warning, err)
	}
}

func TestDirectoryReadErrorCannotYieldNotApplicableSystemd(t *testing.T) {
	view := &failedDirectoryView{}
	r, err := (Persistence{Root: t.TempDir(), view: view, Now: time.Now}).Collect(context.Background(), serviceReq())
	if err != nil {
		t.Fatal(err)
	}
	if r.Status == domain.CollectionNotApplicable || r.Status == domain.CollectionSuccess {
		t.Fatalf("unreadable systemd treated as N/A: %+v", r)
	}
}

type failedFileView struct {
	suidView
	err  error
	mode fs.FileMode
	read bool
}

func (v *failedFileView) ReadFile(string) ([]byte, error) {
	v.read = true
	return []byte("prefix"), v.err
}
func (v *failedFileView) Lstat(string) (fs.FileInfo, error) {
	return testSpecialInfo{mode: v.mode}, nil
}

type testSpecialInfo struct{ mode fs.FileMode }

func (i testSpecialInfo) Name() string       { return "tool" }
func (i testSpecialInfo) Size() int64        { return 6 }
func (i testSpecialInfo) Mode() fs.FileMode  { return i.mode }
func (i testSpecialInfo) ModTime() time.Time { return time.Time{} }
func (i testSpecialInfo) IsDir() bool        { return i.mode.IsDir() }
func (i testSpecialInfo) Sys() any           { return nil }

type failedDirectoryView struct{ suidView }

func (*failedDirectoryView) ReadDir(string) ([]fs.DirEntry, error) { return nil, fs.ErrPermission }
