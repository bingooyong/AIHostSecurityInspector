package linux

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func securityFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		name = filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func sshFixtureSettings(t *testing.T, files map[string]string) (sshSettings, []string) {
	t.Helper()
	view, err := openView(securityFixture(t, files), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = view.Close() }()
	set, _, warnings, err := readSSH(context.Background(), view, "etc/ssh/sshd_config", 0, map[string]struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	return set, warnings
}

func TestSSHIncludePositionAndFirstObtainedValue(t *testing.T) {
	set, warnings := sshFixtureSettings(t, map[string]string{
		"etc/ssh/sshd_config":                  "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n",
		"etc/ssh/sshd_config.d/10-first.conf":  "PermitRootLogin yes\nPasswordAuthentication no\n",
		"etc/ssh/sshd_config.d/20-second.conf": "PermitRootLogin no\nPasswordAuthentication yes\n",
	})
	if set.PermitRootLogin != "yes" || set.PasswordAuthentication != "no" || !set.GlobalParseComplete || set.CompletePolicy || set.RuntimeVerified {
		t.Fatalf("inline first value/snapshot semantics lost: %+v warnings=%v", set, warnings)
	}
}

func TestSSHMatchValuesNeverBecomeGlobalPolicy(t *testing.T) {
	set, warnings := sshFixtureSettings(t, map[string]string{
		"etc/ssh/sshd_config":      "PasswordAuthentication no\nInclude /etc/ssh/conditional.conf\nPermitRootLogin yes\n",
		"etc/ssh/conditional.conf": "Match User demo\nPermitRootLogin yes\nPasswordAuthentication yes\n",
	})
	if set.PermitRootLogin != "" || set.PasswordAuthentication != "no" || !set.MatchUnresolved || set.GlobalParseComplete || set.CompletePolicy || !strings.Contains(strings.Join(warnings, ","), "sshd_match_unresolved") {
		t.Fatalf("conditional values leaked: %+v %v", set, warnings)
	}
}

func TestSSHIncludeCycleAndGlobalFileCountAreUnresolved(t *testing.T) {
	set, warnings := sshFixtureSettings(t, map[string]string{
		"etc/ssh/sshd_config": "Include /etc/ssh/a.conf\n",
		"etc/ssh/a.conf":      "Include /etc/ssh/sshd_config\n",
	})
	if !set.IncludeUnresolved || set.GlobalParseComplete || !strings.Contains(strings.Join(warnings, ","), "sshd_include_cycle") {
		t.Fatalf("cycle was silently accepted: %+v %v", set, warnings)
	}
	files := map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/includes/*.conf\n"}
	for i := 0; i < maxSSHIncludeFiles+1; i++ {
		files["etc/ssh/includes/"+strings.Repeat("a", i+1)+".conf"] = "PermitRootLogin no\n"
	}
	set, warnings = sshFixtureSettings(t, files)
	if !set.IncludeUnresolved || len(set.Includes) > maxSSHIncludeFiles || !strings.Contains(strings.Join(warnings, ","), "sshd_include_limit") {
		t.Fatalf("include count not bounded: %+v %v", set, warnings)
	}
}

func TestSSHUnreadableIncludeGlobIsUnresolved(t *testing.T) {
	base, err := openView(securityFixture(t, map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"}), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = base.Close() }()
	set, _, warnings, err := readSSH(context.Background(), deniedIncludeView{fileView: base}, "etc/ssh/sshd_config", 0, map[string]struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if !set.IncludeUnresolved || set.GlobalParseComplete || len(warnings) == 0 {
		t.Fatalf("unreadable glob accepted %+v %v", set, warnings)
	}
}

type deniedIncludeView struct{ fileView }

func (v deniedIncludeView) ReadDir(name string) ([]fs.DirEntry, error) {
	if strings.HasSuffix(name, "sshd_config.d") {
		return nil, fs.ErrPermission
	}
	return v.fileView.ReadDir(name)
}

func TestQuickLogSourceHealthUsesMetadataOnly(t *testing.T) {
	root := securityFixture(t, map[string]string{"etc/ssh/sshd_config": "PermitRootLogin no\n", "var/log/auth.log": "DO_NOT_READ_LOG_CONTENT"})
	base, err := openView(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = base.Close() }()
	view := &metadataLogView{fileView: base}
	result, err := (Security{Root: root, Now: time.Now, view: view}).Collect(context.Background(), securityReq())
	if err != nil {
		t.Fatal(err)
	}
	if view.readLog {
		t.Fatal("quick configuration audit read log contents")
	}
	sources, ok := result.Records[0]["logging_sources"].([]any)
	if !ok || len(sources) < 5 {
		t.Fatalf("log source metadata missing: %v", result.Records)
	}
	found := false
	for _, source := range sources {
		s := source.(map[string]any)
		if s["source_id"] == "auth_log" && s["path"] == "var/log/auth.log" {
			found = s["status"] == "present_regular" && s["content_audited"] == false
		}
	}
	if !found {
		t.Fatal("available source did not retain metadata-only status")
	}
}

type metadataLogView struct {
	fileView
	readLog bool
}

func (v *metadataLogView) ReadFile(name string) ([]byte, error) {
	if strings.HasPrefix(name, "var/log/") {
		v.readLog = true
		return nil, fs.ErrPermission
	}
	return v.fileView.ReadFile(name)
}
