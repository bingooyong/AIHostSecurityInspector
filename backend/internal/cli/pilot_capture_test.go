package cli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collectorcommand"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func captureCLIArgs(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	wire, err := collectorcommand.EncodeWireResult(collector.Result{
		ModuleID: "host_identity", Version: collector.Version, StartedAt: "2026-11-30T12:00:00Z", EndedAt: "2026-11-30T12:00:01Z",
		Status: domain.CollectionSuccess, Completeness: domain.CompletenessComplete,
		Records: []map[string]any{{"private_token": "PRIVATE_CAPTURE_CANARY", "argv": "private process arguments"}}, RawRefs: []string{}, Warnings: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	capture := map[string]any{
		"schema_version": "hostsec-pilot-capture-v1", "host_id": "linux-pilot-fixture", "scan_id": "scan-pilot-fixture", "attempt_id": "attempt-pilot-fixture", "profile": "quick",
		"started_at": "2026-11-30T12:00:00Z", "completed_at": "2026-11-30T12:00:01Z", "collector_sha256": strings.Repeat("a", 64), "transport": "ssh-memory-pilot",
		"modules": []map[string]any{{"module_id": "host_identity", "exit_code": 0, "stdout_base64": base64.StdEncoding.EncodeToString(wire), "truncated": false, "transport_error_code": "", "collector_pid": 123}},
	}
	payload, err := json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "capture.json")
	if err := os.WriteFile(file, payload, 0600); err != nil {
		t.Fatal(err)
	}
	return []string{"report-capture", "--file", file, "--host", "linux-pilot-fixture", "--scan-id", "scan-pilot-fixture", "--collector-sha256", strings.Repeat("a", 64), "--out", filepath.Join(dir, "report"), "--json"}
}

func TestReportCaptureCLIOnlyPrintsSummary(t *testing.T) {
	args := captureCLIArgs(t)
	code, stdout, stderr := call(args...)
	if code != 0 || stderr != "" || !json.Valid([]byte(stdout)) || strings.Contains(stdout, "PRIVATE_CAPTURE_CANARY") || strings.Contains(stdout, "private process arguments") || strings.Contains(stdout, "records") || strings.Contains(stdout, "normalized_data") {
		t.Fatalf("unsafe capture report stdout: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatal(err)
	}
	if summary["scan_ready"] != false || summary["execution_ready"] != false || summary["collector_available"] != false || summary["ai_status"] != "disabled" || summary["total_modules"] != float64(7) || summary["captured_modules"] != float64(1) {
		t.Fatalf("summary misstates capability: %s", stdout)
	}
	path, ok := summary["report_path"].(string)
	if !ok {
		t.Fatal("summary lacks local report path")
	}
	private, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(private), "PRIVATE_CAPTURE_CANARY") {
		t.Fatal("private structured result was lost instead of kept locally")
	}
}

func TestReportCaptureCLIRejectsBindingAndUnsafeArgumentsWithoutLeaks(t *testing.T) {
	for _, scenario := range []string{"host", "scan", "digest", "unknown flag", "missing flags", "trailing positional"} {
		t.Run(scenario, func(t *testing.T) {
			args := captureCLIArgs(t)
			out := args[10]
			switch scenario {
			case "host":
				args[4] = "other-host"
			case "scan":
				args[6] = "scan-other"
			case "digest":
				args[8] = strings.Repeat("b", 64)
			case "unknown flag":
				args = append(args, "--execute-shell", "PRIVATE_CAPTURE_CANARY")
			case "missing flags":
				args = []string{"report-capture", "--file", args[2], "--json"}
			case "trailing positional":
				args = append(args, "PRIVATE_CAPTURE_CANARY")
			}
			code, stdout, stderr := call(args...)
			if code != 2 || stdout != "" || !json.Valid([]byte(stderr)) || strings.Contains(stderr, "PRIVATE_CAPTURE_CANARY") || strings.Contains(stderr, "private process arguments") {
				t.Fatalf("unsafe rejection: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatalf("rejected import created output: %v", err)
			}
		})
	}
}
