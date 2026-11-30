package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector/linux"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collectorcommand"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/report"
)

func pilotFixtureCapture(t *testing.T) (pilotCapture, PilotCaptureRequest) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "collector", "linux", "testdata", "host"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	capture := pilotCapture{SchemaVersion: "hostsec-pilot-capture-v1", HostID: "linux-pilot-fixture", ScanID: "scan-pilot-fixture", AttemptID: "attempt-pilot-fixture", Profile: "quick",
		StartedAt: start.Format(domain.TimeLayout), CompletedAt: start.Add(time.Second).Format(domain.TimeLayout), CollectorSHA256: strings.Repeat("a", 64), Transport: "ssh-memory-pilot", Modules: []pilotModule{}}
	profile, err := policy.Get(domain.ProfileQuick)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range profile.Modules {
		req := collector.Request{ScanID: capture.ScanID, AttemptID: capture.AttemptID, HostID: capture.HostID, ModuleID: name, Profile: capture.Profile, PolicyVersion: policy.PolicyVersion, Limits: collector.Limits{Timeout: 5 * time.Second, MaxRecords: 4096, MaxBytes: 1 << 20}}
		result := linux.CollectModule(context.Background(), root, false, func() time.Time { return start }, req)
		wire, err := collectorcommand.EncodeWireResult(result)
		if err != nil {
			t.Fatal(err)
		}
		code := 0
		capture.Modules = append(capture.Modules, pilotModule{ModuleID: name, ExitCode: &code, StdoutBase64: base64.StdEncoding.EncodeToString(wire), CollectorPID: int64(100 + i)})
	}
	dir := t.TempDir()
	req := PilotCaptureRequest{File: filepath.Join(dir, "capture.json"), ExpectedHostID: capture.HostID, ExpectedScanID: capture.ScanID, ExpectedCollectorSHA256: capture.CollectorSHA256, OutDir: filepath.Join(dir, "report"), Now: func() time.Time { return start.Add(2 * time.Second) }}
	return capture, req
}

func writePilotCapture(t *testing.T, req PilotCaptureRequest, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(req.File, payload, 0600); err != nil {
		t.Fatal(err)
	}
}

func readPilotReport(t *testing.T, path string) report.Document {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc report.Document
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestPilotCaptureActualModulesPersistAndGenerateReports(t *testing.T) {
	capture, req := pilotFixtureCapture(t)
	writePilotCapture(t, req, capture)
	summary, err := ReportPilotCapture(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalModules != 7 || summary.CapturedModules != 7 || !summary.IntegrityOK || summary.ScanReady || summary.ExecutionReady || summary.CollectorAvailable || summary.AIStatus != domain.AIDisabled || summary.JobStatus == domain.JobCompleted {
		t.Fatalf("pilot falsely ready or incomplete: %+v", summary)
	}
	doc := readPilotReport(t, summary.ReportPath)
	if len(doc.Evidence) != 7 || len(doc.RuleResults) != 9 || doc.AIStatus != domain.AIDisabled || doc.AIAssessment != nil || !slices.Contains(doc.Limitations, "untrusted structured Collector snapshot; source authenticity is unverified and source-file original bytes were not preserved") {
		t.Fatalf("shared engine output missing: evidence=%d rules=%d", len(doc.Evidence), len(doc.RuleResults))
	}
	if !slices.Contains(doc.Limitations, "untrusted collector_pid_hint: process_inventory=101; retained for human review without automatic exclusion") {
		t.Fatal("Collector self-process PID hint was lost or silently excluded")
	}
	store, err := evidence.Open(context.Background(), req.OutDir, req.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	verification, err := store.Verify(context.Background(), capture.ScanID)
	if err != nil || !verification.OK || verification.SourceAuthenticity != "unverified" {
		t.Fatalf("reopened evidence source authenticity misrepresented: %+v %v", verification, err)
	}
	for _, module := range capture.Modules {
		id := "evidence-" + strings.ReplaceAll(module.ModuleID, "_", "-")
		meta, err := store.GetMetadata(context.Background(), id)
		if err != nil || meta.HostID != capture.HostID || meta.ScanID != capture.ScanID || meta.AttemptID != capture.AttemptID {
			t.Fatalf("invalid evidence binding: %+v %v", meta, err)
		}
		object, err := store.OpenRaw(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		raw, readErr := io.ReadAll(object)
		_ = object.Close()
		expected, err := base64.StdEncoding.Strict().DecodeString(module.StdoutBase64)
		if err != nil || readErr != nil || !bytes.Equal(raw, expected) {
			t.Fatal("raw structured response changed")
		}
		sum := sha256.Sum256(expected)
		if meta.SHA256 == nil || *meta.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatal("wrong raw response hash")
		}
	}
	for _, name := range []string{"report.json", "report.md", "hostsec.sqlite", "manifest.json"} {
		info, err := os.Stat(filepath.Join(req.OutDir, name))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("private artifact permissions missing: %s %v", name, err)
		}
	}
	info, err := os.Stat(req.OutDir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("report directory is not private")
	}
}

func TestPilotCaptureFailuresAndMissingModulesCannotPass(t *testing.T) {
	for _, scenario := range []string{"nonzero", "missing exit", "timeout", "truncated", "output limit", "ssh error", "invalid inner JSON", "missing modules"} {
		t.Run(scenario, func(t *testing.T) {
			capture, req := pilotFixtureCapture(t)
			// One otherwise valid host identity response is enough to prove that
			// transport failure independently demotes a success JSON.
			capture.Modules = capture.Modules[:1]
			switch scenario {
			case "nonzero":
				code := 7
				capture.Modules[0].ExitCode = &code
			case "missing exit":
				capture.Modules[0].ExitCode = nil
			case "timeout":
				capture.Modules[0].TransportErrorCode = "TIMEOUT"
			case "truncated":
				capture.Modules[0].Truncated = true
			case "output limit":
				capture.Modules[0].TransportErrorCode = "OUTPUT_LIMIT"
			case "ssh error":
				capture.Modules[0].TransportErrorCode = "SSH_FAILED"
			case "invalid inner JSON":
				capture.Modules[0].StdoutBase64 = base64.StdEncoding.EncodeToString([]byte(`{"token":"PRIVATE_CAPTURE_CANARY"} {}`))
			case "missing modules":
				capture.Modules = []pilotModule{}
			}
			writePilotCapture(t, req, capture)
			summary, err := ReportPilotCapture(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			doc := readPilotReport(t, summary.ReportPath)
			if summary.JobStatus == domain.JobCompleted || len(doc.Evidence) != 7 {
				t.Fatalf("failed pilot completed: %+v", summary)
			}
			for _, rule := range doc.RuleResults {
				if rule.Outcome == domain.OutcomePass {
					t.Fatal("failed or missing capture became rule PASS")
				}
			}
			for _, ev := range doc.Evidence {
				if ev.SupportsDetection() {
					t.Fatal("failed pilot produced usable detection evidence")
				}
				if scenario == "truncated" || scenario == "output limit" || scenario == "invalid inner JSON" || scenario == "missing modules" {
					if ev.RawRef != nil {
						t.Fatal("invalid/missing/truncated source was preserved as complete raw")
					}
				}
			}
			encoded, err := json.Marshal(summary)
			if err != nil || bytes.Contains(encoded, []byte("PRIVATE_CAPTURE_CANARY")) {
				t.Fatal("capture payload leaked into summary")
			}
		})
	}
}

func TestPilotCaptureRejectsEnvelopeBeforeCreatingOutput(t *testing.T) {
	cases := map[string]func(map[string]any){
		"unknown":              func(m map[string]any) { m["private_token"] = "PRIVATE_CAPTURE_CANARY" },
		"host":                 func(m map[string]any) { m["host_id"] = "other-host" },
		"scan":                 func(m map[string]any) { m["scan_id"] = "scan-other" },
		"digest":               func(m map[string]any) { m["collector_sha256"] = strings.Repeat("b", 64) },
		"attempt":              func(m map[string]any) { m["attempt_id"] = "../bad" },
		"profile":              func(m map[string]any) { m["profile"] = "deep" },
		"transport":            func(m map[string]any) { m["transport"] = "execute_shell" },
		"time order":           func(m map[string]any) { m["completed_at"] = "2025-01-01T00:00:00Z" },
		"time window":          func(m map[string]any) { m["completed_at"] = "2026-11-30T13:00:00Z" },
		"non UTC":              func(m map[string]any) { m["started_at"] = "2026-11-30T12:00:00+01:00" },
		"nil modules":          func(m map[string]any) { m["modules"] = nil },
		"unknown module":       func(m map[string]any) { pilotFirst(m)["module_id"] = "execute_shell" },
		"duplicate module":     func(m map[string]any) { mods := m["modules"].([]any); mods[1] = mods[0] },
		"missing exit":         func(m map[string]any) { delete(pilotFirst(m), "exit_code") },
		"missing bool":         func(m map[string]any) { delete(pilotFirst(m), "truncated") },
		"null bool":            func(m map[string]any) { pilotFirst(m)["truncated"] = nil },
		"missing pid":          func(m map[string]any) { delete(pilotFirst(m), "collector_pid") },
		"null pid":             func(m map[string]any) { pilotFirst(m)["collector_pid"] = nil },
		"negative pid":         func(m map[string]any) { pilotFirst(m)["collector_pid"] = -1 },
		"oversized pid":        func(m map[string]any) { pilotFirst(m)["collector_pid"] = int64(1 << 31) },
		"oversized exit":       func(m map[string]any) { pilotFirst(m)["exit_code"] = 256 },
		"unknown module field": func(m map[string]any) { pilotFirst(m)["argv"] = "PRIVATE_CAPTURE_CANARY" },
		"module case alias":    func(m map[string]any) { v := pilotFirst(m); v["MODULE_ID"] = v["module_id"]; delete(v, "module_id") },
		"top case alias":       func(m map[string]any) { m["HOST_ID"] = m["host_id"]; delete(m, "host_id") },
		"base64":               func(m map[string]any) { pilotFirst(m)["stdout_base64"] = "%%%PRIVATE_CAPTURE_CANARY" },
		"base64 whitespace":    func(m map[string]any) { pilotFirst(m)["stdout_base64"] = "YQ==\n" },
		"oversized decoded": func(m map[string]any) {
			pilotFirst(m)["stdout_base64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), maxSSHCollectorOutput+1))
		},
		"unknown error code": func(m map[string]any) { pilotFirst(m)["transport_error_code"] = "PRIVATE_CAPTURE_CANARY" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			capture, req := pilotFixtureCapture(t)
			encoded, err := json.Marshal(capture)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(encoded, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			writePilotCapture(t, req, m)
			_, err = ReportPilotCapture(context.Background(), req)
			if !errors.Is(err, ErrPilotCapture) || strings.Contains(err.Error(), "PRIVATE_CAPTURE_CANARY") {
				t.Fatalf("invalid input accepted or leaked: %v", err)
			}
			if _, err := os.Lstat(req.OutDir); !os.IsNotExist(err) {
				t.Fatalf("invalid capture created output: %v", err)
			}
		})
	}
}

func pilotFirst(m map[string]any) map[string]any { return m["modules"].([]any)[0].(map[string]any) }

func TestPilotCaptureRejectsDuplicateTrailingAndUnsafeFiles(t *testing.T) {
	for _, scenario := range []string{"duplicate", "module duplicate field", "trailing", "public file", "symlink", "fifo", "oversized file", "existing out", "relative out", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			capture, req := pilotFixtureCapture(t)
			payload, err := json.Marshal(capture)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			switch scenario {
			case "duplicate":
				payload = bytes.Replace(payload, []byte(`"host_id":`), []byte(`"host_id":"other","host_id":`), 1)
			case "module duplicate field":
				payload = bytes.Replace(payload, []byte(`"exit_code":0`), []byte(`"exit_code":7,"exit_code":0`), 1)
			case "trailing":
				payload = append(payload, []byte(` {"private_token":"PRIVATE_CAPTURE_CANARY"}`)...)
			case "existing out":
				if err := os.Mkdir(req.OutDir, 0700); err != nil {
					t.Fatal(err)
				}
			case "relative out":
				req.OutDir = "relative-pilot-output"
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := os.WriteFile(req.File, payload, 0600); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "public file":
				if err := os.Chmod(req.File, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				link := req.File + ".link"
				if err := os.Symlink(req.File, link); err != nil {
					t.Fatal(err)
				}
				req.File = link
			case "fifo":
				if err := os.Remove(req.File); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(req.File, 0600); err != nil {
					t.Fatal(err)
				}
			case "oversized file":
				if err := os.Truncate(req.File, maxPilotCaptureBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			_, err = ReportPilotCapture(ctx, req)
			if err == nil || strings.Contains(err.Error(), "PRIVATE_CAPTURE_CANARY") {
				t.Fatalf("unsafe input accepted or leaked: %v", err)
			}
			if scenario != "existing out" {
				if _, err := os.Lstat(req.OutDir); !os.IsNotExist(err) {
					t.Fatalf("unsafe import created output: %v", err)
				}
			}
		})
	}
}
