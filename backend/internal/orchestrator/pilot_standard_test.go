package orchestrator

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector/linux"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collectorcommand"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
)

func standardFixtureCapture(t *testing.T) (pilotCapture, PilotCaptureRequest) {
	t.Helper()
	capture, req := pilotFixtureCapture(t)
	capture.SchemaVersion, capture.Profile = "hostsec-pilot-capture-v2", domain.ProfileStandard
	capture.Modules = []pilotModule{}
	root, err := filepath.Abs(filepath.Join("..", "collector", "linux", "testdata", "host"))
	if err != nil {
		t.Fatal(err)
	}
	start, err := domain.ParseUTC(capture.StartedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range pilotExecutableModules(capture.Profile) {
		request := collector.Request{ScanID: capture.ScanID, AttemptID: capture.AttemptID, HostID: capture.HostID, ModuleID: name, Profile: capture.Profile, PolicyVersion: policy.PolicyVersion, Limits: collector.Limits{Timeout: 5 * time.Second, MaxRecords: 4096, MaxBytes: 1 << 20}}
		result := linux.CollectModule(context.Background(), root, false, func() time.Time { return start }, request)
		wire, e := collectorcommand.EncodeWireResult(result)
		if e != nil {
			t.Fatal(e)
		}
		code := 0
		capture.Modules = append(capture.Modules, pilotModule{ModuleID: name, ExitCode: &code, StdoutBase64: base64.StdEncoding.EncodeToString(wire)})
	}
	return capture, req
}

func TestStandardPilotPersistsActualModulesAndExplicitVirtualGaps(t *testing.T) {
	capture, req := standardFixtureCapture(t)
	writePilotCapture(t, req, capture)
	summary, err := ReportPilotCapture(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CapturedModules != 10 || summary.TotalModules != 12 || !summary.IntegrityOK || summary.ExecutionReady || summary.JobStatus == domain.JobCompleted {
		t.Fatalf("bad standard scope: %+v", summary)
	}
	doc := readPilotReport(t, summary.ReportPath)
	if doc.Profile != domain.ProfileStandard || len(doc.Evidence) != 12 {
		t.Fatal("standard evidence scope missing")
	}
	seen := map[string]domain.Evidence{}
	for _, ev := range doc.Evidence {
		seen[ev.Module] = ev
	}
	for _, name := range []string{"log_analysis", "package_inventory", "targeted_file_scan"} {
		if seen[name].RawRef == nil {
			t.Fatalf("actual module wire not persisted: %s", name)
		}
	}
	for _, name := range []string{"vulnerability_correlation", "baseline_assessment"} {
		if seen[name].CollectionStatus != domain.CollectionNotAvailable || seen[name].RawRef != nil || seen[name].SupportsDetection() {
			t.Fatalf("virtual module falsely executed: %s", name)
		}
	}
}

func TestStandardPilotVersionAndOperationScopeReject(t *testing.T) {
	for _, scenario := range []string{"v1-standard", "v2-quick", "deep", "virtual", "unknown", "duplicate"} {
		t.Run(scenario, func(t *testing.T) {
			capture, req := standardFixtureCapture(t)
			switch scenario {
			case "v1-standard":
				capture.SchemaVersion = "hostsec-pilot-capture-v1"
			case "v2-quick":
				capture.Profile = domain.ProfileQuick
			case "deep":
				capture.Profile = domain.ProfileDeep
			case "virtual":
				capture.Modules[0].ModuleID = "vulnerability_correlation"
			case "unknown":
				capture.Modules[0].ModuleID = "execute_shell"
			case "duplicate":
				capture.Modules[1].ModuleID = capture.Modules[0].ModuleID
			}
			writePilotCapture(t, req, capture)
			if _, err := ReportPilotCapture(context.Background(), req); err == nil {
				t.Fatal("invalid version/scope accepted")
			}
		})
	}
}
