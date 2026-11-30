package collectorcommand

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func validArgs() []string {
	return []string{"collect", "--module", "host_identity", "--scan-id", "scan-test", "--attempt-id", "attempt-test", "--host-id", "linux-test", "--profile", "quick", "--policy-version", "1.0", "--json"}
}

func successResult(req collector.Request) collector.Result {
	return collector.Result{ModuleID: req.ModuleID, Version: collector.Version, Status: domain.CollectionSuccess, Completeness: domain.CompletenessComplete, Records: []map[string]any{}, RawRefs: []string{}, Warnings: []string{}}
}

func TestRejectBeforeDispatch(t *testing.T) {
	cases := map[string][]string{
		"controller command": {"api", "--listen", "127.0.0.1:80"},
		"missing identities": {"collect", "--json"},
		"duplicate":          append(validArgs(), "--host-id", "another-host"),
		"duplicate json":     append(validArgs(), "--json"),
		"unknown flag":       append(validArgs(), "--command", "id"),
		"positional":         append(validArgs(), "api"),
		"too large":          {"collect", strings.Repeat("a", 2049)},
	}
	for name, index := range map[string]int{"module": 2, "scan": 4, "attempt": 6, "host": 8, "profile": 10, "policy": 12} {
		for _, value := range []string{"", "bad;id", "bad\x00id", "bad\nid"} {
			args := validArgs()
			args[index] = value
			cases[name+value] = args
		}
	}
	for name, change := range map[string]struct {
		index int
		value string
	}{
		"unknown module": {2, "execute_shell"}, "deep": {10, "deep"}, "IR": {10, "incident-response"}, "IP identity": {8, "127.0.0.1"}, "quick package": {2, "package_inventory"}, "quick files": {2, "targeted_file_scan"},
	} {
		args := validArgs()
		args[change.index] = change.value
		cases[name] = args
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			called := false
			code := run(context.Background(), args, &out, &diagnostics, "linux", "amd64", func(context.Context, collector.Request) collector.Result { called = true; return collector.Result{} })
			if code != 2 || called || out.Len() != 0 || !json.Valid(diagnostics.Bytes()) || strings.Contains(diagnostics.String(), "bad;") {
				t.Fatalf("rejection failed: code=%d called=%v stdout=%q stderr=%q", code, called, &out, &diagnostics)
			}
		})
	}
}

func TestCollectProfilesAndLimits(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, profile := range []string{"quick", "standard"} {
			args := validArgs()
			args[10] = profile
			if profile == "standard" {
				args[2] = "package_inventory"
			}
			var out, diagnostics bytes.Buffer
			called := false
			code := run(context.Background(), args, &out, &diagnostics, "linux", arch, func(ctx context.Context, req collector.Request) collector.Result {
				called = true
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 30*time.Second || req.Validate() != nil || req.Limits.Timeout != 30*time.Second || req.Limits.MaxRecords != 4096 || req.Limits.MaxBytes != 1<<20 || req.Profile != profile {
					t.Fatalf("unsafe request: %+v", req)
				}
				return successResult(req)
			})
			if code != 0 || !called || !json.Valid(out.Bytes()) || diagnostics.Len() != 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, &out, &diagnostics)
			}
		}
	}
}

func TestLogAuditOnlyStandardFixedModule(t *testing.T) {
	for _, profile := range []string{"quick", "standard", "deep", "incident-response"} {
		args := validArgs()
		args[2], args[10] = "log_analysis", profile
		req, err := parse(args)
		if profile == "standard" {
			if err != nil || req.ModuleID != "log_analysis" {
				t.Fatalf("standard log module rejected: %v", err)
			}
		} else if err == nil {
			t.Fatalf("log audit profile %s accepted", profile)
		}
	}
}

func TestForcedCommandRejectsControllerAndMalformedInput(t *testing.T) {
	command := "hostsec-collector " + strings.Join(validArgs(), " ")
	for _, raw := range []string{"", "hostsec-collector api", "hostsec-collector version", "hostsec collect", command + ";id", command + "\n", strings.Replace(command, " collect ", "  collect ", 1), strings.Replace(command, " collect ", "\tcollect ", 1), strings.Repeat("a", 2049)} {
		var out, diagnostics bytes.Buffer
		if code := RunSSH(context.Background(), raw, &out, &diagnostics); code != 2 || out.Len() != 0 || !json.Valid(diagnostics.Bytes()) {
			t.Fatalf("accepted forced command: code=%d stderr=%q", code, &diagnostics)
		}
	}
	args, err := parseSSH(command)
	if err != nil || strings.Join(args, " ") != strings.Join(validArgs(), " ") {
		t.Fatalf("fixed SSH syntax rejected: %v", err)
	}
}

func TestUnsupportedPlatformAndCancellationNeverDispatch(t *testing.T) {
	for _, platform := range [][2]string{{"darwin", "arm64"}, {"linux", "386"}} {
		var out, diagnostics bytes.Buffer
		code := run(context.Background(), validArgs(), &out, &diagnostics, platform[0], platform[1], func(context.Context, collector.Request) collector.Result {
			t.Fatal("dispatched unsupported platform")
			return collector.Result{}
		})
		if code != 1 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "UNSUPPORTED_PLATFORM") {
			t.Fatalf("unsupported platform: code=%d stderr=%q", code, &diagnostics)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, diagnostics bytes.Buffer
	code := run(ctx, validArgs(), &out, &diagnostics, "linux", "amd64", func(context.Context, collector.Request) collector.Result {
		t.Fatal("dispatched cancelled request")
		return collector.Result{}
	})
	if code != 1 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "CANCELLED") {
		t.Fatalf("cancel code=%d stderr=%q", code, &diagnostics)
	}
}

func TestResultFailureAndOutputBounds(t *testing.T) {
	for _, status := range []string{domain.CollectionPartial, domain.CollectionFailed, domain.CollectionTimeout, domain.CollectionCancelled, domain.CollectionNotAvailable} {
		var out, diagnostics bytes.Buffer
		code := run(context.Background(), validArgs(), &out, &diagnostics, "linux", "amd64", func(_ context.Context, req collector.Request) collector.Result {
			result := successResult(req)
			result.Status = status
			result.Completeness = domain.CompletenessPartial
			return result
		})
		var got collector.Result
		if code != 0 || diagnostics.Len() != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got.Status != status {
			t.Fatalf("failure concealed: code=%d stdout=%q", code, &out)
		}
	}
	var out, diagnostics bytes.Buffer
	code := run(context.Background(), validArgs(), &out, &diagnostics, "linux", "amd64", func(_ context.Context, req collector.Request) collector.Result {
		result := successResult(req)
		result.Records = []map[string]any{{"oversized": strings.Repeat("x", 2<<20)}}
		return result
	})
	if code != 1 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "OUTPUT_FAILED") {
		t.Fatalf("unbounded output: code=%d bytes=%d stderr=%q", code, out.Len(), &diagnostics)
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("private output path") }

func TestOutputFailureDoesNotLeakWriterError(t *testing.T) {
	var diagnostics bytes.Buffer
	code := run(context.Background(), validArgs(), failedWriter{}, &diagnostics, "linux", "amd64", func(_ context.Context, req collector.Request) collector.Result { return successResult(req) })
	if code != 1 || !json.Valid(diagnostics.Bytes()) || strings.Contains(diagnostics.String(), "private") {
		t.Fatalf("unsafe diagnostic: code=%d stderr=%q", code, &diagnostics)
	}
}

func TestSafeCommandsNeverDispatch(t *testing.T) {
	for _, command := range []string{"help", "--help", "-h", "version"} {
		var out, diagnostics bytes.Buffer
		code := run(context.Background(), []string{command}, &out, &diagnostics, "darwin", "arm64", func(context.Context, collector.Request) collector.Result {
			t.Fatal("safe command dispatched collection")
			return collector.Result{}
		})
		if code != 0 || out.Len() == 0 || diagnostics.Len() != 0 {
			t.Fatalf("safe command failed: code=%d stdout=%q stderr=%q", code, &out, &diagnostics)
		}
	}
}

func TestCancellationDuringDispatchPreservesFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, diagnostics bytes.Buffer
	code := run(ctx, validArgs(), &out, &diagnostics, "linux", "amd64", func(ctx context.Context, req collector.Request) collector.Result {
		cancel()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("dispatcher did not receive cancellation")
		}
		return successResult(req)
	})
	var result collector.Result
	if code != 1 || json.Unmarshal(out.Bytes(), &result) != nil || result.Status != domain.CollectionCancelled || result.Completeness != domain.CompletenessPartial {
		t.Fatalf("cancellation concealed: code=%d stdout=%q stderr=%q", code, &out, &diagnostics)
	}
}

func TestEncodeWireResultPreservesModuleAndBackingSlices(t *testing.T) {
	result := successResult(collector.Request{ModuleID: "host_identity"})
	result.StartedAt = "2026-11-30T12:00:00Z"
	result.EndedAt = result.StartedAt
	result.Records = []map[string]any{{"fixture": "structured result, not source-file bytes"}}
	result.RawRefs = []string{"etc/os-release", "proc/sys/kernel/osrelease"}
	backing := []string{"existing_warning", "backing-canary", "second-canary"}
	result.Warnings = backing[:1]
	before, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := EncodeWireResult(result)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(result)
	if err != nil || !bytes.Equal(before, after) || backing[1] != "backing-canary" || backing[2] != "second-canary" {
		t.Fatalf("module result or shared warning backing array mutated: %v", err)
	}
	var decoded collector.Result
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RawRefs == nil || len(decoded.RawRefs) != 0 || !slices.Equal(decoded.Warnings, []string{"existing_warning", wireProvenance}) {
		t.Fatalf("source hints claimed as controller evidence: refs=%v warnings=%v", decoded.RawRefs, decoded.Warnings)
	}
	decoded.RawRefs, decoded.Warnings = result.RawRefs, result.Warnings
	if !reflect.DeepEqual(decoded, result) {
		t.Fatalf("module facts changed: %+v", decoded)
	}
	var second collector.Result
	if err := json.Unmarshal(wire, &second); err != nil {
		t.Fatal(err)
	}
	reencoded, err := EncodeWireResult(second)
	if err != nil || !bytes.Equal(wire, reencoded) {
		t.Fatalf("wire provenance warning duplicated or result changed: %v", err)
	}
}

func TestEncodeWireResultWarningBudgetAndOutputBounds(t *testing.T) {
	for _, count := range []int{195, 196} {
		result := successResult(collector.Request{ModuleID: "host_identity"})
		result.Warnings = make([]string, count)
		for i := range result.Warnings {
			result.Warnings[i] = "module_warning"
		}
		wire, err := EncodeWireResult(result)
		if count == 195 && (err != nil || len(wire) == 0) || count == 196 && (err == nil || wire != nil) {
			t.Fatalf("wire warning budget not enforced: count=%d err=%v bytes=%d", count, err, len(wire))
		}
		if len(result.Warnings) != count {
			t.Fatal("module warnings truncated")
		}
	}
	result := successResult(collector.Request{ModuleID: "host_identity"})
	result.Warnings = make([]string, maxWireWarnings)
	for i := range result.Warnings {
		result.Warnings[i] = "module_warning"
	}
	result.Warnings[0] = wireProvenance
	if wire, err := EncodeWireResult(result); err != nil || len(wire) == 0 {
		t.Fatalf("already-present provenance warning consumed a second slot: %v", err)
	}
	for name, value := range map[string]any{"oversized": strings.Repeat("x", 2<<20), "unencodable": func() {}} {
		t.Run(name, func(t *testing.T) {
			result := successResult(collector.Request{ModuleID: "host_identity"})
			result.Records = []map[string]any{{"fixture": value}}
			wire, err := EncodeWireResult(result)
			if err == nil || wire != nil {
				t.Fatalf("invalid encoding produced a partial wire response: err=%v bytes=%d", err, len(wire))
			}
		})
	}
}

func TestRunUsesWireEncodingWithoutExportingSourceHints(t *testing.T) {
	var out, diagnostics bytes.Buffer
	code := run(context.Background(), validArgs(), &out, &diagnostics, "linux", "amd64", func(_ context.Context, req collector.Request) collector.Result {
		result := successResult(req)
		result.RawRefs = []string{"etc/os-release"}
		return result
	})
	var result collector.Result
	if code != 0 || diagnostics.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.RawRefs == nil || len(result.RawRefs) != 0 || !slices.Contains(result.Warnings, wireProvenance) {
		t.Fatalf("standalone run bypassed wire preparation: code=%d stdout=%q stderr=%q", code, &out, &diagnostics)
	}
}
