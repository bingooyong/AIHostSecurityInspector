package orchestrator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/adapter"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/baseline"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/report"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/rules"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/transport/ssh"
)

const maxPilotCaptureBytes = 24 << 20

var ErrPilotCapture = errors.New("pilot capture input or binding is invalid")

// PilotCaptureRequest binds an offline import to the operator's expected labels.
// These labels are not a signed host identity or a new scanning authorization.
type PilotCaptureRequest struct {
	File                    string
	ExpectedHostID          string
	ExpectedScanID          string
	ExpectedCollectorSHA256 string
	OutDir                  string
	Now                     func() time.Time
}

// PilotCaptureSummary is safe for CLI stdout. Private records and process argv
// belong only to the local evidence/report files, never to this summary.
type PilotCaptureSummary struct {
	ScanID             string         `json:"scan_id"`
	HostID             string         `json:"host_id"`
	Profile            string         `json:"profile"`
	JobStatus          string         `json:"job_status"`
	ReportPath         string         `json:"report_path"`
	ObservationsPath   string         `json:"observations_path"`
	IntegrityOK        bool           `json:"integrity_ok"`
	TotalModules       int            `json:"total_modules"`
	CapturedModules    int            `json:"captured_modules"`
	ModuleCounts       map[string]int `json:"module_counts"`
	RuleCounts         map[string]int `json:"rule_counts"`
	RiskCounts         map[string]int `json:"risk_counts"`
	CollectorAvailable bool           `json:"collector_available"`
	ScanReady          bool           `json:"scan_ready"`
	ExecutionReady     bool           `json:"execution_ready"`
	AIStatus           string         `json:"ai_status"`
}

type pilotCapture struct {
	SchemaVersion   string        `json:"schema_version"`
	HostID          string        `json:"host_id"`
	ScanID          string        `json:"scan_id"`
	AttemptID       string        `json:"attempt_id"`
	Profile         string        `json:"profile"`
	StartedAt       string        `json:"started_at"`
	CompletedAt     string        `json:"completed_at"`
	CollectorSHA256 string        `json:"collector_sha256"`
	Transport       string        `json:"transport"`
	Modules         []pilotModule `json:"modules"`
}

type pilotModule struct {
	ModuleID           string `json:"module_id"`
	ExitCode           *int   `json:"exit_code"`
	StdoutBase64       string `json:"stdout_base64"`
	Truncated          bool   `json:"truncated"`
	TransportErrorCode string `json:"transport_error_code"`
	CollectorPID       int64  `json:"collector_pid"`
	stdout             []byte
}

// ReportPilotCapture imports a bounded local operator capture using the existing
// evidence, strict Collector consumer, rules and report engine. It never dials a
// host, executes a process, resolves peer paths or invokes an AI provider.
func ReportPilotCapture(ctx context.Context, req PilotCaptureRequest) (PilotCaptureSummary, error) {
	if err := ctx.Err(); err != nil {
		return PilotCaptureSummary{}, err
	}
	if !domain.ValidHostID(req.ExpectedHostID) || !domain.ValidEntityID(req.ExpectedScanID) || !domain.ValidSHA256(req.ExpectedCollectorSHA256) || !filepath.IsAbs(req.OutDir) || filepath.Clean(req.OutDir) == "/" {
		return PilotCaptureSummary{}, ErrPilotCapture
	}
	capture, err := readPilotCapture(ctx, req)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	if req.Now == nil {
		req.Now = time.Now
	}
	if err := ctx.Err(); err != nil {
		return PilotCaptureSummary{}, err
	}
	// An exclusive fresh directory prevents imported evidence or report.Write
	// from replacing another scan's immutable objects, manifest or report.
	if err := os.Mkdir(req.OutDir, 0o700); err != nil {
		return PilotCaptureSummary{}, ErrPilotCapture
	}
	store, err := evidence.Open(ctx, req.OutDir, req.Now)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	defer func() { _ = store.Close() }()
	profile, err := policy.Get(capture.Profile)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	capturePolicyVersion := policy.PolicyVersion
	if capture.SchemaVersion == "hostsec-pilot-capture-v1" {
		capturePolicyVersion = "1.0"
	}
	out := Result{
		ScanID: capture.ScanID, HostID: capture.HostID, Profile: capture.Profile, AIStatus: domain.AIDisabled,
		Modules: []collector.Result{}, RuleResults: []domain.RuleResult{}, Findings: []domain.Finding{}, Evidence: []domain.Evidence{}, ToolReports: []adapter.Report{},
		Limitations: []string{
			"offline import of an operator-provided SSH memory pilot; this command opened no network connection",
			"host_id, scan_id, collector digest and timestamps are bound input labels, not remote source signatures or platform identity",
			"untrusted structured Collector snapshot; source authenticity is unverified and source-file original bytes were not preserved",
			"evidence receipt uses local import time; capture and Collector timestamps remain untrusted recorded labels",
			"memfd Collector execution itself can appear as a deleted executable; peer-reported collector_pid is an investigation hint, never automatically excluded or downgraded",
			"AI disabled; no AV, YARA, vulnerability scanner or active network probing was executed by this import",
			"first inspection has no trusted baseline; missing, failed or partial modules cannot establish a secure host",
			"this single-host pilot is not enterprise scan readiness or proof of an uncompromised kernel",
		},
	}
	byModule := make(map[string]pilotModule, len(capture.Modules))
	for _, module := range capture.Modules {
		byModule[module.ModuleID] = module
		if module.CollectorPID != 0 {
			out.Limitations = append(out.Limitations, fmt.Sprintf("untrusted collector_pid_hint: %s=%d; retained for human review without automatic exclusion", module.ModuleID, module.CollectorPID))
		}
	}
	persist := Request{HostID: capture.HostID, ScanID: capture.ScanID, AttemptID: capture.AttemptID, Now: req.Now, SSH: &ssh.DialConfig{}}
	for _, name := range profile.Modules {
		if err := ctx.Err(); err != nil {
			return PilotCaptureSummary{}, err
		}
		module, present := byModule[name]
		var result collector.Result
		var raw []byte
		if present {
			request := collector.Request{ScanID: capture.ScanID, AttemptID: capture.AttemptID, HostID: capture.HostID, ModuleID: name, Profile: capture.Profile, PolicyVersion: capturePolicyVersion,
				Limits: collector.Limits{Timeout: 30 * time.Second, MaxRecords: 4096, MaxBytes: 1 << 20}}
			result, raw = collectOverSSHResult(ctx, ssh.DialConfig{}, req.Now, request, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
				return ssh.CommandResult{Stdout: module.stdout, ExitCode: module.ExitCode, OutputTruncated: module.Truncated}, pilotTransportError(module)
			})
		} else {
			result = collector.Result{ModuleID: name, Version: collector.Version, StartedAt: capture.StartedAt, EndedAt: capture.CompletedAt,
				Status: domain.CollectionNotAvailable, Completeness: domain.CompletenessUnavailable, Records: []map[string]any{}, RawRefs: []string{}, Warnings: []string{"pilot_module_missing"}, ErrorCode: "PILOT_MODULE_MISSING"}
		}
		out.Modules = append(out.Modules, result)
		if err := persistLocalModuleWithContext(ctx, store, persist, result, raw); err != nil {
			return PilotCaptureSummary{}, err
		}
	}
	if _, err := store.BuildManifest(ctx, capture.ScanID, capturePolicyVersion); err != nil {
		return PilotCaptureSummary{}, err
	}
	out.Integrity, err = store.Verify(ctx, capture.ScanID)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	if !out.Integrity.OK {
		return PilotCaptureSummary{}, errors.New("pilot capture evidence integrity failed")
	}
	out.Evidence, err = store.List(ctx, capture.ScanID)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	bundle, err := rules.Load(rules.DefaultBundle)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	out.RuleResults, out.Findings, err = rules.Evaluate(ctx, capture.ScanID, capture.HostID, capture.Profile, out.Evidence, baseline.Candidate(capture.HostID, capture.ScanID), bundle)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	out.RuleResults = rejectPassOnFailedCollection(out.RuleResults, out.Modules)
	out.JobStatus = jobStatusFor(out.Modules)
	input := reportInput(out, bundle)
	input.PolicyVersion = capturePolicyVersion
	input.StartedAt, input.CompletedAt = capture.StartedAt, capture.CompletedAt
	doc := report.BuildFromInput(input)
	doc.Limitations = append(doc.Limitations, "deterministic observations and event coverage: observations.json / observations.md; partial facts are not Rule Findings")
	if err := ctx.Err(); err != nil {
		return PilotCaptureSummary{}, err
	}
	out.ReportPath, err = report.Write(req.OutDir, doc)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	observations, err := report.BuildObservations(doc)
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	// This importer never runs scanners or acquires a vendor feed. State that
	// explicitly, independently of an empty set of rule findings.
	for _, tool := range []string{"osquery", "lynis", "openscap", "clamav", "yara"} {
		observations.ToolCoverage[tool] = "NOT_RUN"
	}
	observations.VulnerabilityStatus = domain.OutcomeUnknown
	observationJSON, err := json.MarshalIndent(observations, "", "  ")
	if err != nil {
		return PilotCaptureSummary{}, err
	}
	observationPath := filepath.Join(req.OutDir, "observations.json")
	if err := writeNewPilotSidecar(observationPath, append(observationJSON, '\n')); err != nil {
		return PilotCaptureSummary{}, err
	}
	if err := writeNewPilotSidecar(filepath.Join(req.OutDir, "observations.md"), []byte(report.ObservationsMarkdown(observations))); err != nil {
		return PilotCaptureSummary{}, err
	}
	summary := PilotCaptureSummary{ScanID: capture.ScanID, HostID: capture.HostID, Profile: capture.Profile, JobStatus: doc.Status, ReportPath: out.ReportPath, IntegrityOK: out.Integrity.OK,
		TotalModules: len(profile.Modules), CapturedModules: len(capture.Modules), AIStatus: domain.AIDisabled, ObservationsPath: observationPath,
		ModuleCounts: map[string]int{}, RuleCounts: map[string]int{}, RiskCounts: map[string]int{}}
	for _, module := range out.Modules {
		summary.ModuleCounts[module.Status]++
	}
	for _, result := range out.RuleResults {
		summary.RuleCounts[result.Outcome]++
	}
	for _, finding := range out.Findings {
		summary.RiskCounts[finding.Severity]++
	}
	return summary, nil
}

func writeNewPilotSidecar(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func pilotTransportError(module pilotModule) error {
	var err error
	switch module.TransportErrorCode {
	case "TIMEOUT":
		err = errors.Join(ssh.ErrTimeout, context.DeadlineExceeded)
	case "OUTPUT_LIMIT":
		err = ssh.ErrOutput
	case "SSH_FAILED":
		err = errors.New("pilot SSH execution failed")
	}
	if module.Truncated {
		err = errors.Join(err, ssh.ErrOutput)
	}
	if module.ExitCode == nil || *module.ExitCode != 0 {
		err = errors.Join(err, errors.New("pilot SSH exit status is unavailable or unsuccessful"))
	}
	return err
}

func readPilotCapture(ctx context.Context, req PilotCaptureRequest) (pilotCapture, error) {
	var capture pilotCapture
	file, err := os.OpenFile(req.File, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return capture, ErrPilotCapture
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxPilotCaptureBytes {
		return capture, ErrPilotCapture
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPilotCaptureBytes+1))
	if err != nil || len(data) > maxPilotCaptureBytes {
		return capture, ErrPilotCapture
	}
	if err := ctx.Err(); err != nil {
		return capture, err
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	tokens.UseNumber()
	if !uniqueJSON(tokens, 0) {
		return capture, ErrPilotCapture
	}
	if _, err := tokens.Token(); err != io.EOF {
		return capture, ErrPilotCapture
	}
	fields, ok := pilotFields(data, []string{"schema_version", "host_id", "scan_id", "attempt_id", "profile", "started_at", "completed_at", "collector_sha256", "transport", "modules"}, "")
	if !ok || json.Unmarshal(data, &capture) != nil {
		return capture, ErrPilotCapture
	}
	start, startErr := domain.ParseUTC(capture.StartedAt)
	end, endErr := domain.ParseUTC(capture.CompletedAt)
	validProfileVersion := capture.SchemaVersion == "hostsec-pilot-capture-v1" && capture.Profile == domain.ProfileQuick || capture.SchemaVersion == "hostsec-pilot-capture-v2" && capture.Profile == domain.ProfileStandard
	if startErr != nil || endErr != nil || end.Before(start) || end.Sub(start) > 10*time.Minute || !validProfileVersion || capture.Transport != "ssh-memory-pilot" || !domain.ValidEntityID(capture.AttemptID) || capture.HostID != req.ExpectedHostID || capture.ScanID != req.ExpectedScanID || capture.CollectorSHA256 != req.ExpectedCollectorSHA256 || capture.Modules == nil || len(capture.Modules) > len(pilotExecutableModules(capture.Profile)) {
		return capture, ErrPilotCapture
	}
	var rawModules []json.RawMessage
	if json.Unmarshal(fields["modules"], &rawModules) != nil {
		return capture, ErrPilotCapture
	}
	allowed, seen := map[string]bool{}, map[string]bool{}
	for _, name := range pilotExecutableModules(capture.Profile) {
		allowed[name] = true
	}
	for i := range capture.Modules {
		module := &capture.Modules[i]
		if _, ok := pilotFields(rawModules[i], []string{"module_id", "exit_code", "stdout_base64", "truncated", "transport_error_code", "collector_pid"}, "exit_code"); !ok || !allowed[module.ModuleID] || seen[module.ModuleID] || module.CollectorPID < 0 || module.CollectorPID > 1<<31-1 || module.ExitCode != nil && (*module.ExitCode < -255 || *module.ExitCode > 255) {
			return capture, ErrPilotCapture
		}
		seen[module.ModuleID] = true
		if module.TransportErrorCode != "" && module.TransportErrorCode != "TIMEOUT" && module.TransportErrorCode != "OUTPUT_LIMIT" && module.TransportErrorCode != "SSH_FAILED" || len(module.StdoutBase64) > base64.StdEncoding.EncodedLen(maxSSHCollectorOutput) {
			return capture, ErrPilotCapture
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(module.StdoutBase64)
		if err != nil || len(decoded) > maxSSHCollectorOutput || base64.StdEncoding.EncodeToString(decoded) != module.StdoutBase64 {
			return capture, ErrPilotCapture
		}
		module.stdout = decoded
	}
	return capture, nil
}

// Virtual policy assessments are not executable Collector operations. They stay
// explicitly unavailable in the report until their own trusted inputs exist.
func pilotExecutableModules(profile string) []string {
	modules := []string{"host_identity", "process_inventory", "network_inventory", "account_inventory", "service_inventory", "persistence_inventory", "security_config"}
	if profile == domain.ProfileStandard {
		modules = append(modules, "package_inventory", "targeted_file_scan", "log_analysis")
	}
	return modules
}

func pilotFields(data []byte, required []string, nullable string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != len(required) {
		return nil, false
	}
	for _, name := range required {
		raw, exists := fields[name]
		if !exists || name != nullable && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, false
		}
	}
	return fields, true
}
