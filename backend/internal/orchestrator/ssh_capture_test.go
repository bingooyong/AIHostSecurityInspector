package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/storage"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/transport/ssh"
)

func validSSHResult(req collector.Request) collector.Result {
	return collector.Result{ModuleID: req.ModuleID, Version: collector.Version, StartedAt: "2026-11-30T00:00:00Z", EndedAt: "2026-11-30T00:00:01Z", Status: domain.CollectionSuccess, Completeness: domain.CompletenessComplete, Records: []map[string]any{{"marker": "untrusted-remote-record"}}, RawRefs: []string{}, Warnings: []string{}}
}

func sshRequest() collector.Request {
	return collector.Request{ModuleID: "host_identity", ScanID: "scan-test", AttemptID: "attempt-test", HostID: "linux-test", Profile: "quick", PolicyVersion: "1.0", Limits: collector.Limits{Timeout: time.Second, MaxRecords: 4, MaxBytes: 1 << 20}}
}

func sshPayload(t *testing.T, result collector.Result) []byte {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte(" \n  "), raw...), []byte(" \n")...)
}

func TestSSHFailureRetainsExactRawAndDemotesNormalized(t *testing.T) {
	creq := sshRequest()
	raw := sshPayload(t, validSSHResult(creq))
	remoteErr := errors.New("remote exit status1")
	result, captured := collectOverSSHResult(context.Background(), ssh.DialConfig{}, time.Now, creq, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
		code := 1
		return ssh.CommandResult{Stdout: raw, ExitCode: &code}, remoteErr
	})
	if result.Status != domain.CollectionFailed || result.Completeness != domain.CompletenessPartial || len(result.Records) != 1 || !bytes.Equal(captured, raw) {
		t.Fatalf("failed result upgraded or raw lost: %+v", result)
	}
	dir := t.TempDir()
	store, err := evidence.Open(context.Background(), dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{SSH: &ssh.DialConfig{}, OutDir: dir, ScanID: creq.ScanID, AttemptID: creq.AttemptID, HostID: creq.HostID, Now: time.Now}
	if err := persistLocalModule(context.Background(), store, req, result, captured); err != nil {
		t.Fatal(err)
	}
	if _, err := store.BuildManifest(context.Background(), req.ScanID, policy.PolicyVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(context.Background(), req.ScanID); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = evidence.Open(context.Background(), dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ev, err := store.GetMetadata(context.Background(), "evidence-host-identity")
	if err != nil {
		t.Fatal(err)
	}
	if ev.SupportsDetection() || ev.CollectionStatus != domain.CollectionFailed || ev.Completeness != domain.CompletenessPartial {
		t.Fatalf("failed evidence usable: %+v", ev)
	}
	object, err := store.OpenRaw(context.Background(), ev.EvidenceID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = object.Close() }()
	stored, err := io.ReadAll(object)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if ev.SHA256 == nil || *ev.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("raw SHA does not match peer bytes")
	}
	if !strings.Contains(ev.RawSummary, "untrusted SSH peer bytes") || !strings.Contains(ev.RawSummary, "source authenticity unverified") || !slices.Contains(ev.Warnings, "ssh_source_authenticity_unverified") {
		t.Fatalf("source provenance absent: %+v", ev)
	}
	if !bytes.Equal(stored, raw) {
		t.Fatalf("raw bytes reencoded: %q != %q", stored, raw)
	}
	normalized, _ := json.Marshal(ev.NormalizedData)
	if !bytes.Contains(normalized, []byte(`"status":"failed"`)) {
		t.Fatalf("normalization not demoted: %s", normalized)
	}
	rr := rejectPassOnFailedCollection([]domain.RuleResult{{Outcome: domain.OutcomePass}}, []collector.Result{result})
	if rr[0].Outcome != domain.OutcomeUnknown {
		t.Fatal("failed collection became PASS")
	}
}

func TestSSHOutputValidationRejectsUntrustedEnvelope(t *testing.T) {
	req := sshRequest()
	base := validSSHResult(req)
	cases := map[string][]byte{}
	for name, change := range map[string]func(*collector.Result){
		"module":            func(r *collector.Result) { r.ModuleID = "process_inventory" },
		"empty module":      func(r *collector.Result) { r.ModuleID = "" },
		"version":           func(r *collector.Result) { r.Version = "99" },
		"time":              func(r *collector.Result) { r.EndedAt = "2025-01-01T00:00:00Z" },
		"nil records":       func(r *collector.Result) { r.Records = nil },
		"nil warnings":      func(r *collector.Result) { r.Warnings = nil },
		"remote refs":       func(r *collector.Result) { r.RawRefs = []string{"remote-object"} },
		"status":            func(r *collector.Result) { r.Status = "PASS" },
		"failed complete":   func(r *collector.Result) { r.Status = domain.CollectionFailed },
		"partial success":   func(r *collector.Result) { r.Completeness = domain.CompletenessPartial },
		"error injection":   func(r *collector.Result) { r.ErrorCode = "bad;id" },
		"warning injection": func(r *collector.Result) { r.Warnings = []string{"bad\nprivate"} },
		"null record":       func(r *collector.Result) { r.Records = []map[string]any{nil} },
		"too many warnings": func(r *collector.Result) {
			r.Warnings = make([]string, 197)
			for i := range r.Warnings {
				r.Warnings[i] = "warning"
			}
		},
		"too many": func(r *collector.Result) { r.Records = make([]map[string]any, 5) },
	} {
		r := base
		change(&r)
		cases[name] = sshPayload(t, r)
	}
	valid := sshPayload(t, base)
	cases["trailing object"] = append(valid, []byte(`{}`)...)
	cases["trailing garbage"] = append(valid, []byte(`private-input`)...)
	cases["unknown"] = bytes.Replace(valid, []byte(`"module_id"`), []byte(`"unknown":true,"module_id"`), 1)
	cases["null error code"] = bytes.Replace(valid, []byte(`"module_id"`), []byte(`"error_code":null,"module_id"`), 1)
	cases["success with error code"] = bytes.Replace(valid, []byte(`"module_id"`), []byte(`"error_code":"FAILURE","module_id"`), 1)
	cases["case alias"] = bytes.Replace(valid, []byte(`"status"`), []byte(`"STATUS"`), 1)
	cases["duplicate status"] = bytes.Replace(valid, []byte(`"status":"success"`), []byte(`"status":"failed","status":"success"`), 1)
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			result, captured := collectOverSSHResult(context.Background(), ssh.DialConfig{}, time.Now, req, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
				return ssh.CommandResult{Stdout: raw}, nil
			})
			if result.Status != domain.CollectionFailed || len(result.Records) != 0 || captured != nil {
				t.Fatalf("invalid accepted: %+v", result)
			}
		})
	}
	for _, err := range []error{ssh.ErrOutput, errors.Join(ssh.ErrOutput, context.Canceled)} {
		result, captured := collectOverSSHResult(context.Background(), ssh.DialConfig{}, time.Now, req, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
			return ssh.CommandResult{Stdout: valid, OutputTruncated: true}, err
		})
		if result.Status == domain.CollectionSuccess || len(result.Records) != 0 || captured != nil {
			t.Fatal("truncated output accepted")
		}
	}
}

func TestInspectCancelledPersistsAllFailureEvidenceWithoutFurtherDispatch(t *testing.T) {
	for _, cancelAt := range []int{1, 7} {
		t.Run(string(rune('0'+cancelAt)), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			req := Request{Root: "/", Inventory: labInventory(t), HostID: "linux-box-lab-001", Profile: "quick", OutDir: t.TempDir(), ScanID: "scan-cancel", AttemptID: "attempt-cancel", Now: time.Now, SSH: &ssh.DialConfig{}}
			// Only the fake collector is invoked; no host filesystem data or SSH is read.
			// Supply valid SSH policy using harmless test metadata so preflight can run.
			req.SSH = syntheticSSHConfig(t)
			req.HostID = "linux-box-lab-ssh-001"
			result, err := inspectLocal(ctx, req, func(moduleCtx context.Context, _ Request, creq collector.Request) (collector.Result, []byte) {
				calls++
				if _, ok := moduleCtx.Deadline(); !ok {
					t.Fatal("module deadline absent")
				}
				r := validSSHResult(creq)
				if calls == cancelAt {
					cancel()
				}
				return r, sshPayload(t, r)
			})
			if !errors.Is(err, context.Canceled) || calls != cancelAt || result.JobStatus != domain.JobCancelled || result.ReportPath != "" || len(result.RuleResults) != 0 || len(result.ToolReports) != 0 || result.ScanReady || len(result.Modules) != 7 || len(result.Evidence) != 7 || !result.Integrity.OK {
				t.Fatalf("cancel cleanup failed: calls=%d err=%v result=%+v", calls, err, result)
			}
			if !slices.Contains(result.Limitations, "SSH peer output is untrusted; source authenticity is unverified; host_id is a request label, not identity attestation") {
				t.Fatal("result source limitation absent")
			}
			store, openErr := evidence.Open(context.Background(), req.OutDir, time.Now)
			if openErr != nil {
				t.Fatal(openErr)
			}
			defer func() { _ = store.Close() }()
			items, listErr := store.List(context.Background(), req.ScanID)
			if listErr != nil || len(items) != 7 {
				t.Fatalf("reopen items=%d err=%v", len(items), listErr)
			}
			verify, verifyErr := store.Verify(context.Background(), req.ScanID)
			if verifyErr != nil || !verify.OK {
				t.Fatalf("cancel manifest invalid %+v %v", verify, verifyErr)
			}
			cancelled := 0
			for _, ev := range items {
				metadata, metadataErr := store.GetMetadata(context.Background(), ev.EvidenceID)
				if metadataErr != nil {
					t.Fatalf("cancelled metadata unreadable after verification: id=%s err=%v", ev.EvidenceID, metadataErr)
				}
				if metadata.SHA256 == nil && metadata.IntegrityStatus != domain.IntegrityUnverified {
					t.Fatalf("missing raw bytes promoted to verified: %+v", metadata)
				}
				if ev.CollectionStatus == domain.CollectionCancelled {
					cancelled++
					if ev.SupportsDetection() {
						t.Fatal("cancelled evidence supports PASS")
					}
				}
			}
			if cancelled != 8-cancelAt {
				t.Fatalf("cancelled evidence %d", cancelled)
			}
			if _, err := os.Stat(filepath.Join(req.OutDir, "report.json")); !os.IsNotExist(err) {
				t.Fatalf("report created or stat error: %v", err)
			}
		})
	}
}

func TestCancellationCleanupFailurePreservesOriginalCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	req := Request{Root: "/", Inventory: labInventory(t), HostID: "linux-box-lab-001", Profile: "quick", OutDir: dir, ScanID: "scan-cancel-fail", AttemptID: "attempt-cancel-fail", Now: time.Now}
	result, err := inspectLocal(ctx, req, func(context.Context, Request, collector.Request) (collector.Result, []byte) {
		cancel()
		if e := os.WriteFile(filepath.Join(dir, "objects", "norm.evidence-host-identity"), []byte("existing"), 0600); e != nil {
			t.Fatal(e)
		}
		r := validSSHResult(sshRequest())
		return r, nil
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, storage.ErrAppendOnly) || result.JobStatus != domain.JobFailed || len(result.Evidence) != 0 {
		t.Fatalf("cleanup failure hidden: status=%s err=%v", result.JobStatus, err)
	}
}

func TestInspectCancelledBeforeAuthorizationDoesNotCreateEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := filepath.Join(t.TempDir(), "not-created")
	_, err := inspectLocal(ctx, Request{OutDir: dir}, func(context.Context, Request, collector.Request) (collector.Result, []byte) {
		t.Fatal("cancelled request dispatched")
		return collector.Result{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("cancelled request wrote evidence %v", err)
	}
}

func TestSSHConfigAndContextErrorsCannotBecomeSuccess(t *testing.T) {
	req := sshRequest()
	raw := sshPayload(t, validSSHResult(req))
	for name, cause := range map[string]error{"timeout": errors.Join(ssh.ErrTimeout, context.DeadlineExceeded), "cancel": context.Canceled} {
		t.Run(name, func(t *testing.T) {
			result, captured := collectOverSSHResult(context.Background(), ssh.DialConfig{Timeout: time.Hour, MaxOutputBytes: 8 << 20}, time.Now, req, func(_ context.Context, cfg ssh.DialConfig) (ssh.CommandResult, error) {
				if cfg.Timeout != req.Limits.Timeout || cfg.MaxOutputBytes != maxSSHCollectorOutput {
					t.Fatalf("budgets not clamped %+v", cfg)
				}
				return ssh.CommandResult{Stdout: raw}, cause
			})
			if result.Status == domain.CollectionSuccess || !bytes.Equal(captured, raw) || !strings.HasPrefix(result.ErrorCode, "MODULE_") {
				t.Fatalf("error upgraded: %+v", result)
			}
		})
	}
}

func syntheticSSHConfig(t *testing.T) *ssh.DialConfig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte("[127.0.0.1]:2222 ssh-ed25519 AAAAfixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return &ssh.DialConfig{Address: "127.0.0.1", IdentityPath: "not-used-by-fake-collector", Policy: ssh.Policy{User: "hostsec-lab", Port: 2222, KnownHostsPath: path, HostKeyPolicy: "strict", AllowedBinary: ssh.CollectorBinary}}
}

func TestSSHRequestMustMatchAuthorizedAssetBeforeStoreOrDispatch(t *testing.T) {
	for _, name := range []string{"address", "user", "port", "transport"} {
		t.Run(name, func(t *testing.T) {
			cfg := syntheticSSHConfig(t)
			host := "linux-box-lab-ssh-001"
			switch name {
			case "address":
				cfg.Address = "127.0.0.2"
			case "user":
				cfg.Policy.User = "different-auditor"
			case "port":
				cfg.Policy.Port = 2223
			case "transport":
				host = "linux-box-lab-001"
			}
			dir := filepath.Join(t.TempDir(), "not-created")
			_, err := inspectLocal(context.Background(), Request{Root: "/", Inventory: labInventory(t), HostID: host, Profile: "quick", OutDir: dir, SSH: cfg}, func(context.Context, Request, collector.Request) (collector.Result, []byte) {
				t.Fatal("mismatched SSH dispatched")
				return collector.Result{}, nil
			})
			if err == nil {
				t.Fatal("mismatch accepted")
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("evidence created before SSH authorization %v", err)
			}
		})
	}
}

func TestSSHMaximumWarningsStayWithinEvidenceContract(t *testing.T) {
	creq := sshRequest()
	r := validSSHResult(creq)
	r.Warnings = make([]string, 196)
	for i := range r.Warnings {
		r.Warnings[i] = "peer-warning"
	}
	raw := sshPayload(t, r)
	result, captured := collectOverSSHResult(context.Background(), ssh.DialConfig{}, time.Now, creq, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
		return ssh.CommandResult{Stdout: raw}, errors.New("nonzero")
	})
	result = markTransportFailure(result, context.Canceled)
	result = markTransportFailure(result, context.Canceled)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	store, err := evidence.Open(context.Background(), dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	req := Request{SSH: &ssh.DialConfig{}, HostID: creq.HostID, ScanID: creq.ScanID, AttemptID: creq.AttemptID, Now: time.Now}
	if err := persistLocalModule(ctx, store, req, result, captured); err != nil {
		t.Fatal(err)
	}
	ev, err := store.GetMetadata(context.Background(), "evidence-host-identity")
	if err != nil || len(ev.Warnings) > 200 {
		t.Fatalf("warning budget rejected accepted result: count=%d err=%v", len(ev.Warnings), err)
	}
}

func TestSSHDefaultTimeoutCannotBeWidenedByModuleBudget(t *testing.T) {
	req := sshRequest()
	req.Limits.Timeout = time.Hour
	_, _ = collectOverSSHResult(context.Background(), ssh.DialConfig{}, time.Now, req, func(_ context.Context, cfg ssh.DialConfig) (ssh.CommandResult, error) {
		if cfg.Timeout != 30*time.Second {
			t.Fatalf("default timeout widened to %s", cfg.Timeout)
		}
		return ssh.CommandResult{}, errors.New("fixture rejected")
	})
}

func TestPressureCancellationDoesNotRenewCleanupBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	now := func() time.Time {
		calls++
		if calls == 2 {
			cancel()
		}
		if calls >= 2 {
			time.Sleep(450 * time.Millisecond)
		}
		return time.Now()
	}
	req := Request{Root: "/", Inventory: labInventory(t), HostID: "linux-box-lab-001", Profile: "quick", OutDir: t.TempDir(), ScanID: "scan-pressure-cancel", AttemptID: "attempt-pressure-cancel", Now: now, Pressure: &SequencePressure{After: 0}}
	started := time.Now()
	result, err := inspectLocal(ctx, req, func(context.Context, Request, collector.Request) (collector.Result, []byte) {
		t.Fatal("pressure stop dispatched collection")
		return collector.Result{}, nil
	})
	elapsed := time.Since(started)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, context.DeadlineExceeded) || elapsed > 6500*time.Millisecond || result.ReportPath != "" || len(result.RuleResults) != 0 || len(result.Evidence) != 0 {
		t.Fatalf("pressure cleanup renewed or hidden: elapsed=%s now_calls=%d error=%v", elapsed, calls, err)
	}
}
