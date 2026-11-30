package orchestrator

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/adapter"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/asset"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/baseline"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector/linux"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/intel"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/report"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/rules"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/tools"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/transport/ssh"
)

// InspectLocal collects from this machine's root filesystem, or over a
// loopback-only SSH transport with a strict known_hosts policy.
// Product flags stay false: this is a lab path, not enterprise scan readiness.
func InspectLocal(ctx context.Context, req Request) (Result, error) {
	return inspectLocal(ctx, req, collectLocalModule)
}

type localModuleCollector func(context.Context, Request, collector.Request) (collector.Result, []byte)

func collectLocalModule(ctx context.Context, req Request, creq collector.Request) (collector.Result, []byte) {
	if req.SSH != nil {
		return collectOverSSHResult(ctx, *req.SSH, req.Now, creq, ssh.RunCaptured)
	}
	return linux.CollectModule(ctx, req.Root, true, req.Now, creq), nil
}

func inspectLocal(ctx context.Context, req Request, collect localModuleCollector) (Result, error) {
	out := Result{
		ScanID: req.ScanID, HostID: req.HostID, Profile: req.Profile,
		CollectorAvailable: false, ScanReady: false, ExecutionReady: false,
		Modules: []collector.Result{}, RuleResults: []domain.RuleResult{}, Findings: []domain.Finding{},
		ToolReports: []adapter.Report{}, Evidence: []domain.Evidence{}, JobStatus: domain.JobCreated, AIStatus: domain.AIDisabled,
		Limitations: []string{
			"lab collection on an authorized loopback host only",
			"not enterprise host scanning",
			"doctor collector_available and scan_ready remain false",
			"local identity or local CA is not a platform IdP or production mTLS",
		},
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if req.Now == nil {
		req.Now = time.Now
	}
	if req.ScanID == "" {
		req.ScanID = "scan-lab-001"
		out.ScanID = req.ScanID
	}
	if req.AttemptID == "" {
		req.AttemptID = "attempt-lab-001"
	}
	if req.Root == "" {
		req.Root = "/"
	}
	if err := linux.ValidateLiveRoot(req.Root); err != nil {
		return out, err
	}
	host, err := authorizedHost(req.Inventory, req.HostID, req.Profile)
	if err != nil {
		return out, err
	}
	if err := asset.LoopbackOnly(host); err != nil {
		return out, err
	}
	prof, err := policy.Get(req.Profile)
	if err != nil {
		return out, err
	}
	if prof.ApprovalRequired {
		return out, &domain.Error{Code: domain.CodeInvalidCanonical, Message: "deep and incident-response still require a verified approval and are refused here"}
	}
	if req.SSH != nil {
		if host.Connection.Transport != "ssh" || host.Connection.User != req.SSH.Policy.User || host.Connection.Port != req.SSH.Policy.Port || !slices.Contains(host.Addresses, req.SSH.Address) {
			return out, &domain.Error{Code: domain.CodeInvalidCanonical, Message: "SSH endpoint does not match the authorized asset"}
		}
		if err := req.SSH.Validate(); err != nil {
			return out, err
		}
		out.Limitations = append(out.Limitations, "SSH transport used with strict known_hosts on loopback", "SSH peer output is untrusted; source authenticity is unverified; host_id is a request label, not identity attestation")
	} else {
		out.Limitations = append(out.Limitations, "SSH transport was not used; collection was local filesystem")
	}
	store, err := evidence.Open(ctx, req.OutDir, req.Now)
	if err != nil {
		return out, err
	}
	defer func() { _ = store.Close() }()
	timeout := time.Duration(prof.Limits.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	moduleTimeout := timeout / time.Duration(len(prof.Modules)+1)
	for i, module := range prof.Modules {
		if err := beforeModule(ctx, req.Pressure, prof.Limits.StopOnResourcePressure); err != nil {
			if errors.Is(err, ErrResourcePressure) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				pending := skippedModules(prof.Modules[i:], req, err)
				out.Modules = append(out.Modules, pending...)
				if ctx.Err() != nil {
					return finalizeCancelled(ctx, store, req, out, pending)
				}
				cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), localCleanupTimeout)
				for j, skipped := range pending {
					if ctx.Err() != nil {
						finalized, finishErr := finishCancelled(ctx, cleanup, store, req, out, pending[j:])
						cancelCleanup()
						return finalized, finishErr
					}
					if saveErr := persistLocalModuleWithContext(cleanup, store, req, skipped, nil); saveErr != nil {
						cancelCleanup()
						return failOpen(out, errors.Join(ctx.Err(), saveErr))
					}
					if ctx.Err() != nil {
						finalized, finishErr := finishCancelled(ctx, cleanup, store, req, out, pending[j+1:])
						cancelCleanup()
						return finalized, finishErr
					}
				}
				cancelCleanup()
				break
			}
			out.JobStatus = domain.JobFailed
			return failOpen(out, err)
		}
		creq := collector.Request{
			ScanID: req.ScanID, AttemptID: req.AttemptID, HostID: req.HostID,
			ModuleID: module, Profile: req.Profile, PolicyVersion: policy.PolicyVersion,
			Limits: collector.Limits{Timeout: moduleTimeout, MaxRecords: 4096, MaxBytes: 1 << 20},
		}
		moduleCtx, cancelModule := context.WithTimeout(ctx, moduleTimeout)
		result, raw := collect(moduleCtx, req, creq)
		if moduleCtx.Err() != nil {
			result = markTransportFailure(result, moduleCtx.Err())
		}
		cancelModule()
		cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), localCleanupTimeout)
		if ctx.Err() != nil {
			result = markTransportFailure(result, ctx.Err())
		}
		out.Modules = append(out.Modules, result)
		if err := persistLocalModuleWithContext(cleanup, store, req, result, raw); err != nil {
			cancelCleanup()
			out.JobStatus = domain.JobFailed
			return failOpen(out, errors.Join(ctx.Err(), err))
		}
		if ctx.Err() != nil {
			pending := skippedModules(prof.Modules[i+1:], req, ctx.Err())
			out.Modules = append(out.Modules, pending...)
			finalized, finishErr := finishCancelled(ctx, cleanup, store, req, out, pending)
			cancelCleanup()
			return finalized, finishErr
		}
		cancelCleanup()
	}
	if ctx.Err() != nil {
		return finalizeCancelled(ctx, store, req, out, nil)
	}
	if _, err := store.BuildManifest(ctx, req.ScanID, policy.PolicyVersion); err != nil {
		if ctx.Err() != nil {
			return finalizeCancelled(ctx, store, req, out, nil)
		}
		return failOpen(out, err)
	}
	reportVerify, err := store.Verify(ctx, req.ScanID)
	if err != nil {
		if ctx.Err() != nil {
			return finalizeCancelled(ctx, store, req, out, nil)
		}
		return failOpen(out, err)
	}
	out.Integrity = reportVerify
	items, err := store.List(ctx, req.ScanID)
	if err != nil {
		if ctx.Err() != nil {
			return finalizeCancelled(ctx, store, req, out, nil)
		}
		return failOpen(out, err)
	}
	if ctx.Err() != nil {
		return finalizeCancelled(ctx, store, req, out, nil)
	}
	bundle, err := rules.Load(rules.DefaultBundle)
	if err != nil {
		return failOpen(out, err)
	}
	base := baseline.Candidate(req.HostID, req.ScanID)
	results, findings, err := rules.Evaluate(ctx, req.ScanID, req.HostID, req.Profile, items, base, bundle)
	if err != nil {
		return failOpen(out, err)
	}
	results = rejectPassOnFailedCollection(results, out.Modules)
	out.RuleResults = results
	out.Findings = findings
	out.Evidence = items
	out.JobStatus = jobStatusFor(out.Modules)
	exec := tools.Executor{}
	for _, tool := range prof.Tools {
		rep, toolErr := runNamed(ctx, exec, tool, req.HostID, req.ScanID)
		if toolErr != nil {
			return failOpen(out, toolErr)
		}
		out.ToolReports = append(out.ToolReports, rep)
	}
	out.Intel = intel.Correlate(items, nil)
	doc := report.BuildFromInput(reportInput(out, bundle))
	path, err := report.Write(req.OutDir, doc)
	if err != nil {
		return failOpen(out, err)
	}
	out.ReportPath = path
	if out.CollectorAvailable || out.ScanReady || out.ExecutionReady {
		return out, &domain.Error{Code: domain.CodeInvalidCanonical, Message: "lab inspect must not mark product scan ready"}
	}
	return out, nil
}

func statusForContext(err error) string {
	if err == nil {
		return domain.CollectionFailed
	}
	if errors.Is(err, context.Canceled) {
		return domain.CollectionCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return domain.CollectionTimeout
	}
	return domain.CollectionFailed
}

func jobStatusFor(modules []collector.Result) string {
	if len(modules) == 0 {
		return domain.JobFailed
	}
	failed, partial, cancelled, timeout := 0, 0, 0, 0
	for _, module := range modules {
		switch module.Status {
		case domain.CollectionCancelled:
			cancelled++
		case domain.CollectionTimeout:
			timeout++
		case domain.CollectionFailed:
			failed++
		case domain.CollectionPartial, domain.CollectionNotAvailable, domain.CollectionNotApplicable:
			partial++
		case domain.CollectionSuccess:
		default:
			failed++
		}
	}
	if cancelled > 0 {
		return domain.JobCancelled
	}
	if failed == len(modules) || timeout == len(modules) {
		return domain.JobFailed
	}
	if failed > 0 || timeout > 0 || partial > 0 {
		return domain.JobPartial
	}
	return domain.JobPartial
}

func rejectPassOnFailedCollection(results []domain.RuleResult, modules []collector.Result) []domain.RuleResult {
	hardFail := false
	for _, module := range modules {
		if module.Status == domain.CollectionFailed || module.Status == domain.CollectionTimeout || module.Status == domain.CollectionCancelled {
			hardFail = true
			break
		}
	}
	if !hardFail {
		return results
	}
	out := make([]domain.RuleResult, len(results))
	copy(out, results)
	for i, result := range out {
		if result.Outcome != domain.OutcomePass {
			continue
		}
		out[i].Outcome = domain.OutcomeUnknown
		out[i].ReasonCode = "collection_failed"
	}
	return out
}

func failOpen(out Result, err error) (Result, error) {
	if out.JobStatus == domain.JobCreated || out.JobStatus == "" {
		if errors.Is(err, context.Canceled) {
			out.JobStatus = domain.JobCancelled
		} else {
			out.JobStatus = domain.JobFailed
		}
	}
	return out, err
}
