package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/transport/ssh"
)

const localCleanupTimeout = 5 * time.Second
const maxSSHCollectorOutput = 2 << 20

type sshCapture func(context.Context, ssh.DialConfig) (ssh.CommandResult, error)

func collectOverSSHResult(ctx context.Context, cfg ssh.DialConfig, now func() time.Time, req collector.Request, run sshCapture) (collector.Result, []byte) {
	started := time.Now().UTC()
	if now != nil {
		started = now().UTC()
	}
	failed := collector.Result{ModuleID: req.ModuleID, Version: collector.Version, StartedAt: started.Format(domain.TimeLayout), EndedAt: started.Format(domain.TimeLayout), Status: domain.CollectionFailed, Completeness: domain.CompletenessUnavailable, Records: []map[string]any{}, RawRefs: []string{}, Warnings: []string{"ssh_collect_failed"}, ErrorCode: "SSH_COLLECT_FAILED"}
	args, err := ssh.BuildCollectorArgs(req.ModuleID, req.ScanID, req.AttemptID, req.HostID, req.Profile, req.PolicyVersion)
	if err != nil {
		return failed, nil
	}
	cfg.Policy.AllowedBinary = ssh.CollectorBinary
	cfg.Policy.AllowedArgs = args
	if cfg.MaxOutputBytes <= 0 || cfg.MaxOutputBytes > maxSSHCollectorOutput {
		cfg.MaxOutputBytes = maxSSHCollectorOutput
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if req.Limits.Timeout > 0 && cfg.Timeout > req.Limits.Timeout {
		cfg.Timeout = req.Limits.Timeout
	}
	capture, transportErr := run(ctx, cfg)
	cause := errors.Join(ctx.Err(), transportErr)
	if capture.OutputTruncated || errors.Is(transportErr, ssh.ErrOutput) || len(capture.Stdout) > maxSSHCollectorOutput {
		failed.Warnings = append(failed.Warnings, "ssh_collect_output_truncated")
		return markTransportFailure(failed, cause), nil
	}
	result, err := decodeSSHCollector(capture.Stdout, req)
	if err != nil {
		failed.Warnings = append(failed.Warnings, "ssh_collect_output_invalid")
		return markTransportFailure(failed, cause), nil
	}
	if cause != nil {
		result = markTransportFailure(result, cause)
	}
	// Retain the exact complete validated peer bytes, separately from the local
	// failure-demoted normalized view. Truncated/invalid bytes never reach storage.
	return result, append([]byte(nil), capture.Stdout...)
}

func markTransportFailure(result collector.Result, cause error) collector.Result {
	if cause == nil {
		return result
	}
	result.Status = statusForContext(cause)
	result.ErrorCode = "SSH_COLLECT_FAILED"
	warning := "ssh_transport_error"
	if errors.Is(cause, context.Canceled) {
		result.ErrorCode = "MODULE_CANCELLED"
		warning = "ssh_collect_cancelled"
	} else if errors.Is(cause, context.DeadlineExceeded) || errors.Is(cause, ssh.ErrTimeout) {
		result.Status = domain.CollectionTimeout
		result.ErrorCode = "MODULE_TIMEOUT"
		warning = "ssh_collect_timed_out"
	}
	result.Completeness = domain.CompletenessUnavailable
	if len(result.Records) > 0 {
		result.Completeness = domain.CompletenessPartial
	}
	if !slices.Contains(result.Warnings, warning) {
		result.Warnings = append(result.Warnings, warning)
	}
	return result
}

func decodeSSHCollector(raw []byte, req collector.Request) (collector.Result, error) {
	invalid := errors.New("collector output is invalid")
	var result collector.Result
	tokenDecoder := json.NewDecoder(bytes.NewReader(raw))
	tokenDecoder.UseNumber()
	if !uniqueJSON(tokenDecoder, 0) {
		return result, invalid
	}
	if _, err := tokenDecoder.Token(); err != io.EOF {
		return result, invalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return result, invalid
	}
	allowed := map[string]bool{"module_id": true, "version": true, "started_at": true, "ended_at": true, "status": true, "completeness": true, "records": true, "raw_evidence_refs": true, "warnings": true, "error_code": true}
	for name := range fields {
		if !allowed[name] {
			return result, invalid
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return result, invalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return result, invalid
	}
	start, err := domain.ParseUTC(result.StartedAt)
	if err != nil {
		return result, invalid
	}
	end, err := domain.ParseUTC(result.EndedAt)
	if err != nil || end.Before(start) {
		return result, invalid
	}
	if result.ModuleID != req.ModuleID || result.Version != collector.Version || !domain.ValidCollectionStatus(result.Status) || !domain.ValidCompleteness(result.Completeness) {
		return result, invalid
	}
	if result.Records == nil || result.RawRefs == nil || result.Warnings == nil || len(result.RawRefs) != 0 || len(result.Records) > req.Limits.MaxRecords || len(result.Warnings) > 196 {
		return result, invalid
	}
	if result.Status == domain.CollectionSuccess && result.Completeness != domain.CompletenessComplete || result.Status != domain.CollectionSuccess && result.Completeness == domain.CompletenessComplete {
		return result, invalid
	}
	_, hasErrorCode := fields["error_code"]
	if hasErrorCode && !domain.ValidEntityID(result.ErrorCode) || result.Status == domain.CollectionSuccess && result.ErrorCode != "" {
		return result, invalid
	}
	for _, record := range result.Records {
		if record == nil {
			return result, invalid
		}
	}
	for _, warning := range result.Warnings {
		if warning == "" || len(warning) > 4000 || strings.TrimSpace(warning) != warning || strings.ContainsFunc(warning, unicode.IsControl) {
			return result, invalid
		}
	}
	return result, nil
}

// uniqueJSON checks duplicate object keys at every bounded nesting level before
// struct decoding can silently choose a later value. Null record fields remain
// data; required top-level collections are checked after decoding.
func uniqueJSON(decoder *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return true
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return false
			}
			seen[name] = true
			if !uniqueJSON(decoder, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case '[':
		for decoder.More() {
			if !uniqueJSON(decoder, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	}
	return false
}

// Each module is persisted exactly once with a fresh bounded local cleanup
// context, so a parent cancellation cannot interrupt a Put then trigger a retry
// against orphan objects or immutable IDs. This does not make disk IO preemptible.
func persistLocalModule(ctx context.Context, store *evidence.Store, req Request, result collector.Result, raw []byte) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), localCleanupTimeout)
	defer cancel()
	if ctx.Err() != nil {
		result = markTransportFailure(result, ctx.Err())
	}
	return persistLocalModuleWithContext(cleanup, store, req, result, raw)
}

func persistLocalModuleWithContext(cleanup context.Context, store *evidence.Store, req Request, result collector.Result, raw []byte) error {
	if req.SSH == nil {
		return putResult(cleanup, store, req, result)
	}
	normalized := map[string]any{"module": result.ModuleID, "status": result.Status, "completeness": result.Completeness, "records": result.Records, "warnings": result.Warnings}
	if len(result.Records) == 1 {
		for key, value := range result.Records[0] {
			if _, exists := normalized[key]; !exists {
				normalized[key] = value
			}
		}
	}
	summary := result.ModuleID + " untrusted SSH peer bytes; source authenticity unverified"
	warnings := append([]string{}, result.Warnings...)
	warnings = append(warnings, "ssh_source_authenticity_unverified")
	if raw == nil {
		summary = result.ModuleID + " local failure metadata; no peer raw bytes preserved"
		warnings = append(warnings, "ssh_peer_raw_not_preserved")
	}
	_, err := store.Put(cleanup, evidence.Input{
		EvidenceID: "evidence-" + strings.ReplaceAll(result.ModuleID, "_", "-"), HostID: req.HostID, ScanID: req.ScanID, AttemptID: req.AttemptID,
		CollectedAt: req.Now().UTC(), Module: result.ModuleID, CollectorVersion: collector.Version, Category: categoryFor(result.ModuleID), RawSummary: summary,
		CollectionStatus: result.Status, Completeness: result.Completeness, Warnings: warnings, Raw: raw, Normalized: normalized,
	})
	return err
}

func finalizeCancelled(ctx context.Context, store *evidence.Store, req Request, out Result, pending []collector.Result) (Result, error) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), localCleanupTimeout)
	defer cancel()
	return finishCancelled(ctx, cleanup, store, req, out, pending)
}

func finishCancelled(ctx, cleanup context.Context, store *evidence.Store, req Request, out Result, pending []collector.Result) (Result, error) {
	cause := ctx.Err()
	out.JobStatus = domain.JobFailed
	if errors.Is(cause, context.Canceled) {
		out.JobStatus = domain.JobCancelled
	}
	for _, result := range pending {
		if err := persistLocalModuleWithContext(cleanup, store, req, result, nil); err != nil {
			return out, errors.Join(cause, err)
		}
	}
	if _, err := store.BuildManifest(cleanup, req.ScanID, policy.PolicyVersion); err != nil {
		return out, errors.Join(cause, err)
	}
	verification, err := store.Verify(cleanup, req.ScanID)
	if err != nil {
		return out, errors.Join(cause, err)
	}
	out.Integrity = verification
	items, err := store.List(cleanup, req.ScanID)
	if err != nil {
		return out, errors.Join(cause, err)
	}
	out.Evidence = items
	return out, cause
}
