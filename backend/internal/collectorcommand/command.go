// Package collectorcommand provides the restricted standalone Collector entrypoint.
// It deliberately depends only on collection and domain contracts, never on the
// controller CLI, transports, storage, authorization services or model providers.
package collectorcommand

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector/linux"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

const (
	maxCommandBytes      = 2048
	maxOutputBytes       = 2 << 20
	maxWireWarnings      = 196
	wireProvenance       = "source_path_hints_not_exported_source_file_bytes_not_preserved"
	defaultPolicyVersion = "1.0"
	usage                = "Usage: hostsec-collector collect --module ID --scan-id ID --attempt-id ID --host-id ID --profile quick|standard [--policy-version VERSION] [--json]\n"
)

type dispatcher func(context.Context, collector.Request) collector.Result

// Run accepts only the standalone command surface. Collection reads the local
// Linux host; the caller must provision this binary as a trusted fixed endpoint.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, stdout, stderr, runtime.GOOS, runtime.GOARCH, collect)
}

// RunSSH accepts the exact fixed command produced by the SSH transport. A forced
// command never falls back to controller commands or direct invocation arguments.
func RunSSH(ctx context.Context, original string, stdout, stderr io.Writer) int {
	args, err := parseSSH(original)
	if err != nil {
		return fail(stderr, "INVALID_ARGUMENT", "remote collector command is rejected", 2)
	}
	return Run(ctx, args, stdout, stderr)
}

func collect(ctx context.Context, req collector.Request) collector.Result {
	return linux.CollectModule(ctx, "/", true, time.Now, req)
}

func parseSSH(original string) ([]string, error) {
	if len(original) == 0 || len(original) > maxCommandBytes {
		return nil, errors.New("invalid command size")
	}
	// Split only on single ASCII spaces. Reject shell quoting, control characters,
	// extra whitespace and tokens rather than trying to interpret shell syntax.
	tokens := strings.Split(original, " ")
	if len(tokens) < 3 || tokens[0] != "hostsec-collector" || tokens[1] != "collect" {
		return nil, errors.New("invalid command prefix")
	}
	if _, err := parse(tokens[1:]); err != nil {
		return nil, err
	}
	return tokens[1:], nil
}

func parse(args []string) (collector.Request, error) {
	req := collector.Request{PolicyVersion: defaultPolicyVersion, Limits: collector.Limits{Timeout: 30 * time.Second, MaxRecords: 4096, MaxBytes: 1 << 20}}
	invalid := errors.New("invalid collection arguments")
	if len(args) < 1 || len(args) > 14 || args[0] != "collect" {
		return req, invalid
	}
	size := 0
	for _, arg := range args {
		size += len(arg) + 1
		if arg == "" || len(arg) > 128 || size > maxCommandBytes {
			return req, invalid
		}
		for _, r := range arg {
			allowed := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '+'
			if !allowed {
				return req, invalid
			}
		}
	}
	seen := make(map[string]bool)
	for i := 1; i < len(args); i++ {
		flag := args[i]
		if seen[flag] {
			return req, invalid
		}
		seen[flag] = true
		if flag == "--json" {
			continue
		}
		if i+1 >= len(args) {
			return req, invalid
		}
		i++
		switch flag {
		case "--module":
			req.ModuleID = args[i]
		case "--scan-id":
			req.ScanID = args[i]
		case "--attempt-id":
			req.AttemptID = args[i]
		case "--host-id":
			req.HostID = args[i]
		case "--profile":
			req.Profile = args[i]
		case "--policy-version":
			req.PolicyVersion = args[i]
		default:
			return req, invalid
		}
	}
	if err := req.Validate(); err != nil || !moduleAllowed(req.ModuleID, req.Profile) {
		return req, invalid
	}
	return req, nil
}

func moduleAllowed(module, profile string) bool {
	if profile != domain.ProfileQuick && profile != domain.ProfileStandard {
		return false
	}
	switch module {
	case linux.ModuleHostIdentity, linux.ModuleProcessInventory, linux.ModuleNetworkInventory, linux.ModuleAccountInventory, linux.ModuleServiceInventory, linux.ModulePersistenceInventory, linux.ModuleSecurityConfig:
		return true
	case linux.ModulePackageInventory, linux.ModuleTargetedFileScan, linux.ModuleLogAnalysis:
		return profile == domain.ProfileStandard
	}
	return false
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, goos, goarch string, dispatch dispatcher) int {
	if ctx.Err() != nil {
		return fail(stderr, "CANCELLED", "collection cancelled", 1)
	}
	if len(args) == 1 {
		switch args[0] {
		case "help", "--help", "-h":
			if _, err := io.WriteString(stdout, usage); err != nil {
				return fail(stderr, "OUTPUT_FAILED", "cannot write command result", 1)
			}
			return 0
		case "version":
			if err := json.NewEncoder(stdout).Encode(map[string]string{"collector_version": collector.Version}); err != nil {
				return fail(stderr, "OUTPUT_FAILED", "cannot write command result", 1)
			}
			return 0
		}
	}
	req, err := parse(args)
	if err != nil {
		return fail(stderr, "INVALID_ARGUMENT", "collection arguments are rejected", 2)
	}
	if goos != "linux" || goarch != "amd64" && goarch != "arm64" {
		return fail(stderr, "UNSUPPORTED_PLATFORM", "collector requires Linux amd64 or arm64", 1)
	}
	ctx, cancel := context.WithTimeout(ctx, req.Limits.Timeout)
	defer cancel()
	result := dispatch(ctx, req)
	if ctx.Err() != nil {
		result.Status = domain.CollectionCancelled
		result.ErrorCode = "CANCELLED"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.Status = domain.CollectionTimeout
			result.ErrorCode = "TIMEOUT"
		}
		result.Completeness = domain.CompletenessPartial
	}
	if result.ModuleID != req.ModuleID || !domain.ValidCollectionStatus(result.Status) || !domain.ValidCompleteness(result.Completeness) || len(result.Records) > req.Limits.MaxRecords {
		return fail(stderr, "INVALID_RESULT", "collector result is invalid", 1)
	}
	payload, err := EncodeWireResult(result)
	if err != nil {
		return fail(stderr, "OUTPUT_FAILED", "cannot encode bounded collection result", 1)
	}
	if _, err := io.Copy(stdout, bytes.NewReader(payload)); err != nil {
		return fail(stderr, "OUTPUT_FAILED", "cannot write command result", 1)
	}
	if ctx.Err() != nil {
		return fail(stderr, result.ErrorCode, "collection cancelled or timed out; inspect result status", 1)
	}
	// A zero exit means the typed transport response was delivered, not that the
	// collection or a security check passed. Preserve partial/failed statuses so
	// SSH consumers can retain their evidence rather than discard stdout.
	return 0
}

// EncodeWireResult encodes the standalone Collector response, not source-file
// evidence. Module RawRefs are local source-path hints; controller Evidence IDs
// do not exist yet and must not be claimed by a remote producer. The controller
// retains this complete structured JSON as its captured raw transport object.
// The module result and its backing slices are left unchanged.
func EncodeWireResult(result collector.Result) ([]byte, error) {
	result.RawRefs = []string{}
	result.Warnings = append([]string{}, result.Warnings...)
	found := false
	for _, warning := range result.Warnings {
		if warning == wireProvenance {
			found = true
			break
		}
	}
	if !found {
		result.Warnings = append(result.Warnings, wireProvenance)
	}
	// Reserve four slots for controller-observed transport/provenance warnings.
	// Reject excessive warning output rather than silently truncate coverage.
	if len(result.Warnings) > maxWireWarnings {
		return nil, errors.New("collection warning output exceeds limit")
	}
	var payload boundedBuffer
	if err := json.NewEncoder(&payload).Encode(result); err != nil {
		return nil, err
	}
	return payload.Bytes(), nil
}

type boundedBuffer struct{ bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxOutputBytes-b.Len() {
		return 0, errors.New("collection output exceeds limit")
	}
	return b.Buffer.Write(p)
}

func fail(stderr io.Writer, code, message string, exit int) int {
	_ = json.NewEncoder(stderr).Encode(struct {
		Level   string `json:"level"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}{"error", code, message})
	return exit
}
