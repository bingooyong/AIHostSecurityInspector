package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector/linux"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collectorcommand"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/policy"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/transport/ssh"
)

func TestQuickCollectorWireResultsReachControllerEvidence(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "collector", "linux", "testdata", "host"))
	if err != nil {
		t.Fatal(err)
	}
	profile, err := policy.Get(domain.ProfileQuick)
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.Modules) != 7 {
		t.Fatal("test must exercise every actual quick Collector")
	}
	now := func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	for _, module := range profile.Modules {
		t.Run(module, func(t *testing.T) {
			ctx := context.Background()
			request := collector.Request{
				ScanID: "scan-wire-fixture", AttemptID: "attempt-wire-fixture", HostID: "linux-wire-fixture",
				ModuleID: module, Profile: domain.ProfileQuick, PolicyVersion: policy.PolicyVersion,
				Limits: collector.Limits{Timeout: 5 * time.Second, MaxRecords: 4096, MaxBytes: 1 << 20},
			}
			// Read only the harmless rooted fixture. These are actual module records,
			// including their source path hints, rather than hand-written SSH JSON.
			original := linux.CollectModule(ctx, root, false, now, request)
			if len(original.RawRefs) == 0 || len(original.Records) == 0 {
				t.Fatalf("fixture did not exercise real source references: module=%s records=%d refs=%d", module, len(original.Records), len(original.RawRefs))
			}
			wire, err := collectorcommand.EncodeWireResult(original)
			if err != nil {
				t.Fatal(err)
			}
			received, raw := collectOverSSHResult(ctx, ssh.DialConfig{}, now, request, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
				code := 0
				return ssh.CommandResult{Stdout: wire, ExitCode: &code}, nil
			})
			if !bytes.Equal(raw, wire) || received.ModuleID != original.ModuleID || received.Version != original.Version || received.Status != original.Status || received.Completeness != original.Completeness || !reflect.DeepEqual(received.Records, original.Records) {
				t.Fatalf("actual %s Collector output rejected or changed: received=%s original=%s captured=%d", module, received.Status, original.Status, len(raw))
			}
			if received.RawRefs == nil || len(received.RawRefs) != 0 || !slices.Contains(received.Warnings, "source_path_hints_not_exported_source_file_bytes_not_preserved") {
				t.Fatal("wire result omitted required source-file coverage limitation")
			}
			forged := received
			forged.RawRefs = []string{"evidence-controller-owned"}
			forgedWire, err := json.Marshal(forged)
			if err != nil {
				t.Fatal(err)
			}
			rejected, rejectedRaw := collectOverSSHResult(ctx, ssh.DialConfig{}, now, request, func(context.Context, ssh.DialConfig) (ssh.CommandResult, error) {
				return ssh.CommandResult{Stdout: forgedWire}, nil
			})
			if rejected.Status != domain.CollectionFailed || rejectedRaw != nil || len(rejected.Records) != 0 {
				t.Fatal("peer was allowed to claim a controller-owned evidence ID")
			}
			dir := t.TempDir()
			store, err := evidence.Open(ctx, dir, now)
			if err != nil {
				t.Fatal(err)
			}
			req := Request{SSH: &ssh.DialConfig{}, OutDir: dir, ScanID: request.ScanID, AttemptID: request.AttemptID, HostID: request.HostID, Now: now}
			if err := persistLocalModule(ctx, store, req, received, raw); err != nil {
				_ = store.Close()
				t.Fatal(err)
			}
			if _, err := store.BuildManifest(ctx, request.ScanID, policy.PolicyVersion); err != nil {
				_ = store.Close()
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = evidence.Open(ctx, dir, now)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			verified, err := store.Verify(ctx, request.ScanID)
			if err != nil || !verified.OK || verified.SourceAuthenticity != "unverified" {
				t.Fatalf("captured structured result could not be verified: %+v %v", verified, err)
			}
			items, err := store.List(ctx, request.ScanID)
			if err != nil || len(items) != 1 {
				t.Fatalf("stored items=%d err=%v", len(items), err)
			}
			metadata, err := store.GetMetadata(ctx, items[0].EvidenceID)
			if err != nil || metadata.CollectionStatus != original.Status || metadata.Completeness != original.Completeness {
				t.Fatalf("stored module state changed: %+v %v", metadata, err)
			}
			object, err := store.OpenRaw(ctx, metadata.EvidenceID)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = object.Close() }()
			stored, err := io.ReadAll(object)
			if err != nil || !bytes.Equal(stored, wire) {
				t.Fatalf("structured capture bytes changed: %v", err)
			}
			digest := sha256.Sum256(wire)
			if metadata.SHA256 == nil || *metadata.SHA256 != hex.EncodeToString(digest[:]) {
				t.Fatal("raw object must hash the received structured JSON, not source files")
			}
		})
	}
}
