package asset

import (
	"context"
	"testing"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

func TestHostRecordFromAssetMarksOSUnknown(t *testing.T) {
	inv, err := Load(context.Background(), "../../../examples/hosts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Hosts) == 0 {
		t.Fatal("expected fixture hosts")
	}
	record := HostRecordFromAsset(inv.Hosts[0])
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	if record.OSDistribution != domain.OSUnknown || record.OSVersion != domain.OSUnknown {
		t.Fatal("v1 assets must not pretend OS was collected")
	}
	if record.HostKeyPolicy != "strict" {
		t.Fatal("host key policy changed")
	}
}

func TestHostRecordMappingOwnsSlices(t *testing.T) {
	empty := HostRecordFromAsset(Host{})
	if empty.Addresses == nil || empty.AllowedProfiles == nil || empty.Labels == nil {
		t.Fatal("empty collections must keep their canonical nonnil representation")
	}
	host := Host{Addresses: []string{"192.0.2.1"}, AllowedProfiles: []string{"quick"}, Labels: []string{"lab"}}
	record := HostRecordFromAsset(host)
	host.Addresses[0], host.AllowedProfiles[0], host.Labels[0] = "changed", "deep", "changed"
	if record.Addresses[0] != "192.0.2.1" || record.AllowedProfiles[0] != "quick" || record.Labels[0] != "lab" {
		t.Fatal("asset mutation changed the domain record")
	}
}
