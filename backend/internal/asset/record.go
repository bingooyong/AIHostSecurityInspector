package asset

import "github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"

// HostRecordFromAsset converts the input DTO at the asset boundary so the pure
// domain model and privileged collectors do not depend on a configuration parser.
func HostRecordFromAsset(h Host) domain.HostRecord {
	authorized := IsAuthorized(h)
	return domain.HostRecord{
		HostID:          h.ID,
		Hostname:        h.Hostname,
		Addresses:       append([]string{}, h.Addresses...),
		Platform:        h.Platform,
		Architecture:    h.Architecture,
		OSDistribution:  domain.OSUnknown,
		OSVersion:       domain.OSUnknown,
		Zone:            h.Zone,
		Environment:     h.Environment,
		BusinessSystem:  h.BusinessSystem,
		Owner:           h.Owner,
		Criticality:     h.Criticality,
		Authorized:      authorized,
		AllowedProfiles: append([]string{}, h.AllowedProfiles...),
		Labels:          append([]string{}, h.Labels...),
		Transport:       h.Connection.Transport,
		AuthRef:         h.Connection.AuthRef,
		KnownHostsRef:   h.Connection.KnownHostsRef,
		HostKeyPolicy:   h.Connection.HostKeyPolicy,
	}
}
