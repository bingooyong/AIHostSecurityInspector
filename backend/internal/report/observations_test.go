package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/evidence"
)

func TestBuildObservationsAcceptsVerifiedPartialLogFactsWithoutChangingRules(t *testing.T) {
	doc := observationDocument(t, false)
	obs, err := BuildObservations(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.EvidenceRefs) != 2 || obs.PartialEvidenceCount != 2 {
		t.Fatalf("evidence accounting: %+v", obs)
	}
	if obs.SSH.StaticRootLogin != "yes" || obs.SSH.StaticPasswordAuthentication != "yes" || obs.RiskLevel != "high" || obs.AssessmentCode != "remote_login_risk_observed" {
		t.Fatalf("ssh conclusion: %+v", obs)
	}
	if obs.Logs.EventRecordCounts["ssh_authentication:failure"] != 4 || obs.SSH.SuccessfulRootPasswordLeast != 1 {
		t.Fatalf("log observations: %+v", obs.Logs)
	}
	if obs.RuleOutcomeCounts["UNKNOWN"] != 1 || obs.RuleOutcomeCounts["PASS"] != 0 {
		t.Fatalf("rules were upgraded: %+v", obs.RuleOutcomeCounts)
	}
	body := ObservationsMarkdown(obs)
	for _, secret := range []string{"root", "10.0.0.8", "PermitRootLogin", "Accepted password"} {
		if strings.Contains(body, secret) && secret != "root" {
			t.Fatalf("raw/untrusted content leaked: %q in %s", secret, body)
		}
	}
	if strings.Contains(body, "主机安全") || strings.Contains(body, "全部安全") {
		t.Fatalf("observation claimed clean host: %s", body)
	}
}

func TestBuildObservationsExcludesCrossScopeAndTransportFailure(t *testing.T) {
	doc := observationDocument(t, true)
	obs, err := BuildObservations(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.EvidenceRefs) != 1 || obs.ExcludedEvidenceCount != 2 {
		t.Fatalf("cross-scope/transport evidence was accepted: %+v", obs)
	}
	if obs.Logs.Available || obs.Logs.RetainedRecordCount != 0 {
		t.Fatalf("failed log evidence produced facts: %+v", obs.Logs)
	}
	if obs.AssessmentCode != "remote_login_risk_observed" && obs.AssessmentCode != "limited_observations" && obs.AssessmentCode != "insufficient_evidence" {
		t.Fatalf("unexpected assessment %s", obs.AssessmentCode)
	}
}

func TestBuildObservationsRejectsInvalidDocumentIdentity(t *testing.T) {
	for _, mutate := range []func(*Document){
		func(d *Document) { d.ScanID = "bad id" },
		func(d *Document) { d.HostID = "192.0.2.1" },
	} {
		doc := observationDocument(t, false)
		mutate(&doc)
		if _, err := BuildObservations(doc); err == nil {
			t.Fatal("invalid report identity accepted")
		}
	}
}

func TestObservationsMarkdownDoesNotTrustModifiedNarrative(t *testing.T) {
	doc := observationDocument(t, false)
	obs, err := BuildObservations(doc)
	if err != nil {
		t.Fatal(err)
	}
	obs.Conclusion = "全部安全 <script>alert(1)</script>"
	obs.RecommendedActions = []string{"run rm -rf /"}
	body := ObservationsMarkdown(obs)
	if strings.Contains(body, "全部安全") || strings.Contains(body, "script") || strings.Contains(body, "rm -rf") {
		t.Fatalf("caller-controlled narrative rendered: %s", body)
	}
}

func observationDocument(t *testing.T, failed bool) Document {
	t.Helper()
	scan, host := "scan-observation-001", "linux-observation-001"
	security := map[string]any{
		"module": "security_config", "status": domain.CollectionPartial, "completeness": domain.CompletenessPartial,
		"records": []any{map[string]any{"ssh": map[string]any{"permit_root_login": "yes", "password_authentication": "yes", "global_parse_complete": true, "match_unresolved": false, "runtime_verified": false}}},
	}
	logs := map[string]any{
		"module": "log_analysis", "status": domain.CollectionPartial, "completeness": domain.CompletenessPartial,
		"records": []any{map[string]any{
			"since": "2026-12-01T00:00:00Z", "until": "2026-12-01T01:00:00Z",
			"sources":      []any{map[string]any{"source_id": "auth_log", "status": "partial", "bytes_read": 100, "lines": 10, "parse_errors": 0, "outside_window": 0, "event_count": 5}},
			"event_counts": map[string]any{"ssh_authentication:failure": 4, "ssh_authentication:success": 1},
			"events":       []any{map[string]any{"event_type": "ssh_authentication", "observed_at": "2026-12-01T00:10:00Z", "source_id": "auth_log", "outcome": "success", "root_actor": true, "authentication_method": "password", "record_fingerprint": strings.Repeat("a", 64)}},
		}},
	}
	securityEv := observationEvidence(t, scan, host, "evidence-security-observation", "security_config", security, domain.CollectionPartial, domain.CompletenessPartial, nil)
	logEv := observationEvidence(t, scan, host, "evidence-log-observation", "log_analysis", logs, domain.CollectionPartial, domain.CompletenessPartial, nil)
	if failed {
		cross := observationEvidence(t, scan, "other-host", "evidence-cross-observation", "process_inventory", map[string]any{"module": "process_inventory", "status": domain.CollectionSuccess, "completeness": domain.CompletenessComplete, "records": []any{}}, domain.CollectionSuccess, domain.CompletenessComplete, nil)
		transport := observationEvidence(t, scan, host, "evidence-transport-observation", "network_inventory", map[string]any{"module": "network_inventory", "status": domain.CollectionFailed, "completeness": domain.CompletenessUnavailable, "records": []any{}}, domain.CollectionFailed, domain.CompletenessUnavailable, []string{"ssh_transport_error"})
		return Document{ScanID: scan, HostID: host, Integrity: verifiedObservationIntegrity(), Evidence: []domain.Evidence{securityEv, cross, transport}, RuleResults: []domain.RuleResult{{RuleID: "OBS-001", RuleVersion: "1.0", ScanID: scan, HostID: host, Outcome: domain.OutcomeUnknown, EvidenceRefs: []string{}, MissingEvidence: []string{"log_analysis"}, ReasonCode: "missing_evidence"}}}
	}
	return Document{ScanID: scan, HostID: host, Integrity: verifiedObservationIntegrity(), Evidence: []domain.Evidence{securityEv, logEv}, RuleResults: []domain.RuleResult{{RuleID: "OBS-001", RuleVersion: "1.0", ScanID: scan, HostID: host, Outcome: domain.OutcomeUnknown, EvidenceRefs: []string{"evidence-security-observation"}, MissingEvidence: []string{"log_analysis"}, ReasonCode: "missing_evidence"}}}
}

func observationEvidence(t *testing.T, scan, host, id, module string, normalized map[string]any, status, completeness string, warnings []string) domain.Evidence {
	t.Helper()
	b, err := jsonBytes(normalized)
	if err != nil {
		t.Fatal(err)
	}
	norm := sha256.Sum256(b)
	raw := strings.Repeat("b", 64)
	return domain.Evidence{EvidenceID: id, HostID: host, ScanID: scan, AttemptID: "attempt-observation-001", CollectedAt: "2026-12-01T00:00:00Z", ReceivedAt: "2026-12-01T00:00:01Z", Module: module, CollectorVersion: "0.1.0", Category: "observation", RawSummary: "bounded observation fixture", RawRef: stringPtr("raw." + id), NormalizedData: normalized, SHA256: stringPtr(raw), NormalizedSHA256: stringPtr(hex.EncodeToString(norm[:])), CollectionStatus: status, IntegrityStatus: domain.IntegrityVerified, Completeness: completeness, Warnings: warningsOrEmpty(warnings)}
}

func jsonBytes(v any) ([]byte, error) { return json.Marshal(v) }
func stringPtr(v string) *string      { return &v }
func warningsOrEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
func verifiedObservationIntegrity() evidence.VerificationReport {
	return evidence.VerificationReport{OK: true, Integrity: domain.IntegrityVerified, SourceAuthenticity: "unverified", Mismatches: []string{}, Missing: []string{}, Extra: []string{}}
}
