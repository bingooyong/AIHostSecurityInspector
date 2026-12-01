package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

// Observations is supplemental deterministic interpretation. It is deliberately
// separate from RuleResult and Finding: partial evidence can support an observed
// signal, but cannot support a negative security assertion or upgrade a rule.
type Observations struct {
	SchemaVersion         string            `json:"schema_version"`
	ScanID                string            `json:"scan_id"`
	HostID                string            `json:"host_id"`
	AssessmentCode        string            `json:"assessment_code"`
	RiskLevel             string            `json:"risk_level"`
	Conclusion            string            `json:"conclusion"`
	RequiresHumanReview   bool              `json:"requires_human_review"`
	EvidenceRefs          []string          `json:"evidence_refs"`
	PartialEvidenceCount  int               `json:"partial_evidence_count"`
	ExcludedEvidenceCount int               `json:"excluded_evidence_count"`
	RuleOutcomeCounts     map[string]int    `json:"rule_outcome_counts"`
	ValidatedFindingCount int               `json:"validated_finding_count"`
	SSH                   SSHObservations   `json:"ssh"`
	Logs                  LogObservations   `json:"logs"`
	InventoryCounts       map[string]int    `json:"inventory_counts"`
	ToolCoverage          map[string]string `json:"tool_coverage"`
	VulnerabilityStatus   string            `json:"vulnerability_status"`
	RecommendedActions    []string          `json:"recommended_actions"`
	Limitations           []string          `json:"limitations"`
}

type SSHObservations struct {
	Available                    bool   `json:"available"`
	StaticRootLogin              string `json:"static_root_login"`
	StaticPasswordAuthentication string `json:"static_password_authentication"`
	StaticRootLoginAllowed       bool   `json:"static_root_login_allowed"`
	StaticPasswordAuthAllowed    bool   `json:"static_password_auth_allowed"`
	GlobalParseComplete          bool   `json:"global_parse_complete"`
	MatchUnresolved              bool   `json:"match_unresolved"`
	RuntimeVerified              bool   `json:"runtime_verified"`
	SuccessfulRootRecordsAtLeast int    `json:"successful_root_records_at_least"`
	SuccessfulPasswordAtLeast    int    `json:"successful_password_records_at_least"`
	SuccessfulRootPasswordLeast  int    `json:"successful_root_password_records_at_least"`
}

type LogObservations struct {
	Available                   bool                `json:"available"`
	Since                       string              `json:"since"`
	Until                       string              `json:"until"`
	WindowCompleteness          string              `json:"window_completeness"`
	Sources                     []LogSourceCoverage `json:"sources"`
	EventRecordCounts           map[string]int      `json:"event_record_counts"`
	RetainedRecordCount         int                 `json:"retained_record_count"`
	RetainedCountsAreLowerBound bool                `json:"retained_counts_are_lower_bound"`
}

type LogSourceCoverage struct {
	SourceID      string `json:"source_id"`
	Status        string `json:"status"`
	BytesRead     int    `json:"bytes_read"`
	Lines         int    `json:"lines"`
	ParseErrors   int    `json:"parse_errors"`
	OutsideWindow int    `json:"outside_window"`
	EventCount    int    `json:"event_count"`
	TailLimited   bool   `json:"tail_limited"`
	Changed       bool   `json:"changed_during_read"`
}

type observationPayload struct {
	Module       string            `json:"module"`
	Status       string            `json:"status"`
	Completeness string            `json:"completeness"`
	Records      []json.RawMessage `json:"records"`
}

// BuildObservations requires the caller's manifest verification and verifies the
// in-memory normalized digest again. It cannot re-read raw objects or establish
// host truth. Failed, cross-scope, duplicate and transport-failed evidence is
// excluded rather than reinterpreted as a successful collection.
func BuildObservations(doc Document) (Observations, error) {
	out := newObservations(doc)
	if !domain.ValidEntityID(doc.ScanID) || !domain.ValidHostID(doc.HostID) {
		return out, errors.New("observation report identity is invalid")
	}
	counts := map[string]int{}
	modules := map[string]int{}
	for _, ev := range doc.Evidence {
		counts[ev.EvidenceID]++
		modules[ev.Module]++
	}
	usable := map[string]domain.Evidence{}
	for _, ev := range doc.Evidence {
		payload, ok := observedEvidence(doc, ev)
		if !ok || counts[ev.EvidenceID] != 1 || modules[ev.Module] != 1 {
			out.ExcludedEvidenceCount++
			continue
		}
		usable[ev.EvidenceID] = ev
		out.EvidenceRefs = append(out.EvidenceRefs, ev.EvidenceID)
		if ev.CollectionStatus == domain.CollectionPartial {
			out.PartialEvidenceCount++
		}
		switch ev.Module {
		case "security_config":
			out.readSSH(payload)
		case "log_analysis":
			out.readLogs(payload)
		case "process_inventory":
			out.InventoryCounts["observed_process_records"] = len(payload.Records)
		case "network_inventory":
			out.InventoryCounts["observed_network_records"] = len(payload.Records)
		case "account_inventory", "service_inventory", "persistence_inventory", "package_inventory", "targeted_file_scan":
			out.InventoryCounts[ev.Module+"_records"] = len(payload.Records)
		}
	}
	sort.Strings(out.EvidenceRefs)
	for _, result := range doc.RuleResults {
		if result.ScanID == doc.ScanID && result.HostID == doc.HostID && result.Validate() == nil && validObservationRefs(result.EvidenceRefs, usable) && validRuleObservationEvidence(result, usable) {
			out.RuleOutcomeCounts[result.Outcome]++
		}
	}
	for _, finding := range doc.Findings {
		if finding.ScanID == doc.ScanID && finding.HostID == doc.HostID && domain.ValidateFinding(finding, usable) == nil {
			out.ValidatedFindingCount++
		}
	}
	out.assess()
	return out, nil
}

func newObservations(doc Document) Observations {
	return Observations{
		SchemaVersion: "inspection-observations-v1", ScanID: doc.ScanID, HostID: doc.HostID,
		AssessmentCode: "insufficient_evidence", RiskLevel: "unknown", RequiresHumanReview: true,
		EvidenceRefs: []string{}, RuleOutcomeCounts: map[string]int{"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 0},
		Logs:            LogObservations{WindowCompleteness: "not_proven", Sources: []LogSourceCoverage{}, EventRecordCounts: map[string]int{}, RetainedCountsAreLowerBound: true},
		InventoryCounts: map[string]int{}, ToolCoverage: map[string]string{"osquery": "not_reported", "lynis": "not_reported", "openscap": "not_reported", "clamav": "not_reported", "yara": "not_reported", "rootkit_independent_view": "not_reported"},
		VulnerabilityStatus: "UNKNOWN", RecommendedActions: []string{},
		SSH: SSHObservations{StaticRootLogin: "unknown", StaticPasswordAuthentication: "unknown"},
		Limitations: []string{
			"本摘要只解释已校验内容中的观察，不修改规则结果或原始严重度。",
			"部分采集只能支持已观察到的信号，不能证明未出现其他异常。",
			"SHA-256与清单校验不证明主机输出真实；本函数不重新读取原始对象。",
			"日志计数是读取到的记录数，跨日志源可能重复；保留事件的身份与认证方式计数为下限。",
			"日志原文、程序参数和未知文本不进入本摘要；日志缺失不等于没有事件。",
			"本摘要未验证云侧防火墙、公网可达性、独立Rootkit视图或恶意软件排除。",
		},
	}
}

func observedEvidence(doc Document, ev domain.Evidence) (observationPayload, bool) {
	var payload observationPayload
	if !doc.Integrity.OK || doc.Integrity.Integrity != domain.IntegrityVerified || ev.Validate() != nil || ev.ScanID != doc.ScanID || ev.HostID != doc.HostID || !allowedObservationModule(ev.Module) || ev.IntegrityStatus != domain.IntegrityVerified || ev.RawRef == nil || *ev.RawRef != "raw."+ev.EvidenceID || ev.SHA256 == nil || ev.NormalizedSHA256 == nil {
		return payload, false
	}
	if ev.CollectionStatus != domain.CollectionSuccess && ev.CollectionStatus != domain.CollectionPartial || ev.Completeness == domain.CompletenessUnavailable {
		return payload, false
	}
	for _, warning := range ev.Warnings {
		switch warning {
		case "ssh_transport_error", "ssh_collect_cancelled", "ssh_collect_timed_out", "ssh_collect_output_truncated", "ssh_collect_output_invalid", "ssh_peer_raw_not_preserved":
			return payload, false
		}
	}
	b, err := json.Marshal(ev.NormalizedData)
	if err != nil || len(b) > 2<<20 {
		return payload, false
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != *ev.NormalizedSHA256 || json.Unmarshal(b, &payload) != nil || payload.Module != ev.Module || payload.Status != ev.CollectionStatus || payload.Completeness != ev.Completeness || payload.Records == nil || len(payload.Records) > 4096 {
		return observationPayload{}, false
	}
	return payload, true
}

func validObservationRefs(refs []string, index map[string]domain.Evidence) bool {
	for _, ref := range refs {
		if _, ok := index[ref]; !ok {
			return false
		}
	}
	return true
}

func validRuleObservationEvidence(result domain.RuleResult, index map[string]domain.Evidence) bool {
	if result.Outcome != domain.OutcomePass && result.Outcome != domain.OutcomeFail {
		return true
	}
	for _, ref := range result.EvidenceRefs {
		if !index[ref].SupportsDetection() {
			return false
		}
	}
	return true
}

func allowedObservationModule(module string) bool {
	switch module {
	case "host_identity", "security_config", "log_analysis", "process_inventory", "network_inventory", "account_inventory", "service_inventory", "persistence_inventory", "package_inventory", "targeted_file_scan":
		return true
	}
	return false
}

func (out *Observations) readSSH(payload observationPayload) {
	if len(payload.Records) != 1 {
		return
	}
	var rec struct {
		SSH struct {
			Root     string `json:"permit_root_login"`
			Password string `json:"password_authentication"`
			Global   bool   `json:"global_parse_complete"`
			Match    bool   `json:"match_unresolved"`
			Runtime  bool   `json:"runtime_verified"`
		} `json:"ssh"`
	}
	if json.Unmarshal(payload.Records[0], &rec) != nil {
		return
	}
	out.SSH.Available = true
	out.SSH.StaticRootLogin = allowedSSHValue(rec.SSH.Root, true)
	out.SSH.StaticPasswordAuthentication = allowedSSHValue(rec.SSH.Password, false)
	out.SSH.StaticRootLoginAllowed = rec.SSH.Root == "yes"
	out.SSH.StaticPasswordAuthAllowed = rec.SSH.Password == "yes"
	out.SSH.GlobalParseComplete = rec.SSH.Global
	out.SSH.MatchUnresolved = rec.SSH.Match
	out.SSH.RuntimeVerified = rec.SSH.Runtime
}

func allowedSSHValue(value string, root bool) string {
	if value == "yes" || value == "no" {
		return value
	}
	if root && (value == "prohibit-password" || value == "without-password" || value == "forced-commands-only") {
		return value
	}
	return "unknown"
}

func (out *Observations) readLogs(payload observationPayload) {
	if len(payload.Records) != 1 {
		return
	}
	var rec struct {
		Since   string              `json:"since"`
		Until   string              `json:"until"`
		Sources []LogSourceCoverage `json:"sources"`
		Counts  map[string]int      `json:"event_counts"`
		Events  []struct {
			Type        string `json:"event_type"`
			At          string `json:"observed_at"`
			Source      string `json:"source_id"`
			Outcome     string `json:"outcome"`
			Root        bool   `json:"root_actor"`
			Method      string `json:"authentication_method"`
			Fingerprint string `json:"record_fingerprint"`
		} `json:"events"`
	}
	if json.Unmarshal(payload.Records[0], &rec) != nil || len(rec.Sources) > 32 || len(rec.Events) > 4096 {
		return
	}
	since, e1 := domain.ParseUTC(rec.Since)
	until, e2 := domain.ParseUTC(rec.Until)
	if e1 != nil || e2 != nil || !until.After(since) || until.Sub(since) > 31*24*time.Hour {
		return
	}
	out.Logs.Available = true
	out.Logs.Since, out.Logs.Until = since.Format(domain.TimeLayout), until.Format(domain.TimeLayout)
	readableSources := map[string]bool{}
	sourceEventTotal := 0
	for _, source := range rec.Sources {
		if allowedLogSource(source.SourceID) && allowedSourceStatus(source.Status) && nonnegativeCounts(source.BytesRead, source.Lines, source.ParseErrors, source.OutsideWindow, source.EventCount) {
			out.Logs.Sources = append(out.Logs.Sources, source)
			if source.Status == "success" || source.Status == "partial" {
				readableSources[source.SourceID] = true
				sourceEventTotal += source.EventCount
			}
		}
	}
	countTotal := 0
	countsValid := true
	for key, count := range rec.Counts {
		kind, outcome, ok := strings.Cut(key, ":")
		if ok && allowedEvent(kind) && allowedOutcome(outcome) && count >= 0 && count <= 12000 {
			countTotal += count
		} else {
			countsValid = false
		}
	}
	// Per-source counters and the aggregate map can differ when one source is
	// capped or when a platform adapter reports a diagnostic-only row. Preserve
	// validated aggregate counts as observations; lower-bound semantics and the
	// source states remain visible to the reader.
	if countsValid && countTotal >= sourceEventTotal {
		for key, count := range rec.Counts {
			out.Logs.EventRecordCounts[key] = count
		}
	}
	for _, event := range rec.Events {
		at, err := domain.ParseUTC(event.At)
		if err != nil || at.Before(since) || at.After(until) || !allowedEvent(event.Type) || !readableSources[event.Source] || !allowedOutcome(event.Outcome) || !domain.ValidSHA256(event.Fingerprint) {
			continue
		}
		out.Logs.RetainedRecordCount++
		if event.Type == "ssh_authentication" && event.Outcome == "success" {
			if event.Root {
				out.SSH.SuccessfulRootRecordsAtLeast++
			}
			if event.Method == "password" {
				out.SSH.SuccessfulPasswordAtLeast++
				if event.Root {
					out.SSH.SuccessfulRootPasswordLeast++
				}
			}
		}
	}
}

func allowedLogSource(source string) bool {
	switch source {
	case "journald", "auth_log", "syslog", "auditd", "kernel_log", "package_manager_log":
		return true
	}
	return false
}

func allowedSourceStatus(status string) bool {
	switch status {
	case "success", "partial", "not_available", "permission_denied", "rejected_file", "read_failed", "budget_exhausted", "unsupported_binary_format", "binary_present_unsupported", "unsupported_binary_journal", "not_present":
		return true
	}
	return false
}

func allowedEvent(kind string) bool {
	switch kind {
	case "ssh_authentication", "privilege_use", "account_or_key_change", "audit_authentication", "audit_control_change", "firewall_event", "service_state", "kernel_security", "log_integrity_signal", "clock_change", "package_change":
		return true
	}
	return false
}

func allowedOutcome(outcome string) bool {
	return outcome == "success" || outcome == "failure" || outcome == "observed"
}

func nonnegativeCounts(values ...int) bool {
	for _, value := range values {
		if value < 0 || value > 1<<30 {
			return false
		}
	}
	return true
}

func (out *Observations) assess() {
	out.RecommendedActions = []string{}
	out.AssessmentCode = "limited_observations"
	out.RiskLevel = "unknown"
	out.Conclusion = "本次获得了有限的可核对观察，现有证据不足以排除入侵。"
	if len(out.EvidenceRefs) == 0 {
		out.AssessmentCode = "insufficient_evidence"
		out.Conclusion = "缺少可用的完整性校验证据，不能形成主机安全结论。"
	} else if out.SSH.StaticRootLoginAllowed && out.SSH.StaticPasswordAuthAllowed || out.SSH.SuccessfulRootPasswordLeast > 0 {
		out.AssessmentCode = "remote_login_risk_observed"
		out.RiskLevel = "high"
		out.Conclusion = "发现需要优先收紧的远程登录风险；当前证据不能证明主机已经失陷。"
		out.RecommendedActions = append(out.RecommendedActions, "优先核对root与密码登录的实际生效策略、授权登录来源和入口访问控制；本报告不自动修改配置。")
	} else if out.Logs.EventRecordCounts["ssh_authentication:failure"] >= 20 || out.Logs.EventRecordCounts["audit_control_change:observed"] > 0 || out.Logs.EventRecordCounts["log_integrity_signal:observed"] > 0 {
		out.AssessmentCode = "investigation_signals_observed"
		out.RiskLevel = "medium"
		out.Conclusion = "日志中出现需要调查的认证或审计完整性线索，尚不能确定其是否属于未授权行为。"
	}
	if out.SSH.SuccessfulRootRecordsAtLeast > 0 {
		out.RecommendedActions = append(out.RecommendedActions, "核对日志中的root成功认证是否属于已授权运维；成功记录本身不等于入侵。")
	}
	if !out.Logs.Available {
		out.RecommendedActions = append(out.RecommendedActions, "补齐认证、提权与审计日志的可读来源和时间窗，完成日志内容审计。")
	}
	out.RecommendedActions = append(out.RecommendedActions, "保全证据并继续核对未覆盖范围，未经授权不删除文件、杀进程或自动整改。")
}

// ObservationsMarkdown uses only fixed text, validated UTC times and counters.
// It never renders peer lines, argv, paths, user names, URLs, or warning text.
func ObservationsMarkdown(out Observations) string {
	// Reconstruct all narrative fields instead of trusting a caller-modified
	// supplemental report's strings.
	out.assess()
	var b strings.Builder
	b.WriteString(out.Conclusion)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "有效观察证据 %d 项，其中部分采集 %d 项；排除不合格证据 %d 项。规则结果：PASS %d、FAIL %d、UNKNOWN %d、不适用 %d；有效规则发现 %d 项。\n", len(out.EvidenceRefs), out.PartialEvidenceCount, out.ExcludedEvidenceCount, out.RuleOutcomeCounts["PASS"], out.RuleOutcomeCounts["FAIL"], out.RuleOutcomeCounts["UNKNOWN"], out.RuleOutcomeCounts["NOT_APPLICABLE"], out.ValidatedFindingCount)
	if out.SSH.Available {
		fmt.Fprintf(&b, "\nSSH静态快照：root登录设置=%s，密码认证设置=%s，全局解析完成=%t，Match条件未解析=%t，运行时验证=%t。unknown表示没有可确认的值；静态设置不等于实际登录一定可用。\n", allowedSSHValue(out.SSH.StaticRootLogin, true), allowedSSHValue(out.SSH.StaticPasswordAuthentication, false), out.SSH.GlobalParseComplete, out.SSH.MatchUnresolved, out.SSH.RuntimeVerified)
	}
	if out.Logs.Available {
		fmt.Fprintf(&b, "\n日志观察时间窗：%s 至 %s。源记录 %d 项，保留事件 %d 条；不能证明该时间窗的历史完整。\n", observationTime(out.Logs.Since), observationTime(out.Logs.Until), len(out.Logs.Sources), out.Logs.RetainedRecordCount)
		fmt.Fprintf(&b, "SSH失败记录 %d 条；保留事件中root成功认证至少 %d 条、密码成功认证至少 %d 条、root密码成功认证至少 %d 条。跨源记录可能重复。\n", out.Logs.EventRecordCounts["ssh_authentication:failure"], out.SSH.SuccessfulRootRecordsAtLeast, out.SSH.SuccessfulPasswordAtLeast, out.SSH.SuccessfulRootPasswordLeast)
		fmt.Fprintf(&b, "提权使用记录 %d 条；账号或密钥变化 %d 条；服务异常 %d 条；审计控制变化 %d 条；日志完整性线索 %d 条。记录存在不等于恶意行为已确认。\n", out.Logs.EventRecordCounts["privilege_use:observed"]+out.Logs.EventRecordCounts["privilege_use:failure"], out.Logs.EventRecordCounts["account_or_key_change:observed"], out.Logs.EventRecordCounts["service_state:failure"], out.Logs.EventRecordCounts["audit_control_change:observed"], out.Logs.EventRecordCounts["log_integrity_signal:observed"])
	}
	b.WriteString("\n工具执行覆盖未报告；漏洞状态UNKNOWN。没有命中不能证明没有木马。\n")
	for _, action := range out.RecommendedActions {
		b.WriteString("\n- ")
		b.WriteString(action)
	}
	return b.String()
}

func observationTime(value string) string {
	at, err := domain.ParseUTC(value)
	if err != nil {
		return "时间未知"
	}
	return at.Format(domain.TimeLayout)
}
