package linux

import (
	"context"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

const (
	maxSSHIncludeDepth = 4
	maxSSHIncludeFiles = 16
)

const ModuleSecurityConfig = "security_config"

type Security struct {
	Root string
	Now  func() time.Time
	view fileView
	Live bool
}

type securityInventory struct {
	SSH            sshSettings     `json:"ssh"`
	Sudo           []fileMeta      `json:"sudo"`
	PAM            []fileMeta      `json:"pam"`
	Audit          subsystemStatus `json:"audit"`
	SELinux        selinuxStatus   `json:"selinux"`
	AppArmor       apparmorStatus  `json:"apparmor"`
	Logging        []fileMeta      `json:"logging"`
	LoggingSources []logHealth     `json:"logging_sources"`
	Firewall       subsystemStatus `json:"firewall"`
	Caveats        []string        `json:"caveats"`
}

type sshSettings struct {
	PermitRootLogin        string   `json:"permit_root_login"`
	PasswordAuthentication string   `json:"password_authentication"`
	Includes               []string `json:"includes"`
	IncludeUnresolved      bool     `json:"include_unresolved"`
	Source                 string   `json:"source"`
	CompletePolicy         bool     `json:"complete_policy"`
	GlobalParseComplete    bool     `json:"global_parse_complete"`
	RuntimeVerified        bool     `json:"runtime_verified"`
	MatchUnresolved        bool     `json:"match_unresolved"`
	Scope                  string   `json:"scope"`
}

// logHealth is metadata only. Presence and mtime do not prove logging is
// enabled, readable, retained for a window, or that any events were audited.
type logHealth struct {
	SourceID       string `json:"source_id"`
	Path           string `json:"path"`
	Status         string `json:"status"`
	Size           int64  `json:"size_bytes"`
	ModifiedAt     string `json:"modified_at,omitempty"`
	ContentAudited bool   `json:"content_audited"`
}

type subsystemStatus struct {
	Status string `json:"status"`
	Source string `json:"source,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

type selinuxStatus struct {
	Status string `json:"status"`
	Mode   string `json:"mode"`
	Source string `json:"source"`
}

type apparmorStatus struct {
	Status   string   `json:"status"`
	Profiles []string `json:"profiles"`
}

func (s Security) Collect(ctx context.Context, req collector.Request) (collector.Result, error) {
	system := System(s)
	started := system.now().UTC()
	result := collector.Result{
		ModuleID: ModuleSecurityConfig, Version: collector.Version,
		StartedAt: started.Format(domain.TimeLayout), Records: []map[string]any{},
		RawRefs: []string{}, Warnings: []string{}, Status: domain.CollectionFailed, Completeness: domain.CompletenessUnavailable,
	}
	if err := ctx.Err(); err != nil {
		return system.finish(result, started, statusForContext(err), "MODULE_"+strings.ToUpper(statusForContext(err))), err
	}
	if err := req.Validate(); err != nil {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), err
	}
	if req.ModuleID != ModuleSecurityConfig {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), &domain.Error{Code: domain.CodeInvalidID, Message: "security collector only implements security_config"}
	}
	if req.Limits.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Limits.Timeout)
		defer cancel()
	}
	if err := validateRootMode(s.Root, s.Live); err != nil {
		result.Warnings = append(result.Warnings, "collector_root_rejected")
		return system.finish(result, started, domain.CollectionNotAvailable, "ROOT_REJECTED"), nil
	}
	view := s.view
	if view == nil {
		opened, err := openView(s.Root, req.Limits.MaxBytes)
		if err != nil {
			result.Warnings = append(result.Warnings, "root_open_failed")
			return system.finish(result, started, domain.CollectionFailed, "ROOT_OPEN_FAILED"), nil
		}
		defer func() { _ = opened.Close() }()
		view = opened
	}
	inv, refs, warnings, err := readSecurity(ctx, view)
	result.RawRefs = refs
	result.Warnings = append(result.Warnings, warnings...)
	if isContext(err) {
		return system.finish(result, started, statusForContext(err), "MODULE_"+strings.ToUpper(statusForContext(err))), nil
	}
	encoded, encodeErr := toRecordMap(inv)
	if encodeErr != nil {
		return system.finish(result, started, domain.CollectionFailed, "ENCODE_FAILED"), nil
	}
	result.Records = []map[string]any{encoded}
	if len(warnings) == 0 {
		result.Completeness = domain.CompletenessComplete
		return system.finish(result, started, domain.CollectionSuccess, ""), nil
	}
	result.Completeness = domain.CompletenessPartial
	return system.finish(result, started, domain.CollectionPartial, "PARTIAL_SECURITY"), nil
}

func readSecurity(ctx context.Context, view fileView) (securityInventory, []string, []string, error) {
	inv := securityInventory{
		PAM: []fileMeta{}, Logging: []fileMeta{}, LoggingSources: []logHealth{}, Sudo: []fileMeta{}, Caveats: []string{"missing_config_is_not_compliant", "sshd_static_global_snapshot_not_effective_runtime_policy", "log_source_metadata_is_not_event_audit", "subsystem_config_presence_does_not_prove_running_or_enabled"},
		SSH:      sshSettings{CompletePolicy: false, Includes: []string{}},
		Audit:    subsystemStatus{Status: domain.CollectionNotAvailable},
		SELinux:  selinuxStatus{Status: domain.CollectionNotAvailable},
		AppArmor: apparmorStatus{Status: domain.CollectionNotAvailable, Profiles: []string{}},
		Firewall: subsystemStatus{Status: domain.CollectionNotAvailable},
	}
	refs := []string{}
	warnings := []string{}
	ssh, sshRefs, sshWarn, err := readSSH(ctx, view, "etc/ssh/sshd_config", 0, map[string]struct{}{})
	if isContext(err) {
		return inv, nil, nil, err
	}
	inv.SSH = ssh
	refs = append(refs, sshRefs...)
	warnings = append(warnings, sshWarn...)
	if ssh.Source == "" {
		inv.Caveats = append(inv.Caveats, "sshd_config_missing_not_compliant")
	}
	for _, path := range []string{"etc/sudoers", "etc/sudoers.d"} {
		if strings.HasSuffix(path, ".d") {
			for _, name := range listDir(view, path) {
				meta, mref, mwarn, metaErr := readOptionalMeta(ctx, view, name)
				if isContext(metaErr) {
					return inv, refs, warnings, metaErr
				}
				if meta != nil {
					inv.Sudo = append(inv.Sudo, *meta)
				}
				if mref != "" {
					refs = append(refs, mref)
				}
				if mwarn != "" {
					warnings = append(warnings, mwarn)
				}
			}
			continue
		}
		meta, mref, mwarn, metaErr := readOptionalMeta(ctx, view, path)
		if isContext(metaErr) {
			return inv, refs, warnings, metaErr
		}
		if meta != nil {
			inv.Sudo = append(inv.Sudo, *meta)
		}
		if mref != "" {
			refs = append(refs, mref)
		}
		if mwarn != "" {
			warnings = append(warnings, mwarn)
		}
	}
	for _, path := range append([]string{"etc/pam.d/sshd", "etc/pam.d/common-auth"}, listDir(view, "etc/pam.d")...) {
		meta, mref, mwarn, metaErr := readOptionalMeta(ctx, view, path)
		if isContext(metaErr) {
			return inv, refs, warnings, metaErr
		}
		if meta != nil {
			inv.PAM = append(inv.PAM, *meta)
		}
		if mref != "" {
			refs = append(refs, mref)
		}
		if mwarn != "" {
			warnings = append(warnings, mwarn)
		}
	}
	raw, ref, warn, err := readOptionalText(ctx, view, "etc/audit/auditd.conf")
	if isContext(err) {
		return inv, refs, warnings, err
	} else if raw != "" {
		inv.Audit = subsystemStatus{Status: domain.CollectionSuccess, Source: "etc/audit/auditd.conf"}
		refs = append(refs, ref)
		if warn != "" {
			warnings = append(warnings, warn)
		}
	} else {
		inv.Audit.Status = domain.CollectionNotAvailable
		inv.Caveats = append(inv.Caveats, "audit_missing_not_compliant")
	}
	if raw, ref, warn, err = readOptionalText(ctx, view, "etc/selinux/config"); isContext(err) {
		return inv, refs, warnings, err
	} else if raw != "" {
		inv.SELinux = parseSELinux(raw)
		refs = append(refs, ref)
		if warn != "" {
			warnings = append(warnings, warn)
		}
	} else {
		inv.Caveats = append(inv.Caveats, "selinux_missing_not_compliant")
	}
	profiles := listDir(view, "etc/apparmor.d")
	if len(profiles) > 0 {
		inv.AppArmor = apparmorStatus{Status: domain.CollectionSuccess, Profiles: profiles}
		refs = append(refs, profiles...)
	} else {
		inv.Caveats = append(inv.Caveats, "apparmor_missing_not_compliant")
	}
	for _, path := range []string{"etc/rsyslog.conf", "etc/syslog.conf"} {
		meta, mref, mwarn, metaErr := readOptionalMeta(ctx, view, path)
		if isContext(metaErr) {
			return inv, refs, warnings, metaErr
		}
		if meta != nil {
			inv.Logging = append(inv.Logging, *meta)
		}
		if mref != "" {
			refs = append(refs, mref)
		}
		if mwarn != "" {
			warnings = append(warnings, mwarn)
		}
	}
	inv.LoggingSources = readLogHealth(view)
	if fw, fref, fwarn, ferr := readOptionalText(ctx, view, "proc/net/ip_tables_names"); isContext(ferr) {
		return inv, refs, warnings, ferr
	} else if fw != "" {
		inv.Firewall = subsystemStatus{Status: domain.CollectionSuccess, Source: "proc/net/ip_tables_names"}
		refs = append(refs, fref)
	} else if fwarn != "" {
		warnings = append(warnings, fwarn)
	}
	return inv, compactRefs(refs...), compactRefs(warnings...), nil
}

func readSSH(ctx context.Context, view fileView, file string, depth int, seen map[string]struct{}) (sshSettings, []string, []string, error) {
	// Parse only explicit global values. OpenSSH takes the first obtained value
	// and expands Include at its position. Match evaluation requires connection
	// context and the running daemon's startup options, neither available here.
	parser := sshSnapshotParser{view: view, settings: sshSettings{Includes: []string{}, Scope: "static_global_snapshot"}, active: seen}
	if parser.active == nil {
		parser.active = map[string]struct{}{}
	}
	err := parser.read(ctx, file, depth)
	parser.settings.GlobalParseComplete = err == nil && !parser.settings.IncludeUnresolved && !parser.settings.MatchUnresolved
	// Retained compatibility field, deliberately never a runtime-policy claim.
	parser.settings.CompletePolicy = false
	return parser.settings, compactRefs(parser.refs...), compactRefs(parser.warnings...), err
}

type sshSnapshotParser struct {
	view           fileView
	settings       sshSettings
	active         map[string]struct{}
	refs, warnings []string
	fileCount      int
}

func (p *sshSnapshotParser) unresolved(warning string) {
	p.settings.IncludeUnresolved = true
	p.warnings = append(p.warnings, warning)
}

func (p *sshSnapshotParser) read(ctx context.Context, file string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxSSHIncludeDepth {
		p.unresolved("sshd_include_depth_exceeded")
		return nil
	}
	if _, active := p.active[file]; active {
		p.unresolved("sshd_include_cycle")
		return nil
	}
	if p.fileCount >= maxSSHIncludeFiles+1 {
		p.unresolved("sshd_include_limit")
		return nil
	}
	p.fileCount++
	p.active[file] = struct{}{}
	defer delete(p.active, file)
	raw, ref, warn, err := readText(ctx, p.view, file)
	if isContext(err) {
		return err
	}
	if ref != "" {
		p.refs = append(p.refs, ref)
	}
	if warn != "" {
		p.unresolved(warn)
	}
	if err != nil {
		p.unresolved("sshd_source_unavailable")
		return nil
	}
	if depth == 0 {
		p.settings.Source = file
	}
	if strings.HasSuffix(warn, "_truncated") {
		// An incomplete final line cannot supply a directive value.
		if i := strings.LastIndexByte(raw, '\n'); i >= 0 {
			raw = raw[:i]
		} else {
			raw = ""
		}
	}
	lines := 0
	for _, line := range strings.Split(raw, "\n") {
		if err := ctx.Err(); err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		if lines > 4096 || len(line) > 8192 {
			p.unresolved("sshd_parse_limit")
			return nil
		}
		fields, ok := sshdFields(line)
		if !ok || len(fields) < 2 {
			p.unresolved("sshd_syntax_unresolved")
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			p.settings.MatchUnresolved = true
			p.warnings = append(p.warnings, "sshd_match_unresolved")
			return nil
		}
		if p.settings.MatchUnresolved {
			return nil
		}
		if key == "include" {
			for _, pattern := range fields[1:] {
				files, valid := expandSSHInclude(p.view, pattern)
				if !valid {
					p.unresolved("sshd_include_unresolved")
					continue
				}
				for _, next := range files {
					if depth >= maxSSHIncludeDepth {
						p.unresolved("sshd_include_depth_exceeded")
						return nil
					}
					if len(p.settings.Includes) >= maxSSHIncludeFiles {
						p.unresolved("sshd_include_limit")
						return nil
					}
					p.settings.Includes = append(p.settings.Includes, next)
					if err := p.read(ctx, next, depth+1); err != nil {
						return err
					}
					if p.settings.MatchUnresolved {
						return nil
					}
				}
			}
			continue
		}
		switch key {
		case "permitrootlogin":
			if len(fields) != 2 || !oneOfSSH(fields[1], "yes", "no", "prohibit-password", "without-password", "forced-commands-only") {
				p.unresolved("sshd_value_unresolved")
				continue
			}
			if p.settings.PermitRootLogin == "" {
				p.settings.PermitRootLogin = fields[1]
			}
		case "passwordauthentication":
			if len(fields) != 2 || !oneOfSSH(fields[1], "yes", "no") {
				p.unresolved("sshd_value_unresolved")
				continue
			}
			if p.settings.PasswordAuthentication == "" {
				p.settings.PasswordAuthentication = fields[1]
			}
		}
	}
	return nil
}

func oneOfSSH(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// sshdFields recognizes comments and double-quoted arguments without running
// a shell. Escapes/unterminated quotes are explicitly unsupported, not guessed.
func sshdFields(line string) ([]string, bool) {
	fields := []string{}
	var word strings.Builder
	quoted := false
	for _, r := range line {
		if r == '\\' {
			return nil, false
		}
		if r == '"' {
			quoted = !quoted
			continue
		}
		if r == '#' && !quoted {
			break
		}
		if (r == ' ' || r == '\t') && !quoted {
			if word.Len() > 0 {
				fields = append(fields, word.String())
				word.Reset()
			}
			continue
		}
		word.WriteRune(r)
	}
	if quoted {
		return nil, false
	}
	if word.Len() > 0 {
		fields = append(fields, word.String())
	}
	return fields, true
}

func expandSSHInclude(view fileView, pattern string) ([]string, bool) {
	rel, ok := fixtureRel(pattern)
	if !ok {
		return nil, false
	}
	if !strings.ContainsAny(path.Base(rel), "*?[") {
		return []string{rel}, true
	}
	dir, base := path.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	if strings.ContainsAny(dir, "*?[") {
		return nil, false
	}
	if _, err := path.Match(base, ""); err != nil {
		return nil, false
	}
	entries, err := view.ReadDir(dir)
	if err != nil {
		return nil, isNotExist(err)
	}
	out := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		matched, matchErr := path.Match(base, entry.Name())
		if matchErr != nil || !matched {
			continue
		}
		out = append(out, path.Join(dir, entry.Name()))
	}
	sort.Strings(out)
	return out, true
}

func readLogHealth(view fileView) []logHealth {
	sources := []struct{ id, path string }{
		{"auth_log", "var/log/auth.log"}, {"auth_log", "var/log/secure"},
		{"syslog", "var/log/syslog"}, {"syslog", "var/log/messages"},
		{"auditd", "var/log/audit/audit.log"}, {"journald", "var/log/journal"}, {"journald", "run/log/journal"},
	}
	out := make([]logHealth, 0, len(sources))
	for _, source := range sources {
		state := logHealth{SourceID: source.id, Path: source.path, Status: "not_available"}
		info, err := view.Lstat(source.path)
		switch {
		case isPermission(err):
			state.Status = "permission_denied"
		case isNotExist(err):
		case err != nil:
			state.Status = "metadata_unavailable"
		case info.Mode().IsRegular():
			state.Status = "present_regular"
			state.Size = info.Size()
			state.ModifiedAt = info.ModTime().UTC().Format(domain.TimeLayout)
		case info.IsDir() && source.id == "journald":
			state.Status = "present_directory"
			state.ModifiedAt = info.ModTime().UTC().Format(domain.TimeLayout)
		default:
			state.Status = "non_regular_or_symlink"
		}
		out = append(out, state)
	}
	return out
}

func fixtureRel(p string) (string, bool) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "/")
	if p == "" || strings.Contains(p, "..") {
		return "", false
	}
	return p, true
}

func parseSELinux(raw string) selinuxStatus {
	st := selinuxStatus{Status: domain.CollectionSuccess, Source: "etc/selinux/config", Mode: "unknown"}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key == "SELINUX" {
			st.Mode = value
		}
	}
	return st
}
