package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collector"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/domain"
)

const (
	ModuleProcessInventory          = "process_inventory"
	processKernelThreadFlag         = 0x00200000
	maxProcessExecutableBytes int64 = 32 << 20
	maxProcessModuleHashBytes int64 = 128 << 20
)

type Process struct {
	Root string
	Now  func() time.Time
	view fileView
	Live bool
}

type processRecord struct {
	PID                int    `json:"pid"`
	PPID               int    `json:"ppid"`
	UID                int    `json:"uid"`
	Name               string `json:"name"`
	State              string `json:"state"`
	ExePath            string `json:"exe_path"`
	ExeExists          bool   `json:"exe_exists"`
	ExeReason          string `json:"exe_reason"`
	ExeSHA256          string `json:"exe_sha256,omitempty"`
	ExeHashStatus      string `json:"exe_hash_status"`
	ExeHashBytes       int64  `json:"exe_hash_bytes"`
	ExeSource          string `json:"exe_source"`
	NamespaceDifferent bool   `json:"mount_namespace_different"`
	NamespaceStatus    string `json:"mount_namespace_status"`
	StartTicks         int64  `json:"start_ticks"`
	ArgvSummary        string `json:"argv_summary"`
	KernelThread       bool   `json:"kernel_thread"`
}

type processHashCache struct {
	hash   string
	status string
	bytes  int64
	info   os.FileInfo
}

type processHashBudget struct {
	remaining int64
	cache     map[string]processHashCache
}

func (p Process) Collect(ctx context.Context, req collector.Request) (collector.Result, error) {
	system := System(p)
	started := system.now().UTC()
	result := collector.Result{
		ModuleID:     ModuleProcessInventory,
		Version:      collector.Version,
		StartedAt:    started.Format(domain.TimeLayout),
		Records:      []map[string]any{},
		RawRefs:      []string{},
		Warnings:     []string{},
		Status:       domain.CollectionFailed,
		Completeness: domain.CompletenessUnavailable,
	}
	if err := ctx.Err(); err != nil {
		return system.finish(result, started, statusForContext(err), "MODULE_"+strings.ToUpper(statusForContext(err))), err
	}
	if err := req.Validate(); err != nil {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), err
	}
	if req.ModuleID != ModuleProcessInventory {
		return system.finish(result, started, domain.CollectionFailed, "INVALID_REQUEST"), &domain.Error{Code: domain.CodeInvalidID, Message: "process collector only implements process_inventory"}
	}
	if req.Limits.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Limits.Timeout)
		defer cancel()
	}
	if err := validateRootMode(p.Root, p.Live); err != nil {
		result.Warnings = append(result.Warnings, "collector_root_rejected")
		return system.finish(result, started, domain.CollectionNotAvailable, "ROOT_REJECTED"), nil
	}
	view := p.view
	if view == nil {
		opened, err := openView(p.Root, req.Limits.MaxBytes)
		if err != nil {
			result.Warnings = append(result.Warnings, "root_open_failed")
			return system.finish(result, started, domain.CollectionFailed, "ROOT_OPEN_FAILED"), nil
		}
		defer func() { _ = opened.Close() }()
		view = opened
	}
	records, refs, warnings, err := p.readProcesses(ctx, view, req.Limits.MaxRecords)
	result.RawRefs = refs
	result.Warnings = append(result.Warnings, warnings...)
	if isContext(err) {
		return system.finish(result, started, statusForContext(err), "MODULE_"+strings.ToUpper(statusForContext(err))), nil
	}
	for _, record := range records {
		encoded, encodeErr := processMap(record)
		if encodeErr != nil {
			continue
		}
		result.Records = append(result.Records, encoded)
	}
	if len(result.Records) == 0 {
		result.Completeness = domain.CompletenessUnavailable
		return system.finish(result, started, domain.CollectionFailed, "NO_PROCESS_RECORDS"), nil
	}
	if len(warnings) == 0 {
		result.Completeness = domain.CompletenessComplete
		return system.finish(result, started, domain.CollectionSuccess, ""), nil
	}
	result.Completeness = domain.CompletenessPartial
	return system.finish(result, started, domain.CollectionPartial, "PARTIAL_PROCESS"), nil
}

func (p *Process) readProcesses(ctx context.Context, view fileView, maxRecords int) ([]processRecord, []string, []string, error) {
	entries, err := listProcPIDs(view)
	if err != nil {
		if isContext(err) {
			return nil, nil, nil, err
		}
		return nil, nil, []string{"proc_unreadable"}, err
	}
	if maxRecords <= 0 {
		maxRecords = 4096
	}
	records := make([]processRecord, 0, len(entries))
	refs := make([]string, 0)
	warnings := make([]string, 0)
	budget := processHashBudget{remaining: maxProcessModuleHashBytes, cache: make(map[string]processHashCache)}
	for _, pid := range entries {
		if err := ctx.Err(); err != nil {
			return records, refs, warnings, err
		}
		if len(records) >= maxRecords {
			warnings = append(warnings, "process_record_limit")
			break
		}
		record, recRefs, recWarn, recErr := readOneProcess(ctx, view, pid, p.Live, &budget)
		refs = append(refs, recRefs...)
		warnings = append(warnings, recWarn...)
		if recErr != nil {
			if isContext(recErr) {
				return records, refs, warnings, recErr
			}
			continue
		}
		records = append(records, record)
	}
	return records, compactRefs(refs...), compactRefs(warnings...), nil
}

func listProcPIDs(view fileView) ([]int, error) {
	entries, err := view.ReadDir("proc")
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids, nil
}

func readOneProcess(ctx context.Context, view fileView, pid int, live bool, budget *processHashBudget) (processRecord, []string, []string, error) {
	base := "proc/" + strconv.Itoa(pid)
	statRaw, statRef, statWarn, err := readText(ctx, view, base+"/stat")
	if err != nil {
		return processRecord{}, nil, compactRefs(statWarn, base+"_stat_unreadable"), err
	}
	name, state, ppid, startTicks, parseErr := parseProcStat(statRaw)
	if parseErr != nil {
		return processRecord{}, []string{statRef}, []string{base + "_stat_invalid"}, parseErr
	}
	if statPID, pidErr := strconv.Atoi(strings.TrimSpace(statRaw[:strings.Index(statRaw, "(")])); pidErr != nil || statPID != pid {
		return processRecord{}, []string{statRef}, []string{base + "_stat_pid_mismatch"}, errors.New("stat process identity is invalid")
	}
	statusRaw, statusRef, statusWarn, _ := readText(ctx, view, base+"/status")
	uid := parseUID(statusRaw)
	cmdline, cmdRef, cmdWarn, _ := readText(ctx, view, base+"/cmdline")
	kernelThread := isKernelThread(statRaw, statusRaw)
	exePath, exists, reason, hash, exeWarn := "", false, "", "", ""
	hashStatus, hashBytes, exeSource := "unavailable", int64(0), "rooted_link_target"
	namespaceDifferent, namespaceStatus := processNamespace(view, base)
	if live {
		exeSource = "proc_pid_exe"
		exePath, exists, reason, hash, hashStatus, hashBytes, exeWarn = classifyLiveExe(ctx, view, base, kernelThread, budget)
	} else {
		exePath, exists, reason, hash, exeWarn = classifyExe(view, base, kernelThread)
		if hash != "" {
			hashStatus = "complete"
		} else if reason == "exe_truncated" {
			hashStatus = "limit_reached"
		}
	}
	refs := compactRefs(statRef, statusRef, cmdRef, base+"/exe")
	warnings := compactRefs(statWarn, statusWarn, cmdWarn, exeWarn)
	if err := ctx.Err(); err != nil {
		return processRecord{}, refs, warnings, err
	}
	// A process can exit, reuse its PID, or exec a different image while the
	// collector is reading it. Do not bind an old hash to new process facts.
	endStat, statErr := view.ReadFile(base + "/stat")
	_, _, _, endStart, endParseErr := parseProcStat(string(endStat))
	identityChanged := ""
	if isNotExist(statErr) {
		identityChanged = "process_exited"
	} else if statErr != nil || endParseErr != nil {
		identityChanged = "process_identity_unverified"
	} else if endStart != startTicks {
		identityChanged = "pid_reused"
	}
	if identityChanged == "" && exePath != "" {
		endLink, linkErr := view.Readlink(base + "/exe")
		if linkErr != nil || strings.TrimSuffix(endLink, " (deleted)") != exePath || (strings.HasSuffix(endLink, " (deleted)") != (reason == "deleted")) {
			identityChanged = "exe_changed"
		}
	}
	if identityChanged != "" {
		exists, hash, hashStatus, reason = false, "", "identity_unverified", identityChanged
		warnings = append(warnings, base+"_"+identityChanged)
	}
	return processRecord{
		PID:                pid,
		PPID:               ppid,
		UID:                uid,
		Name:               name,
		State:              state,
		ExePath:            exePath,
		ExeExists:          exists,
		ExeReason:          reason,
		ExeSHA256:          hash,
		ExeHashStatus:      hashStatus,
		ExeHashBytes:       hashBytes,
		ExeSource:          exeSource,
		NamespaceDifferent: namespaceDifferent,
		NamespaceStatus:    namespaceStatus,
		StartTicks:         startTicks,
		ArgvSummary:        summarizeArgv(cmdline),
		KernelThread:       kernelThread,
	}, refs, warnings, nil
}

func parseProcStat(raw string) (name, state string, ppid int, startTicks int64, err error) {
	start := strings.Index(raw, "(")
	end := strings.LastIndex(raw, ")")
	if start < 0 || end <= start {
		return "", "", 0, 0, errors.New("stat comm is invalid")
	}
	name = raw[start+1 : end]
	fields := strings.Fields(raw[end+1:])
	if len(fields) < 20 {
		return "", "", 0, 0, errors.New("stat fields are incomplete")
	}
	state = fields[0]
	ppid, err = strconv.Atoi(fields[1])
	if err != nil || ppid < 0 {
		return "", "", 0, 0, errors.New("stat parent PID is invalid")
	}
	startTicks, err = strconv.ParseInt(fields[19], 10, 64)
	if err != nil || startTicks < 0 {
		return "", "", 0, 0, errors.New("stat start time is invalid")
	}
	return name, state, ppid, startTicks, nil
}

func parseUID(raw string) int {
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid, err := strconv.Atoi(fields[1])
				if err == nil && uid >= 0 {
					return uid
				}
				return -1
			}
		}
	}
	return -1
}

func classifyExe(view fileView, base string, kernelThread bool) (path string, exists bool, reason, hash, warning string) {
	link, err := view.Readlink(base + "/exe")
	if isPermission(err) {
		return "", false, "permission_denied", "", base + "/exe_permission_denied"
	}
	if isNotExist(err) {
		if kernelThread {
			return "", false, "kernel_thread", "", ""
		}
		return "", false, "exe_unavailable", "", base + "/exe_unavailable"
	}
	if err != nil {
		return "", false, "read_failed", "", base + "/exe_unreadable"
	}
	if strings.HasSuffix(link, " (deleted)") {
		return strings.TrimSuffix(link, " (deleted)"), false, "deleted", "", ""
	}
	payload, readErr := view.ReadFile(strings.TrimPrefix(link, "/"))
	if isPermission(readErr) {
		return link, false, "permission_denied", "", base + "/exe_permission_denied"
	}
	if isNotExist(readErr) {
		return link, false, "path_unresolved", "", base + "/exe_target_unresolved"
	}
	if readErr != nil && !errors.Is(readErr, errTruncated) {
		return link, false, "read_failed", "", base + "/exe_unreadable"
	}
	if errors.Is(readErr, errTruncated) {
		// A prefix hash is not an executable hash. Keep the path as an
		// observation, but mark the record incomplete so rules cannot treat a
		// truncated read as a verified binary or as a missing executable.
		return link, false, "exe_truncated", "", base + "/exe_truncated"
	}
	sum := sha256.Sum256(payload)
	return link, true, "exe_exists", hex.EncodeToString(sum[:]), ""
}

func classifyLiveExe(ctx context.Context, view fileView, base string, kernelThread bool, budget *processHashBudget) (path string, exists bool, reason, hash, status string, bytes int64, warning string) {
	link, err := view.Readlink(base + "/exe")
	if isPermission(err) {
		return "", false, "permission_denied", "", "unavailable", 0, base + "/exe_permission_denied"
	}
	if isNotExist(err) {
		if kernelThread {
			return "", false, "kernel_thread", "", "not_applicable", 0, ""
		}
		return "", false, "exe_unavailable", "", "unavailable", 0, base + "/exe_unavailable"
	}
	if err != nil {
		return "", false, "read_failed", "", "unavailable", 0, base + "/exe_unreadable"
	}
	if strings.HasSuffix(link, " (deleted)") {
		return strings.TrimSuffix(link, " (deleted)"), false, "deleted", "", "not_applicable", 0, ""
	}
	if budget == nil {
		return link, false, "hash_budget_unavailable", "", "budget_exhausted", 0, base + "/exe_hash_budget_unavailable"
	}
	if budget.cache == nil {
		budget.cache = make(map[string]processHashCache)
	}
	if budget.remaining <= 1 {
		return link, false, "hash_budget_exhausted", "", "budget_exhausted", 0, base + "/exe_hash_budget_exhausted"
	}
	readLimit := maxProcessExecutableBytes
	if budget.remaining <= readLimit {
		readLimit = budget.remaining - 1 // reserve the EOF/over-limit probe
	}
	file, err := openLiveProcessExecutable(base)
	if err != nil {
		if isPermission(err) {
			return link, false, "permission_denied", "", "unavailable", 0, base + "/exe_permission_denied"
		}
		if isNotExist(err) {
			return link, false, "path_unresolved", "", "unavailable", 0, base + "/exe_target_unresolved"
		}
		return link, false, "read_failed", "", "unavailable", 0, base + "/exe_open_failed"
	}
	defer func() { _ = file.Close() }()
	before, statErr := file.Stat()
	if statErr != nil || !before.Mode().IsRegular() {
		return link, false, "exe_not_regular", "", "unavailable", 0, base + "/exe_not_regular"
	}
	if cached, ok := budget.cache[link]; ok && sameExecutable(before, cached.info) {
		current, currentErr := os.Stat("/" + base + "/exe")
		if currentErr != nil || !sameExecutable(before, current) {
			return link, false, "exe_changed", "", "identity_unverified", 0, base + "/exe_changed"
		}
		return link, true, "exe_exists", cached.hash, cached.status, cached.bytes, ""
	}
	hash, status, total, hashErr := streamExecutableHash(ctx, file, readLimit)
	budget.remaining -= total
	if hashErr != nil {
		return link, false, "read_failed", "", status, total, base + "/exe_read_failed"
	}
	if hash == "" {
		return link, false, "exe_truncated", "", status, total, base + "/exe_truncated"
	}
	after, afterErr := file.Stat()
	current, currentErr := os.Stat("/" + base + "/exe")
	if afterErr != nil || currentErr != nil || !sameExecutable(before, after) || !sameExecutable(before, current) {
		return link, false, "exe_changed", "", "identity_unverified", total, base + "/exe_changed"
	}
	result := processHashCache{hash: hash, status: status, bytes: total, info: after}
	budget.cache[link] = result
	return link, true, "exe_exists", hash, status, total, ""
}

// Only the numeric PID selected from the live proc directory can select this
// magic link. Following it reads the actual open image in the process's mount
// namespace instead of interpreting its printed path in the host namespace.
func openLiveProcessExecutable(base string) (*os.File, error) {
	pidText := strings.TrimPrefix(base, "proc/")
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid <= 0 || base != "proc/"+strconv.Itoa(pid) {
		return nil, errors.New("invalid fixed process executable source")
	}
	return os.Open("/" + base + "/exe")
}

func sameExecutable(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func streamExecutableHash(ctx context.Context, file io.Reader, readLimit int64) (string, string, int64, error) {
	if readLimit <= 0 {
		return "", "budget_exhausted", 0, nil
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var total int64
	emptyReads := 0
	for total <= readLimit {
		if err := ctx.Err(); err != nil {
			return "", "cancelled", total, err
		}
		want := int64(len(buf))
		if remaining := readLimit + 1 - total; remaining < want {
			want = remaining
		}
		n, readErr := file.Read(buf[:want])
		if n > 0 {
			emptyReads = 0
			_, _ = h.Write(buf[:n])
			total += int64(n)
		} else if readErr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return "", "read_failed", total, io.ErrNoProgress
			}
		}
		if total > readLimit {
			return "", "limit_reached", total, nil
		}
		if readErr == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), "complete", total, nil
		}
		if readErr != nil {
			return "", "read_failed", total, readErr
		}
	}
	return "", "limit_reached", total, nil
}

func processNamespace(view fileView, base string) (bool, string) {
	processNS, processErr := view.Readlink(base + "/ns/mnt")
	initNS, initErr := view.Readlink("proc/1/ns/mnt")
	if processErr != nil || initErr != nil {
		return false, "unavailable"
	}
	if processNS != initNS {
		return true, "different"
	}
	return false, "same"
}

func isKernelThread(statRaw, statusRaw string) bool {
	if end := strings.LastIndex(statRaw, ")"); end >= 0 {
		fields := strings.Fields(statRaw[end+1:])
		if len(fields) > 6 {
			flags, err := strconv.ParseUint(fields[6], 10, 64)
			if err == nil && flags&processKernelThreadFlag != 0 {
				return true
			}
		}
	}
	for _, line := range strings.Split(statusRaw, "\n") {
		if strings.HasPrefix(line, "Kthread:") && strings.TrimSpace(strings.TrimPrefix(line, "Kthread:")) == "1" {
			return true
		}
	}
	return false
}

func summarizeArgv(raw string) string {
	parts := strings.Split(strings.TrimRight(raw, "\x00"), "\x00")
	summary := strings.Join(parts, " ")
	if len(summary) > 256 {
		return summary[:256]
	}
	return summary
}

func processMap(record processRecord) (map[string]any, error) {
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, err
	}
	return out, nil
}
