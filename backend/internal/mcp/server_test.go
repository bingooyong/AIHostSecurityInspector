package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/app"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/asset"
	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/authorization"
)

func TestMCPInitializeRequiredAndPaginatedTools(t *testing.T) {
	srv := testServer(t, "operator-alice")
	raw := callRaw(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	if !strings.Contains(raw, "server not initialized") {
		t.Fatalf("tools/list before initialize accepted: %s", raw)
	}
	bad := callRaw(t, srv, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"hostsec-test","version":"0"}}}`+"\n")
	if !strings.Contains(bad, "unsupported protocolVersion") {
		t.Fatalf("bad protocol accepted: %s", bad)
	}
	extra := callRaw(t, srv, `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"hostsec-test","version":"0"},"role":"admin"}}`+"\n")
	if !strings.Contains(extra, "initialize schema is invalid") {
		t.Fatalf("extra initialize field accepted: %s", extra)
	}
	first := call(t, srv, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`+"\n")
	if !strings.Contains(first, "list_authorized_hosts") || strings.Contains(first, "execute_shell") || strings.Contains(first, "ssh_exec") {
		t.Fatalf("tool catalog leaked forbidden tools: %s", first)
	}
	if !strings.Contains(first, `"nextCursor":"5"`) {
		t.Fatalf("expected tools pagination cursor: %s", first)
	}
	second := call(t, srv, `{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"cursor":"5"}}`+"\n")
	if !strings.Contains(second, "generate_scan_report") || strings.Contains(second, "nextCursor") {
		t.Fatalf("second tools page: %s", second)
	}
}

func TestMCPToolsListAndRejectForbidden(t *testing.T) {
	srv := testServer(t, "operator-alice")
	denied := call(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_shell","arguments":{}}}`+"\n")
	if !strings.Contains(denied, "AUTH_DENIED") {
		t.Fatalf("forbidden tool not denied: %s", denied)
	}
	hosts := call(t, srv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_authorized_hosts","arguments":{"limit":1,"offset":0}}}`+"\n")
	firstPage := decodeTool[app.Page[app.PublicHost]](t, hosts)
	if firstPage.Total != 1 || len(firstPage.Items) != 1 || firstPage.Items[0].HostID != "linux-test-001" || strings.Contains(hosts, "auth_ref") {
		t.Fatalf("host list leaked unauthorized assets or connection refs: %s", hosts)
	}
	page := decodeTool[app.Page[app.PublicHost]](t, call(t, srv, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_authorized_hosts","arguments":{"limit":1,"offset":1}}}`+"\n"))
	if page.Total != 1 || len(page.Items) != 0 {
		t.Fatalf("host pagination failed: %+v", page)
	}
	role := call(t, srv, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_authorized_hosts","arguments":{"role":"admin"}}}`+"\n")
	if !strings.Contains(role, "AUTH_DENIED") {
		t.Fatalf("self-asserted role accepted: %s", role)
	}
}

func TestMCPFixtureInspectIdempotencyAndCrossZone(t *testing.T) {
	srv := testServer(t, "operator-alice")
	root := filepath.Join("..", "collector", "linux", "testdata", "host")
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	srv.Service.FixtureRoot = abs
	srv.Service.OutDir = t.TempDir()
	plan := call(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan_host_scan","arguments":{"host_id":"linux-test-001","profile":"quick"}}}`+"\n")
	rec := decodeTool[app.PlanRecord](t, plan)
	run := call(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_host_scan","arguments":{"plan_id":"`+rec.PlanID+`","idempotency_key":"k1"}}}`+"\n")
	if strings.Contains(run, `"scan_ready": true`) || strings.Contains(run, `"collector_available": true`) || strings.Contains(run, `"execution_ready": true`) {
		t.Fatalf("fixture inspect claimed live scan: %s", run)
	}
	first := decodeTool[map[string]any](t, run)
	job, _ := first["job"].(map[string]any)
	scanID, _ := job["scan_id"].(string)
	if scanID == "" {
		t.Fatalf("missing scan id: %s", run)
	}
	repeat := call(t, srv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_host_scan","arguments":{"plan_id":"`+rec.PlanID+`","idempotency_key":"k1"}}}`+"\n")
	again := decodeTool[map[string]any](t, repeat)
	repeatJob, _ := again["job"].(map[string]any)
	if repeatJob["scan_id"] != scanID {
		t.Fatalf("idempotency re-executed: %s vs %s", scanID, repeat)
	}
	foreign := testServer(t, "operator-zone-b")
	cross := call(t, foreign, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"plan_host_scan","arguments":{"host_id":"linux-test-001","profile":"quick"}}}`+"\n")
	if !strings.Contains(cross, "HOST_NOT_AUTHORIZED") {
		t.Fatalf("cross-zone plan accepted: %s", cross)
	}
	auditor := testServer(t, "auditor-carol")
	blocked := call(t, auditor, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_host_scan","arguments":{"host_id":"linux-test-001","profile":"quick"}}}`+"\n")
	if !strings.Contains(blocked, "AUTH_DENIED") {
		t.Fatalf("auditor ran a scan: %s", blocked)
	}
}

// The frame budget includes all bytes before LF, including whitespace. LF is
// framing and does not count; the final frame may also end at EOF.
func TestMCPRequestFrameBudget(t *testing.T) {
	const request = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, size := range []int{maxRequest - 1, maxRequest, maxRequest + 1} {
		for _, ending := range []string{"\n", ""} {
			t.Run(strconv.Itoa(size)+"/newline="+strconv.FormatBool(ending != ""), func(t *testing.T) {
				srv := &Server{initialized: true}
				input := strings.Repeat(" ", size-len(request)) + request + ending
				var response rpcResponse
				if err := json.Unmarshal([]byte(callRaw(t, srv, input)), &response); err != nil {
					t.Fatal(err)
				}
				if size <= maxRequest {
					if response.Error != nil {
						t.Fatalf("in-budget frame rejected: %+v", response.Error)
					}
				} else if response.Error == nil || response.Error.Message != "request too large" {
					t.Fatalf("oversized frame accepted: %+v", response)
				}
			})
		}
	}
}

func TestMCPOversizedUnterminatedInputStopsReading(t *testing.T) {
	// Generate the stream on demand so the fixture itself does not allocate the
	// oversized request. A rejected frame must not be drained to find a newline.
	in := &generatedInput{remaining: 8 * maxRequest}
	var out bytes.Buffer
	if err := (&Server{}).Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	if in.consumed > maxRequest+4096 {
		t.Fatalf("read %d bytes before rejecting a %d-byte budget", in.consumed, maxRequest)
	}
	if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "request too large") {
		t.Fatalf("expected one bounded error response: %s", out.String())
	}
}

func TestMCPOversizedFrameEndsStreamBeforeToolDispatch(t *testing.T) {
	const request = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan_host_scan","arguments":{"host_id":"linux-test-001","profile":"quick"}}}`
	srv := testServer(t, "operator-alice")
	_ = call(t, srv, `{"jsonrpc":"2.0","id":0,"method":"ping"}`+"\n")
	raw := callRaw(t, srv, strings.Repeat("x", maxRequest+1)+"\n"+request+"\n")
	if strings.Count(raw, "\n") != 1 || !strings.Contains(raw, "request too large") {
		t.Fatalf("oversized frame did not terminate the stream: %s", raw)
	}
	plan := decodeTool[app.PlanRecord](t, call(t, srv, request+"\n"))
	if plan.PlanID != "plan-1" {
		t.Fatalf("request after oversized frame dispatched a tool: next plan = %s", plan.PlanID)
	}
}

func TestMCPRejectsTrailingJSONBeforeToolDispatch(t *testing.T) {
	const request = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan_host_scan","arguments":{"host_id":"linux-test-001","profile":"quick"}}}`
	for _, suffix := range []string{` {"extra":true}`, " private-input"} {
		t.Run(suffix, func(t *testing.T) {
			srv := testServer(t, "operator-alice")
			raw := call(t, srv, request+suffix+"\n")
			var response rpcResponse
			if err := json.Unmarshal([]byte(raw), &response); err != nil {
				t.Fatal(err)
			}
			if response.Error == nil || response.Error.Code != -32700 || strings.Contains(raw, "private-input") {
				t.Fatalf("trailing input did not produce a safe parse error: %s", raw)
			}
			plan := decodeTool[app.PlanRecord](t, call(t, srv, request+"\n"))
			if plan.PlanID != "plan-1" {
				t.Fatalf("rejected request dispatched a tool: next plan = %s", plan.PlanID)
			}
		})
	}
}

func TestDecodeStrictRequiresOneDocument(t *testing.T) {
	for _, raw := range []string{`{"name":"ok"}`, "{\"name\":\"ok\"} \t\r\n", `{"name":"ok"} {}`, `{"name":"ok"} garbage`} {
		var value struct {
			Name string `json:"name"`
		}
		err := decodeStrict(json.RawMessage(raw), &value)
		valid := raw == `{"name":"ok"}` || strings.HasSuffix(raw, "\r\n")
		if (err == nil) != valid {
			t.Errorf("decodeStrict(%q) = %v, valid=%t", raw, err, valid)
		}
	}
}

func TestMCPFragmentedMultipleFrames(t *testing.T) {
	const input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}"
	for _, chunk := range []int{1, 3} {
		t.Run(strconv.Itoa(chunk), func(t *testing.T) {
			var out bytes.Buffer
			err := (&Server{initialized: true}).Serve(context.Background(), &fragmentedInput{Reader: strings.NewReader(input), chunk: chunk}, &out)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != 2 {
				t.Fatalf("expected two responses: %s", out.String())
			}
			for _, line := range lines {
				var response rpcResponse
				if err := json.Unmarshal([]byte(line), &response); err != nil || response.Error != nil {
					t.Fatalf("invalid ping response: %s (%v)", line, err)
				}
			}
		})
	}
}

func TestMCPCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	in := &generatedInput{remaining: 8 * maxRequest}
	var out bytes.Buffer
	err := (&Server{}).Serve(ctx, in, &out)
	if !errors.Is(err, context.Canceled) || in.consumed != 0 || out.Len() != 0 {
		t.Fatalf("canceled request consumed input or wrote output: err=%v bytes=%d output=%q", err, in.consumed, out.String())
	}
}

func TestMCPCanceledBetweenInputFragments(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	generated := &generatedInput{remaining: 8 * maxRequest}
	in := &cancelingInput{Reader: generated, cancel: cancel}
	var out bytes.Buffer
	err := (&Server{}).Serve(ctx, in, &out)
	if !errors.Is(err, context.Canceled) || generated.consumed > 4096 || out.Len() != 0 {
		t.Fatalf("cancellation was not observed between fragments: err=%v bytes=%d output=%q", err, generated.consumed, out.String())
	}
}

type generatedInput struct {
	remaining int
	consumed  int
}

func (r *generatedInput) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.remaining)
	for i := range p[:n] {
		p[i] = 'x'
	}
	r.remaining -= n
	r.consumed += n
	return n, nil
}

type fragmentedInput struct {
	io.Reader
	chunk int
}

func (r *fragmentedInput) Read(p []byte) (int, error) {
	return r.Reader.Read(p[:min(len(p), r.chunk)])
}

type cancelingInput struct {
	io.Reader
	cancel context.CancelFunc
}

func (r *cancelingInput) Read(p []byte) (int, error) {
	r.cancel()
	return r.Reader.Read(p)
}

func testServer(t *testing.T, principal string) *Server {
	t.Helper()
	inv, err := asset.Load(context.Background(), "../../../examples/hosts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../examples/identities.json")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := authorization.ParseDirectory(raw)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := dir.Lookup(principal)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Service: app.New(*inv, dir), Caller: caller}
}

func call(t *testing.T, srv *Server, line string) string {
	t.Helper()
	if !srv.initialized {
		initLine := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"hostsec-test","version":"0"}}}` + "\n"
		_ = callRaw(t, srv, initLine)
	}
	return lastLine(callRaw(t, srv, line))
}

func callRaw(t *testing.T, srv *Server, line string) string {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(line), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return lines[len(lines)-1]
}

func decodeTool[T any](t *testing.T, line string) T {
	t.Helper()
	var wrapped struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(line), &wrapped); err != nil {
		t.Fatal(line, err)
	}
	var value T
	if err := json.Unmarshal([]byte(wrapped.Result.Content[0].Text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}
