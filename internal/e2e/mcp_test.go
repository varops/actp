package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varops/actp/internal/bridge"
	"github.com/varops/actp/internal/jsonrpc"
	"github.com/varops/actp/internal/mcp"
)

// mcpClient drives `actp mcp` over pipes, like an MCP host would.
type mcpClient struct {
	t      *testing.T
	out    *jsonrpc.Writer
	in     *io.PipeWriter
	done   chan error
	mu     sync.Mutex
	cond   *sync.Cond
	resps  map[string]*jsonrpc.Message
	nextID int
	// onRequest answers server→client requests (elicitation).
	onRequest func(*jsonrpc.Message) *jsonrpc.Message
}

func (e *env) mcp(caps map[string]any, opts ...func(*mcp.Options)) *mcpClient {
	e.t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &mcpClient{t: e.t, out: jsonrpc.NewWriter(inW), in: inW, done: make(chan error, 1), resps: map[string]*jsonrpc.Message{}}
	c.cond = sync.NewCond(&c.mu)
	o := mcp.Options{
		Remotes: []mcp.Remote{{Name: "box", URL: e.http.URL, Token: testToken}},
		Version: "test",
		Bridge: func(b *bridge.Options) {
			b.Wire = fastWire
			b.MaxBackoff = 100 * time.Millisecond
			b.GiveUpAfter = 3 * time.Second
		},
		Webhooks: true,
	}
	for _, f := range opts {
		f(&o)
	}
	go func() {
		err := mcp.Serve(context.Background(), o, inR, outW)
		outW.Close()
		c.done <- err
	}()
	go func() {
		rd := jsonrpc.NewReader(outR)
		for {
			m, _, err := rd.Read()
			if err != nil {
				if m == nil {
					return
				}
				continue
			}
			switch m.Kind() {
			case jsonrpc.KindResponse:
				c.mu.Lock()
				c.resps[m.IDKey()] = m
				c.cond.Broadcast()
				c.mu.Unlock()
			case jsonrpc.KindRequest:
				var r *jsonrpc.Message
				if c.onRequest != nil {
					r = c.onRequest(m)
				}
				if r == nil {
					r = jsonrpc.NewError(m.ID, jsonrpc.CodeMethodNotFound, "Method not found", nil)
				}
				_ = c.out.Write(r)
			}
		}
	}()
	e.t.Cleanup(func() {
		inW.Close()
		select {
		case <-c.done:
		case <-time.After(5 * time.Second):
		}
	})
	if caps == nil {
		caps = map[string]any{}
	}
	r := c.call("initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": caps, "clientInfo": map[string]any{"name": "e2e", "version": "1"}})
	if r.Error != nil {
		e.t.Fatalf("initialize: %s", r.Raw)
	}
	return c
}

func (c *mcpClient) call(method string, params any) *jsonrpc.Message {
	c.t.Helper()
	c.mu.Lock()
	c.nextID++
	id := json.RawMessage(fmt.Sprint(c.nextID))
	c.mu.Unlock()
	m, _ := jsonrpc.NewRequest(id, method, params)
	if err := c.out.Write(m); err != nil {
		c.t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	go func() {
		time.Sleep(20 * time.Second)
		c.mu.Lock()
		c.cond.Broadcast()
		c.mu.Unlock()
	}()
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.resps[string(id)] == nil {
		if time.Now().After(deadline) {
			c.t.Fatalf("no answer to %s", method)
		}
		c.cond.Wait()
	}
	return c.resps[string(id)]
}

// tool calls a tool and returns its structured result, or fails the test.
func (c *mcpClient) tool(name string, args map[string]any) map[string]any {
	c.t.Helper()
	out, errText := c.toolErr(name, args)
	if errText != "" {
		c.t.Fatalf("%s: %s", name, errText)
	}
	return out
}

// toolErr calls a tool and returns its result or its error text.
func (c *mcpClient) toolErr(name string, args map[string]any) (map[string]any, string) {
	c.t.Helper()
	r := c.call("tools/call", map[string]any{"name": name, "arguments": args})
	if r.Error != nil {
		return nil, r.Error.Message
	}
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
		IsError    bool           `json:"isError"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		c.t.Fatal(err)
	}
	if res.IsError {
		return nil, res.Content[0].Text
	}
	return res.Structured, ""
}

func (c *mcpClient) toolNames() []string {
	c.t.Helper()
	r := c.call("tools/list", map[string]any{})
	var res struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(r.Result, &res)
	var names []string
	for _, t := range res.Tools {
		names = append(names, t.Name)
	}
	return names
}

// waitState polls task_wait until the task reaches state.
func (c *mcpClient) waitState(taskID, state string) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		r := c.tool("task_wait", map[string]any{"task_id": taskID, "timeout_seconds": 2})
		if r["state"] == state {
			return r
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("task %s: want state %s, got %v", taskID, state, r)
		}
	}
}

func TestMCPAgentsList(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	r := c.tool("agents_list", map[string]any{})
	agents := r["agents"].([]any)
	if len(agents) != 1 {
		t.Fatalf("agents: %v", r)
	}
	a := agents[0].(map[string]any)
	if a["agent"] != "test@box" {
		t.Fatalf("agent: %v", a)
	}
	ws := a["workspaces"].([]any)[0].(map[string]any)
	if ws["name"] != "actp://site" || ws["default"] != true {
		t.Fatalf("workspace: %v", ws)
	}
}

func TestMCPAgentsFilter(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil, func(o *mcp.Options) { o.Agents = []string{"other@box"} })
	r := c.tool("agents_list", map[string]any{})
	if n := len(r["agents"].([]any)); n != 0 {
		t.Fatalf("want no agents, got %v", r)
	}
	if _, errText := c.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo hi"}); !strings.Contains(errText, "not offered") {
		t.Fatalf("got %q", errText)
	}
}

func TestMCPTaskAndFollowUp(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "echo hello there", "wait_seconds": 10})
	if r["state"] != "done" || r["message"] != "hello there" || r["stop_reason"] != "end_turn" {
		t.Fatalf("first turn: %v", r)
	}
	if r["workspace"] != "actp://site" {
		t.Fatalf("workspace: %v", r["workspace"])
	}
	sid := r["session_id"].(string)

	r2 := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "edit src/app.go", "session_id": sid, "wait_seconds": 10})
	if r2["state"] != "done" || r2["session_id"] != sid {
		t.Fatalf("follow-up: %v", r2)
	}
	sum := r2["summary"].(map[string]any)
	if files := sum["files_changed"].([]any); len(files) != 1 || files[0] != "src/app.go" || sum["tool_calls"].(float64) != 1 {
		t.Fatalf("summary: %v", sum)
	}

	tr := c.tool("task_transcript", map[string]any{"task_id": r2["task_id"], "detail": "tools"})
	events := tr["events"].([]any)
	var kinds []string
	for _, ev := range events {
		kinds = append(kinds, ev.(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, ",") != "prompt,tool_call,tool_update,message" {
		t.Fatalf("transcript kinds: %v", kinds)
	}
	msgs := c.tool("task_transcript", map[string]any{"task_id": r2["task_id"]})
	if n := len(msgs["events"].([]any)); n != 2 {
		t.Fatalf("messages detail: %v", msgs)
	}
}

func TestMCPFollowUpLoadsSessionInNewProcess(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "echo first", "wait_seconds": 10})
	sid := r["session_id"].(string)
	c.in.Close() // the first `actp mcp` goes away
	<-c.done

	c2 := e.mcp(nil)
	r2 := c2.tool("task_start", map[string]any{"agent": "test@box", "prompt": "echo second", "session_id": sid, "wait_seconds": 10})
	if r2["state"] != "done" || r2["message"] != "second" || r2["session_id"] != sid {
		t.Fatalf("loaded follow-up: %v", r2)
	}
}

func TestMCPAsyncWaitAndCancel(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "slow 200"})
	if r["state"] != "running" {
		t.Fatalf("start: %v", r)
	}
	id := r["task_id"].(string)
	w := c.tool("task_wait", map[string]any{"task_id": id, "timeout_seconds": 0})
	if w["state"] != "running" || w["progress"] == nil {
		t.Fatalf("wait: %v", w)
	}
	if _, errText := c.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo x", "session_id": r["session_id"]}); !strings.Contains(errText, "already running") {
		t.Fatalf("second turn in a busy session: %q", errText)
	}
	x := c.tool("task_cancel", map[string]any{"task_id": id})
	if x["state"] != "cancelled" {
		t.Fatalf("cancel: %v", x)
	}
}

func TestMCPConcurrencyLimit(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil, func(o *mcp.Options) { o.MaxConcurrent = 1 })
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "slow 200"})
	if _, errText := c.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo x"}); !strings.Contains(errText, "too many tasks") {
		t.Fatalf("got %q", errText)
	}
	c.tool("task_cancel", map[string]any{"task_id": r["task_id"]})
}

func TestMCPDepth(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "depth", "wait_seconds": 10})
	if r["message"] != "depth: 1" {
		t.Fatalf("agents should start one step deeper: %v", r)
	}
	deep := e.mcp(nil, func(o *mcp.Options) { o.Depth = 2; o.MaxDepth = 2 })
	if _, errText := deep.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo x"}); !strings.Contains(errText, "depth limit") {
		t.Fatalf("got %q", errText)
	}
}

func TestMCPPermissionDefaultDenies(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	if names := strings.Join(c.toolNames(), ","); strings.Contains(names, "task_reply") {
		t.Fatalf("task_reply listed without app mode: %s", names)
	}
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "permission", "wait_seconds": 10})
	if r["message"] != `permission: {"outcome":{"optionId":"deny","outcome":"selected"}}` {
		t.Fatalf("got %v", r)
	}
}

func TestMCPPermissionAutoAllow(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil, func(o *mcp.Options) { o.Permissions = "auto_allow" })
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "permission", "wait_seconds": 10})
	if !strings.Contains(r["message"].(string), `"optionId":"allow"`) {
		t.Fatalf("got %v", r)
	}
}

func TestMCPPermissionForwardUsesElicitation(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(map[string]any{"elicitation": map[string]any{}}, func(o *mcp.Options) { o.Permissions = "forward" })
	asked := make(chan string, 1)
	c.onRequest = func(m *jsonrpc.Message) *jsonrpc.Message {
		if m.Method != "elicitation/create" {
			return nil
		}
		asked <- string(m.Params)
		return jsonrpc.NewResult(m.ID, map[string]any{"action": "accept", "content": map[string]any{"decision": "allow"}})
	}
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "permission"})
	r = c.waitState(r["task_id"].(string), "done")
	if !strings.Contains(r["message"].(string), `"optionId":"allow"`) {
		t.Fatalf("got %v", r)
	}
	if p := <-asked; !strings.Contains(p, "Write file") || !strings.Contains(p, `"enum":["allow","deny"]`) {
		t.Fatalf("elicitation: %s", p)
	}
}

func TestMCPPermissionForwardFallsBackToDeny(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil, func(o *mcp.Options) { o.Permissions = "forward" }) // no elicitation capability
	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "permission", "wait_seconds": 10})
	if !strings.Contains(r["message"].(string), `"optionId":"deny"`) {
		t.Fatalf("got %v", r)
	}
}

func TestMCPPermissionAppAndWebhooks(t *testing.T) {
	type ping struct {
		body    string
		ts, sig string
	}
	pings := make(chan ping, 4)
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		pings <- ping{string(body), r.Header.Get("X-Actp-Timestamp"), r.Header.Get("X-Actp-Signature")}
	}))
	defer hook.Close()

	e := newEnv(t)
	caps := map[string]any{"extensions": map[string]any{"io.modelcontextprotocol/ui": map[string]any{"mimeTypes": []string{"text/html;profile=mcp-app"}}}}
	c := e.mcp(caps, func(o *mcp.Options) {
		o.Permissions = "app"
		o.WebhookClient = hook.Client()
		o.AllowPrivateWebhooks = true
	})
	if names := strings.Join(c.toolNames(), ","); !strings.Contains(names, "task_reply") {
		t.Fatalf("task_reply not listed in app mode: %s", names)
	}
	res := c.call("resources/read", map[string]any{"uri": "ui://actp/task"})
	if !strings.Contains(string(res.Result), "text/html;profile=mcp-app") {
		t.Fatalf("app resource: %.200s", res.Raw)
	}

	r := c.tool("task_start", map[string]any{"agent": "test@box", "prompt": "permission", "webhook": map[string]any{"url": hook.URL + "/hook", "secret": "s3cret"}})
	id := r["task_id"].(string)
	w := c.waitState(id, "waiting")
	wf := w["waiting_for"].(map[string]any)
	if wf["title"] != "Write file" {
		t.Fatalf("waiting_for: %v", wf)
	}

	check := func(event string) {
		t.Helper()
		select {
		case p := <-pings:
			if p.body != fmt.Sprintf(`{"event":%q,"task_id":%q}`, event, id) {
				t.Fatalf("ping body %s", p.body)
			}
			mac := hmac.New(sha256.New, []byte("s3cret"))
			mac.Write([]byte(p.ts + "." + p.body))
			if p.sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
				t.Fatalf("bad signature %s", p.sig)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s ping", event)
		}
	}
	check("waiting")

	if _, errText := c.toolErr("task_reply", map[string]any{"task_id": id, "request_id": "nope", "answer": "allow"}); errText == "" {
		t.Fatal("a reply to an unknown prompt was accepted")
	}
	c.tool("task_reply", map[string]any{"task_id": id, "request_id": wf["request_id"], "answer": "allow"})
	done := c.waitState(id, "done")
	if !strings.Contains(done["message"].(string), `"optionId":"allow"`) {
		t.Fatalf("got %v", done)
	}
	check("done")
}

func TestMCPWebhookChecks(t *testing.T) {
	e := newEnv(t)
	c := e.mcp(nil)
	for _, u := range []string{"http://example.com/hook", "https://127.0.0.1/hook", "https://10.0.0.1/x", "https://user:pw@example.com/"} {
		if _, errText := c.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo x", "webhook": map[string]any{"url": u}}); errText == "" {
			t.Fatalf("webhook %s was accepted", u)
		}
	}
	off := e.mcp(nil, func(o *mcp.Options) { o.Webhooks = false })
	if _, errText := off.toolErr("task_start", map[string]any{"agent": "test@box", "prompt": "echo x", "webhook": map[string]any{"url": "https://example.com/"}}); !strings.Contains(errText, "turned off") {
		t.Fatalf("got %q", errText)
	}
}
