// Package mcp is `actp mcp`: an MCP server over stdio that lets MCP clients
// hand tasks to agents on actp servers (docs/mcp.md). Each ACP session runs
// over its own in-process bridge link.
package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/varops/actp/internal/bridge"
	"github.com/varops/actp/internal/jsonrpc"
	"github.com/varops/actp/internal/tlspolicy"
)

// Remote is a saved actp server with its token.
type Remote struct {
	Name  string
	URL   string
	Token string
}

// Options configure the MCP server. Zero values get the defaults of the
// `mcp` config section.
type Options struct {
	Remotes       []Remote
	Agents        []string // agent@remote; empty means all
	Permissions   string   // auto_deny, auto_allow, forward or app
	MaxConcurrent int
	MaxDepth      int
	Depth         int // this process's place in a chain of delegated agents
	DefaultWait   time.Duration
	KeepFinished  time.Duration
	PromptTimeout time.Duration
	Webhooks      bool
	WebhookHosts  []string
	Version       string
	ClientName    string
	Logger        *slog.Logger

	// For tests.
	HTTPClient    *http.Client          // management API; default tlspolicy.Client()
	Bridge        func(*bridge.Options) // adjust bridge options
	WebhookClient *http.Client          // default: public addresses only
	// AllowPrivateWebhooks skips the public-address check of webhook URLs.
	AllowPrivateWebhooks bool
	WebhookDelays        []time.Duration
}

// Server is one `actp mcp` process.
type Server struct {
	opts       Options
	log        *slog.Logger
	out        *jsonrpc.Writer
	httpClient *http.Client
	hookClient *http.Client
	ctx        context.Context
	requests   sync.WaitGroup // requests being answered

	mu           sync.Mutex
	tasks        map[string]*task
	sessions     map[string]*session
	starting     int // task_start calls setting up a session
	inflight     map[string]context.CancelFunc
	clientWait   map[string]chan *jsonrpc.Message
	nextClientID int
	nextPrompt   int
	elicitation  bool // the client can show elicitation forms
	ui           bool // the client renders MCP Apps
}

const (
	appURI  = "ui://actp/task"
	appMIME = "text/html;profile=mcp-app"
	uiExt   = "io.modelcontextprotocol/ui"
	maxWait = 10 * time.Minute
)

var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const instructions = `actp hands tasks to coding agents on other machines. Call agents_list to see them, as agent@remote, with their workspaces (actp://name). Start work with task_start; the remote agent has none of your context, so write a prompt that stands alone: the goal, the files, what you know, what done looks like, and what not to do (say "do not push" unless asked). Tasks run for minutes: call task_wait with timeout_seconds near 50 until the state is done, failed or cancelled. For a follow-up in the same conversation, pass the session_id to task_start. State "waiting" means a person must answer a permission prompt: tell the user, keep waiting, and never try to get around a denial. Use task_transcript only when the final message is not enough.`

// Serve runs the MCP server on in and out until in closes.
func Serve(ctx context.Context, opts Options, in io.Reader, out io.Writer) error {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.Permissions == "" {
		opts.Permissions = "auto_deny"
	}
	if opts.MaxConcurrent == 0 {
		opts.MaxConcurrent = 4
	}
	if opts.MaxDepth == 0 {
		opts.MaxDepth = 2
	}
	if opts.DefaultWait == 0 {
		opts.DefaultWait = 50 * time.Second
	}
	if opts.KeepFinished == 0 {
		opts.KeepFinished = time.Hour
	}
	if opts.PromptTimeout == 0 {
		opts.PromptTimeout = 10 * time.Minute
	}
	if opts.WebhookDelays == nil {
		opts.WebhookDelays = webhookDelays
	}
	if opts.ClientName == "" {
		opts.ClientName = "actp mcp"
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &Server{
		opts: opts, log: opts.Logger, out: jsonrpc.NewWriter(out), ctx: ctx,
		httpClient: opts.HTTPClient, hookClient: opts.WebhookClient,
		tasks: map[string]*task{}, sessions: map[string]*session{},
		inflight: map[string]context.CancelFunc{}, clientWait: map[string]chan *jsonrpc.Message{},
	}
	if s.httpClient == nil {
		s.httpClient = tlspolicy.Client()
	}
	if s.hookClient == nil {
		s.hookClient = webhookClient(false)
	}
	go s.janitor()
	defer s.closeAll()
	// When the client closes stdin, answer what it already asked, for a while.
	defer func() {
		done := make(chan struct{})
		go func() { s.requests.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}()

	r := jsonrpc.NewReader(in)
	for {
		m, raw, err := r.Read()
		if err != nil {
			if m == nil && raw != nil {
				s.log.Warn("skipping a line that is not JSON-RPC")
				_ = s.out.Write(jsonrpc.NewError(json.RawMessage("null"), -32700, "Parse error", nil))
				continue
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch m.Kind() {
		case jsonrpc.KindRequest:
			if m.Method == "tools/call" {
				s.startRequest(m) // may run for minutes
				continue
			}
			result, rpcErr := s.handle(s.ctx, m)
			if rpcErr != nil {
				_ = s.out.Write(jsonrpc.NewError(m.ID, rpcErr.Code, rpcErr.Message, nil))
			} else {
				_ = s.out.Write(jsonrpc.NewResult(m.ID, result))
			}
		case jsonrpc.KindNotification:
			s.notification(m)
		case jsonrpc.KindResponse:
			s.mu.Lock()
			ch := s.clientWait[m.IDKey()]
			delete(s.clientWait, m.IDKey())
			s.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}
}

func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		sess.link.close()
	}
}

// janitor forgets finished tasks and closes idle sessions after keep_finished.
func (s *Server) janitor() {
	every := min(time.Minute, max(s.opts.KeepFinished/2, 50*time.Millisecond))
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		cutoff := time.Now().Add(-s.opts.KeepFinished)
		s.mu.Lock()
		for id, t := range s.tasks {
			if !t.active() && t.ended.Before(cutoff) {
				delete(s.tasks, id)
			}
		}
		for id, sess := range s.sessions {
			if !sess.busy && sess.lastUsed.Before(cutoff) {
				sess.link.close()
				delete(s.sessions, id)
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) notification(m *jsonrpc.Message) {
	if m.Method != "notifications/cancelled" {
		return
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	_ = json.Unmarshal(m.Params, &p)
	s.mu.Lock()
	cancel := s.inflight[string(p.RequestID)]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) startRequest(m *jsonrpc.Message) {
	ctx, cancel := context.WithCancel(s.ctx)
	key := m.IDKey()
	s.mu.Lock()
	s.inflight[key] = cancel
	s.mu.Unlock()
	s.requests.Add(1)
	go func() {
		defer s.requests.Done()
		defer func() {
			s.mu.Lock()
			delete(s.inflight, key)
			s.mu.Unlock()
			cancel()
		}()
		result, rpcErr := s.handle(ctx, m)
		if ctx.Err() != nil && s.ctx.Err() == nil {
			return // the client cancelled the request: no answer (MCP)
		}
		if rpcErr != nil {
			_ = s.out.Write(jsonrpc.NewError(m.ID, rpcErr.Code, rpcErr.Message, nil))
			return
		}
		_ = s.out.Write(jsonrpc.NewResult(m.ID, result))
	}()
}

func (s *Server) handle(ctx context.Context, m *jsonrpc.Message) (any, *jsonrpc.Error) {
	switch m.Method {
	case "initialize":
		return s.initialize(m.Params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.tools()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid params"}
		}
		if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
			p.Arguments = json.RawMessage("{}")
		}
		return s.callTool(ctx, p.Name, p.Arguments)
	case "resources/list":
		return map[string]any{"resources": []any{map[string]any{
			"uri": appURI, "name": "actp task", "mimeType": appMIME,
			"description": "A live view of an actp task, with buttons for permission prompts.",
		}}}, nil
	case "resources/templates/list":
		return map[string]any{"resourceTemplates": []any{}}, nil
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.URI != appURI {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown resource: " + p.URI}
		}
		return map[string]any{"contents": []any{map[string]any{
			"uri": appURI, "mimeType": appMIME, "text": appHTML,
			"_meta": map[string]any{"ui": map[string]any{"csp": map[string]any{"connectDomains": []string{}, "resourceDomains": []string{}}}},
		}}}, nil
	case "prompts/list":
		return map[string]any{"prompts": []any{}}, nil
	}
	return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "Method not found"}
}

func (s *Server) initialize(params json.RawMessage) any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Elicitation  json.RawMessage            `json:"elicitation"`
			Extensions   map[string]json.RawMessage `json:"extensions"`
			Experimental map[string]json.RawMessage `json:"experimental"`
		} `json:"capabilities"`
	}
	_ = json.Unmarshal(params, &p)
	version := protocolVersions[0]
	for _, v := range protocolVersions {
		if v == p.ProtocolVersion {
			version = v
		}
	}
	s.mu.Lock()
	s.elicitation = len(p.Capabilities.Elicitation) > 0 && string(p.Capabilities.Elicitation) != "null"
	_, ext := p.Capabilities.Extensions[uiExt]
	_, exp := p.Capabilities.Experimental[uiExt]
	s.ui = ext || exp
	s.mu.Unlock()
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}, "resources": map[string]any{}},
		"serverInfo":      map[string]any{"name": "actp", "title": "actp remote agents", "version": s.opts.Version},
		"instructions":    instructions,
	}
}

// permissionMode is the configured mode after falling back to what the
// client supports: app → forward → auto_deny.
func (s *Server) permissionMode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	mode := s.opts.Permissions
	if mode == "app" && !s.ui {
		mode = "forward"
	}
	if mode == "forward" && !s.elicitation {
		mode = "auto_deny"
	}
	return mode
}

func (s *Server) tools() []any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	obj := func(props map[string]any, required ...string) map[string]any {
		o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			o["required"] = required
		}
		return o
	}
	s.mu.Lock()
	ui := s.ui
	s.mu.Unlock()
	withApp := func(t map[string]any) map[string]any {
		if ui {
			t["_meta"] = map[string]any{"ui": map[string]any{"resourceUri": appURI}, "ui/resourceUri": appURI}
		}
		return t
	}
	tools := []any{
		map[string]any{
			"name":        "agents_list",
			"title":       "List remote agents",
			"description": "List the coding agents you can hand tasks to, as agent@remote, with their status (ready, auth_required, unavailable, unknown) and the workspaces (actp://name) each may work in.",
			"inputSchema": obj(map[string]any{"remote": str("Only this saved remote.")}),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": true},
		},
		withApp(map[string]any{
			"name":  "task_start",
			"title": "Start a task on a remote agent",
			"description": "Send a prompt to a coding agent on another machine. Returns a task_id at once; with wait_seconds, also the result if the turn ends in time. " +
				"The remote agent has none of your context: write a prompt that stands alone. Pass session_id to continue an earlier conversation with the same agent.",
			"inputSchema": obj(map[string]any{
				"agent":        str("The agent, as agent@remote from agents_list."),
				"prompt":       str("The task, written so it stands alone."),
				"workspace":    str("Workspace to work in, as actp://name. Default: the token's default workspace."),
				"session_id":   str("Continue this session instead of starting a new one."),
				"mode":         str("Session mode to switch to first, if the agent offers it."),
				"model":        str("Model to switch to first, if the agent offers it."),
				"wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": int(maxWait / time.Second), "description": "Wait up to this long for the turn to end before returning. Default 0."},
				"webhook": obj(map[string]any{
					"url":    str("Public HTTPS URL that gets {\"event\": \"done\"|\"waiting\", \"task_id\"} pings."),
					"secret": str("Signs each ping: X-Actp-Signature is sha256=HMAC(secret, timestamp + \".\" + body)."),
				}, "url"),
			}, "agent", "prompt"),
			"annotations": map[string]any{"destructiveHint": true, "openWorldHint": true},
		}),
		withApp(map[string]any{
			"name":        "task_wait",
			"title":       "Wait for a task",
			"description": "Wait until the task's state changes or the timeout passes. Returns the state (running, waiting, done, failed, cancelled), a progress note while it runs, and the final message and summary once it has ended.",
			"inputSchema": obj(map[string]any{
				"task_id":         str("The task."),
				"timeout_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": int(maxWait / time.Second), "description": fmt.Sprintf("Longest wait. Default %d. 0 returns at once.", int(s.opts.DefaultWait/time.Second))},
			}, "task_id"),
			"annotations": map[string]any{"readOnlyHint": true},
		}),
		map[string]any{
			"name":        "task_cancel",
			"title":       "Stop a task",
			"description": "Stop a running task. The agent ends its turn; the session stays usable for follow-ups.",
			"inputSchema": obj(map[string]any{"task_id": str("The task.")}, "task_id"),
			"annotations": map[string]any{"destructiveHint": false, "idempotentHint": true},
		},
		map[string]any{
			"name":        "task_transcript",
			"title":       "Read a task transcript",
			"description": "Read what the agent did, a page at a time. detail: messages (default; prompt and answers), tools (adds tool calls and permission prompts) or full (adds thoughts and plans).",
			"inputSchema": obj(map[string]any{
				"task_id": str("The task."),
				"cursor":  str("next_cursor from the previous page."),
				"detail":  map[string]any{"type": "string", "enum": []string{"messages", "tools", "full"}},
			}, "task_id"),
			"annotations": map[string]any{"readOnlyHint": true},
		},
	}
	if s.permissionMode() == "app" {
		tools = append(tools, map[string]any{
			"name":        "task_reply",
			"title":       "Answer a permission prompt",
			"description": "Answer a permission prompt of a waiting task. For the actp task view only.",
			"inputSchema": obj(map[string]any{
				"task_id":    str("The task."),
				"request_id": str("waiting_for.request_id of the task."),
				"answer":     str("An option id from waiting_for.options, or allow or deny."),
			}, "task_id", "request_id", "answer"),
			"_meta": map[string]any{"ui": map[string]any{"resourceUri": appURI, "visibility": []string{"app"}}},
		})
	}
	return tools
}

func (s *Server) callTool(ctx context.Context, name string, args json.RawMessage) (any, *jsonrpc.Error) {
	var (
		v   any
		err error
	)
	switch name {
	case "agents_list":
		var a struct {
			Remote string `json:"remote"`
		}
		if err = decode(args, &a); err == nil {
			agents, errs := s.listAgents(ctx, a.Remote)
			out := map[string]any{"agents": agents}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			v = out
		}
	case "task_start":
		v, err = s.taskStart(ctx, args)
	case "task_wait":
		v, err = s.taskWait(ctx, args)
	case "task_cancel":
		v, err = s.taskCancel(args)
	case "task_transcript":
		v, err = s.taskTranscript(args)
	case "task_reply":
		if s.permissionMode() != "app" {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool: " + name}
		}
		v, err = s.taskReply(args)
	default:
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool: " + name}
	}
	if err != nil {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": err.Error()}}, "isError": true}, nil
	}
	text, _ := json.Marshal(v)
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": string(text)}}, "structuredContent": v}, nil
}

func decode(args json.RawMessage, v any) error {
	d := json.NewDecoder(strings.NewReader(string(args)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	return nil
}

type startArgs struct {
	Agent     string `json:"agent"`
	Prompt    string `json:"prompt"`
	Workspace string `json:"workspace"`
	SessionID string `json:"session_id"`
	Mode      string `json:"mode"`
	Model     string `json:"model"`
	Wait      int    `json:"wait_seconds"`
	Webhook   *struct {
		URL    string `json:"url"`
		Secret string `json:"secret"`
	} `json:"webhook"`
}

func (s *Server) taskStart(ctx context.Context, raw json.RawMessage) (any, error) {
	var a startArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	agentID, remoteName, ok := strings.Cut(a.Agent, "@")
	if !ok || agentID == "" || remoteName == "" {
		return nil, errors.New("agent must be agent@remote, as agents_list shows it")
	}
	if strings.TrimSpace(a.Prompt) == "" {
		return nil, errors.New("prompt is empty")
	}
	if !s.agentOffered(a.Agent) {
		return nil, fmt.Errorf("agent %s is not offered here; call agents_list", a.Agent)
	}
	r, ok := s.remote(remoteName)
	if !ok {
		return nil, fmt.Errorf("no saved remote %q; call agents_list", remoteName)
	}
	if s.opts.Depth >= s.opts.MaxDepth {
		return nil, fmt.Errorf("depth limit reached: this agent is already %d steps down a chain of delegated agents (mcp.max_depth is %d). Do the work yourself or report back", s.opts.Depth, s.opts.MaxDepth)
	}
	var hook *webhook
	if a.Webhook != nil {
		if !s.opts.Webhooks {
			return nil, errors.New("webhooks are turned off (mcp.webhooks); poll with task_wait")
		}
		if err := checkWebhook(a.Webhook.URL, s.opts.WebhookHosts, s.opts.AllowPrivateWebhooks); err != nil {
			return nil, err
		}
		hook = &webhook{url: a.Webhook.URL, secret: a.Webhook.Secret}
	}
	a.Workspace = normalizeWorkspace(a.Workspace)

	// Reserve a slot and, for a follow-up, the session.
	s.mu.Lock()
	active := s.starting
	for _, t := range s.tasks {
		if t.active() {
			active++
		}
	}
	if active >= s.opts.MaxConcurrent {
		s.mu.Unlock()
		return nil, fmt.Errorf("too many tasks running (mcp.max_concurrent is %d); wait for one to end", s.opts.MaxConcurrent)
	}
	var sess *session
	if a.SessionID != "" {
		sess = s.sessions[a.SessionID]
		if sess != nil && sess.link.closed() {
			delete(s.sessions, a.SessionID)
			sess = nil
		}
		if sess != nil {
			if sess.agent != a.Agent {
				s.mu.Unlock()
				return nil, fmt.Errorf("session %s belongs to %s, not %s", a.SessionID, sess.agent, a.Agent)
			}
			if sess.busy {
				s.mu.Unlock()
				return nil, errors.New("a turn is already running in this session; wait for it to end, or start a new session")
			}
			if a.Workspace != "" && a.Workspace != sess.workspace {
				s.mu.Unlock()
				return nil, fmt.Errorf("session %s works in %s; start a new session for %s", a.SessionID, sess.workspace, a.Workspace)
			}
			sess.busy = true
		}
	}
	s.starting++
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		s.starting--
		s.mu.Unlock()
	}

	if sess == nil {
		var err error
		sess, err = s.openSession(ctx, r, agentID, a)
		if err != nil {
			release()
			return nil, err
		}
	}
	fail := func(err error) (any, error) {
		s.mu.Lock()
		sess.busy = false
		sess.lastUsed = time.Now()
		s.mu.Unlock()
		release()
		return nil, err
	}
	setupCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if a.Mode != "" {
		if _, err := sess.link.call(setupCtx, "session/set_mode", map[string]any{"sessionId": sess.id, "modeId": a.Mode}); err != nil {
			return fail(fmt.Errorf("could not switch to mode %q: %w", a.Mode, err))
		}
	}
	if a.Model != "" {
		if _, err := sess.link.call(setupCtx, "session/set_model", map[string]any{"sessionId": sess.id, "modelId": a.Model}); err != nil {
			return fail(fmt.Errorf("could not switch to model %q: %w", a.Model, err))
		}
	}

	s.mu.Lock()
	t := newTask(newID("t_"), sess, a.Prompt)
	t.hook = hook
	s.tasks[t.id] = t
	sess.current = t
	sess.lastUsed = time.Now()
	s.starting--
	s.mu.Unlock()
	s.log.Info("task started", "task", t.id, "agent", a.Agent, "session", sess.id)
	go s.runTurn(t, a.Prompt)

	wait := min(time.Duration(a.Wait)*time.Second, maxWait)
	if wait > 0 {
		snap, err := s.wait(ctx, t, wait)
		if errors.Is(err, context.Canceled) && s.ctx.Err() == nil {
			s.cancelTask(t) // the client gave up on task_start: stop the task too
		}
		return snap, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return t.snapshot(), nil
}

func normalizeWorkspace(w string) string {
	w = strings.TrimSpace(w)
	if w == "" || strings.HasPrefix(w, "actp://") {
		return w
	}
	return "actp://" + w
}

// openSession opens a link and creates or loads the session on it.
func (s *Server) openSession(ctx context.Context, r Remote, agentID string, a startArgs) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ws := a.Workspace
	if ws == "" {
		var err error
		if ws, err = s.defaultWorkspace(ctx, r, agentID); err != nil {
			return nil, err
		}
	}
	bopts := bridge.Options{Agent: agentID, BaseURL: r.URL, Token: r.Token, ClientName: s.opts.ClientName, Logger: s.log}
	if s.opts.Bridge != nil {
		s.opts.Bridge(&bopts)
	}
	sess := &session{agent: a.Agent, workspace: ws, busy: true, lastUsed: time.Now()}
	sess.link = openLink(bopts, func(m *jsonrpc.Message) { s.onNotify(sess, m) }, func(m *jsonrpc.Message) { s.onAgentRequest(sess, m) })
	fail := func(what string, err error) (*session, error) {
		sess.link.close()
		var re *jsonrpc.Error
		if errors.As(err, &re) {
			return nil, fmt.Errorf("%s: %s", what, re.Message)
		}
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if _, err := sess.link.call(ctx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo":         map[string]any{"name": "actp-mcp", "version": s.opts.Version},
	}); err != nil {
		return fail("could not reach "+a.Agent, err)
	}
	if a.SessionID != "" {
		sess.id = a.SessionID
		s.mu.Lock()
		sess.loading = true
		s.mu.Unlock()
		_, err := sess.link.call(ctx, "session/load", map[string]any{"sessionId": a.SessionID, "cwd": ws, "mcpServers": []any{}})
		s.mu.Lock()
		sess.loading = false
		s.mu.Unlock()
		if err != nil {
			return fail("could not load session "+a.SessionID, err)
		}
	} else {
		res, err := sess.link.call(ctx, "session/new", map[string]any{"cwd": ws, "mcpServers": []any{}})
		if err != nil {
			return fail("could not start a session", err)
		}
		var p struct {
			SessionID string `json:"sessionId"`
		}
		if json.Unmarshal(res, &p) != nil || p.SessionID == "" {
			return fail("could not start a session", errors.New("the agent sent no session id"))
		}
		sess.id = p.SessionID
	}
	s.mu.Lock()
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	return sess, nil
}

// runTurn sends the prompt and records how the turn ended.
func (s *Server) runTurn(t *task, prompt string) {
	sess := t.sess
	res, err := sess.link.call(s.ctx, "session/prompt", map[string]any{
		"sessionId": sess.id,
		"prompt":    []any{map[string]any{"type": "text", "text": prompt}},
	})
	s.mu.Lock()
	switch {
	case err != nil:
		t.err = err.Error()
		var re *jsonrpc.Error
		if errors.As(err, &re) {
			t.err = re.Message
		}
		if t.cancelled {
			t.setState(stateCancelled)
		} else {
			t.setState(stateFailed)
		}
		if sess.link.closed() {
			delete(s.sessions, sess.id)
		}
	default:
		var p struct {
			StopReason string `json:"stopReason"`
		}
		_ = json.Unmarshal(res, &p)
		t.stop = p.StopReason
		if p.StopReason == "cancelled" {
			t.setState(stateCancelled)
		} else {
			t.setState(stateDone)
		}
	}
	sess.current = nil
	sess.busy = false
	sess.lastUsed = time.Now()
	hook := t.hook
	s.mu.Unlock()
	s.log.Info("task ended", "task", t.id, "state", t.state, "stop", t.stop)
	if hook != nil {
		hook.ping(s.ctx, s.hookClient, s.opts.WebhookDelays, s.log, "done", t.id)
	}
}

func (s *Server) onNotify(sess *session, m *jsonrpc.Message) {
	if m.Method != "session/update" {
		return
	}
	var p struct {
		Update json.RawMessage `json:"update"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.loading || sess.current == nil {
		return
	}
	sess.current.update(p.Update)
}

func (s *Server) onAgentRequest(sess *session, m *jsonrpc.Message) {
	switch m.Method {
	case "session/request_permission":
		sess.link.reply(s.permission(sess, m))
	case "elicitation/create", "session/elicitation":
		sess.link.reply(jsonrpc.NewResult(m.ID, map[string]any{"action": "decline"}))
	default:
		sess.link.reply(jsonrpc.NewError(m.ID, jsonrpc.CodeMethodNotFound, "Method not found", nil))
	}
}

// permission answers a permission prompt by mcp.permissions (docs/mcp.md section 5).
func (s *Server) permission(sess *session, m *jsonrpc.Message) *jsonrpc.Message {
	var p struct {
		ToolCall struct {
			Title string `json:"title"`
		} `json:"toolCall"`
		Options []struct {
			OptionID string `json:"optionId"`
			Name     string `json:"name"`
			Kind     string `json:"kind"`
		} `json:"options"`
	}
	_ = json.Unmarshal(m.Params, &p)
	opts := make([]option, 0, len(p.Options))
	for _, o := range p.Options {
		opts = append(opts, option{ID: o.OptionID, Name: o.Name, Kind: o.Kind})
	}
	title := p.ToolCall.Title
	if title == "" {
		title = "an action"
	}
	selected := func(id, how string) *jsonrpc.Message {
		s.mu.Lock()
		if t := sess.current; t != nil {
			text := how
			for _, o := range opts {
				if o.ID == id {
					text += ": " + o.Name
				}
			}
			if id == "" {
				text += ": cancelled"
			}
			t.add(event{Kind: "permission", Title: title, Text: text})
		}
		s.mu.Unlock()
		if id == "" {
			return jsonrpc.NewResult(m.ID, map[string]any{"outcome": map[string]any{"outcome": "cancelled"}})
		}
		return jsonrpc.NewResult(m.ID, map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": id}})
	}

	mode := s.permissionMode()
	switch mode {
	case "auto_allow":
		return selected(pick(opts, "allow_once", "allow_always"), "auto_allow")
	case "auto_deny":
		return selected(pick(opts, "reject_once", "reject_always"), "auto_deny")
	}

	// forward or app: a person decides, one prompt at a time per session.
	sess.permMu.Lock()
	defer sess.permMu.Unlock()
	s.mu.Lock()
	t := sess.current
	if t == nil || !t.active() || t.cancelled {
		s.mu.Unlock()
		return selected("", mode)
	}
	s.nextPrompt++
	pend := &pending{RequestID: "p" + strconv.Itoa(s.nextPrompt), Title: title, Options: opts, answer: make(chan string, 1)}
	t.pending = pend
	t.setState(stateWaiting)
	hook := t.hook
	s.mu.Unlock()
	if hook != nil {
		hook.ping(s.ctx, s.hookClient, s.opts.WebhookDelays, s.log, "waiting", t.id)
	}
	if mode == "forward" {
		go s.elicit(t, pend)
	}
	var answer string
	select {
	case answer = <-pend.answer:
	case <-time.After(s.opts.PromptTimeout):
	case <-sess.link.done:
	case <-s.ctx.Done():
	}
	s.mu.Lock()
	if t.pending == pend {
		t.pending = nil
	}
	if t.state == stateWaiting {
		t.setState(stateRunning)
	}
	s.mu.Unlock()
	return selected(answer, mode)
}

// pick returns the first option of the first kind present, or "".
func pick(opts []option, kinds ...string) string {
	for _, k := range kinds {
		for _, o := range opts {
			if o.Kind == k {
				return o.ID
			}
		}
	}
	return ""
}

// elicit asks the client's user through MCP elicitation.
func (s *Server) elicit(t *task, p *pending) {
	ids := make([]string, 0, len(p.Options))
	names := make([]string, 0, len(p.Options))
	for _, o := range p.Options {
		ids = append(ids, o.ID)
		names = append(names, o.Name)
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.opts.PromptTimeout)
	defer cancel()
	res, err := s.clientCall(ctx, "elicitation/create", map[string]any{
		"message": fmt.Sprintf("%s (task %s) asks for permission: %s", t.agent, t.id, p.Title),
		"requestedSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"decision": map[string]any{"type": "string", "title": "Decision", "enum": ids, "enumNames": names},
			},
			"required": []string{"decision"},
		},
	})
	answer := ""
	if err == nil {
		var r struct {
			Action  string `json:"action"`
			Content struct {
				Decision string `json:"decision"`
			} `json:"content"`
		}
		_ = json.Unmarshal(res, &r)
		switch r.Action {
		case "accept":
			for _, id := range ids {
				if id == r.Content.Decision {
					answer = id
				}
			}
		case "decline":
			answer = pick(p.Options, "reject_once", "reject_always")
		}
	}
	select {
	case p.answer <- answer:
	default:
	}
}

// clientCall sends a request to the MCP client and waits for its answer.
func (s *Server) clientCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	s.mu.Lock()
	s.nextClientID++
	id, _ := json.Marshal("actp-" + strconv.Itoa(s.nextClientID))
	ch := make(chan *jsonrpc.Message, 1)
	s.clientWait[string(id)] = ch
	s.mu.Unlock()
	forget := func() {
		s.mu.Lock()
		delete(s.clientWait, string(id))
		s.mu.Unlock()
	}
	m, err := jsonrpc.NewRequest(id, method, params)
	if err == nil {
		err = s.out.Write(m)
	}
	if err != nil {
		forget()
		return nil, err
	}
	select {
	case r := <-ch:
		if r.Error != nil {
			return nil, r.Error
		}
		return r.Result, nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
}

func (s *Server) task(id string) (*task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tasks[id]
	if t == nil {
		return nil, fmt.Errorf("no task %q (finished tasks are kept for %s)", id, s.opts.KeepFinished)
	}
	return t, nil
}

// wait blocks until the task's state changes, it ends, or d passes.
func (s *Server) wait(ctx context.Context, t *task, d time.Duration) (snapshot, error) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	s.mu.Lock()
	initial := t.state
	for t.active() && t.state == initial {
		ch := t.changed
		s.mu.Unlock()
		select {
		case <-ch:
		case <-timer.C:
			s.mu.Lock()
			snap := t.snapshot()
			s.mu.Unlock()
			return snap, nil
		case <-ctx.Done():
			s.mu.Lock()
			snap := t.snapshot()
			s.mu.Unlock()
			return snap, ctx.Err()
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	return t.snapshot(), nil
}

func (s *Server) taskWait(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		TaskID  string `json:"task_id"`
		Timeout *int   `json:"timeout_seconds"`
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	t, err := s.task(a.TaskID)
	if err != nil {
		return nil, err
	}
	d := s.opts.DefaultWait
	if a.Timeout != nil {
		d = min(time.Duration(max(*a.Timeout, 0))*time.Second, maxWait)
	}
	snap, err := s.wait(ctx, t, d)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// cancelTask asks the agent to stop the turn and cancels a waiting prompt.
func (s *Server) cancelTask(t *task) {
	s.mu.Lock()
	if !t.active() {
		s.mu.Unlock()
		return
	}
	t.cancelled = true
	if t.pending != nil {
		select {
		case t.pending.answer <- "":
		default:
		}
	}
	sess := t.sess
	s.mu.Unlock()
	_ = sess.link.notify("session/cancel", map[string]any{"sessionId": sess.id})
}

func (s *Server) taskCancel(raw json.RawMessage) (any, error) {
	var a struct {
		TaskID string `json:"task_id"`
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	t, err := s.task(a.TaskID)
	if err != nil {
		return nil, err
	}
	s.cancelTask(t)
	// Give the agent a moment to end the turn, so the answer shows it.
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		if !t.active() || time.Now().After(deadline) {
			defer s.mu.Unlock()
			return t.snapshot(), nil
		}
		ch := t.changed
		s.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(time.Until(deadline)):
		}
	}
}

func (s *Server) taskTranscript(raw json.RawMessage) (any, error) {
	var a struct {
		TaskID string `json:"task_id"`
		Cursor string `json:"cursor"`
		Detail string `json:"detail"`
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if a.Detail == "" {
		a.Detail = "messages"
	}
	if detailKinds[a.Detail] == nil {
		return nil, errors.New("detail must be messages, tools or full")
	}
	cursor := 0
	if a.Cursor != "" {
		n, err := strconv.Atoi(a.Cursor)
		if err != nil || n < 0 {
			return nil, errors.New("invalid cursor")
		}
		cursor = n
	}
	t, err := s.task(a.TaskID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	events, next, more := t.transcript(cursor, a.Detail)
	if events == nil {
		events = []event{}
	}
	return map[string]any{"task_id": t.id, "state": t.state, "events": events, "next_cursor": strconv.Itoa(next), "more": more}, nil
}

func (s *Server) taskReply(raw json.RawMessage) (any, error) {
	var a struct {
		TaskID    string `json:"task_id"`
		RequestID string `json:"request_id"`
		Answer    string `json:"answer"`
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	t, err := s.task(a.TaskID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := t.pending
	if p == nil || p.RequestID != a.RequestID {
		return nil, errors.New("that prompt is no longer waiting")
	}
	answer := ""
	switch a.Answer {
	case "allow":
		answer = pick(p.Options, "allow_once", "allow_always")
	case "deny":
		answer = pick(p.Options, "reject_once", "reject_always")
	default:
		for _, o := range p.Options {
			if o.ID == a.Answer {
				answer = o.ID
			}
		}
		if answer == "" {
			return nil, fmt.Errorf("answer must be allow, deny or an option id")
		}
	}
	select {
	case p.answer <- answer:
	default:
		return nil, errors.New("that prompt was already answered")
	}
	return map[string]any{"task_id": t.id, "answered": true}, nil
}

func newID(prefix string) string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
