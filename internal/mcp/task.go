package mcp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Task states (docs/mcp.md section 3).
const (
	stateRunning   = "running"
	stateWaiting   = "waiting"
	stateDone      = "done"
	stateFailed    = "failed"
	stateCancelled = "cancelled"
)

const (
	maxEvents      = 4000      // per task; older events are dropped
	maxEventText   = 64 << 10  // per event
	maxMessageText = 16 << 10  // final message in a task result; the rest is in the transcript
	transcriptPage = 50        // events per task_transcript page
	maxPageBytes   = 256 << 10 // per task_transcript page
)

// session is one ACP session on a remote agent, with its own link.
type session struct {
	id        string // ACP sessionId
	agent     string // agent@remote
	workspace string
	link      *link
	current   *task // the running turn, if any
	busy      bool  // a task_start is setting up or running a turn
	loading   bool  // session/load is replaying history: ignore updates
	lastUsed  time.Time
	permMu    sync.Mutex // one permission prompt at a time
}

// task is one turn: a prompt and everything the agent did until it ended.
type task struct {
	id        string
	sess      *session
	agent     string
	workspace string
	state     string
	started   time.Time
	ended     time.Time
	stop      string
	err       string
	message   strings.Builder
	toolCalls map[string]bool
	files     map[string]map[string]bool // tool call id → paths it touches
	failed    map[string]bool            // tool calls that failed: their files do not count
	lastTool  string
	events    []event
	dropped   int // events dropped from the front
	pending   *pending
	hook      *webhook
	changed   chan struct{} // closed and replaced on every state change
	cancelled bool
}

// event is one entry in a task transcript.
type event struct {
	Seq        int    `json:"seq"`
	Kind       string `json:"kind"` // prompt, message, thought, tool_call, tool_update, permission, plan
	Text       string `json:"text,omitempty"`
	Title      string `json:"title,omitempty"`
	Status     string `json:"status,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	chunk      bool
}

// pending is a permission prompt waiting for a person.
type pending struct {
	RequestID string      `json:"request_id"`
	Title     string      `json:"title"`
	Options   []option    `json:"options"`
	answer    chan string // option id; "" means cancelled
}

type option struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func newTask(id string, s *session, prompt string) *task {
	t := &task{
		id: id, sess: s, agent: s.agent, workspace: s.workspace, state: stateRunning,
		started: time.Now(), toolCalls: map[string]bool{}, files: map[string]map[string]bool{}, failed: map[string]bool{},
		changed: make(chan struct{}),
	}
	t.add(event{Kind: "prompt", Text: prompt})
	return t
}

func (t *task) active() bool { return t.state == stateRunning || t.state == stateWaiting }

// setState changes the state and wakes anyone waiting on the task.
func (t *task) setState(state string) {
	if t.state == state {
		return
	}
	t.state = state
	if !t.active() && t.ended.IsZero() {
		t.ended = time.Now()
	}
	close(t.changed)
	t.changed = make(chan struct{})
}

func (t *task) add(e event) {
	if len(e.Text) > maxEventText {
		e.Text = e.Text[:maxEventText] + "…"
	}
	if e.chunk && len(t.events) > 0 {
		last := &t.events[len(t.events)-1]
		if last.chunk && last.Kind == e.Kind && len(last.Text)+len(e.Text) <= maxEventText {
			last.Text += e.Text
			return
		}
	}
	e.Seq = t.dropped + len(t.events)
	t.events = append(t.events, e)
	if len(t.events) > maxEvents {
		n := len(t.events) - maxEvents
		t.events = t.events[n:]
		t.dropped += n
	}
}

// update folds one ACP session/update into the task.
func (t *task) update(raw json.RawMessage) {
	var u struct {
		Kind    string `json:"sessionUpdate"`
		Content json.RawMessage
		ID      string `json:"toolCallId"`
		Title   string `json:"title"`
		Status  string `json:"status"`
		ToolKnd string `json:"kind"`
		Locs    []struct {
			Path string `json:"path"`
		} `json:"locations"`
		Entries []struct {
			Content string `json:"content"`
			Status  string `json:"status"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &u) != nil {
		return
	}
	switch u.Kind {
	case "agent_message_chunk", "agent_thought_chunk":
		var c struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		_ = json.Unmarshal(u.Content, &c)
		if c.Type != "text" || c.Text == "" {
			return
		}
		kind := "message"
		if u.Kind == "agent_thought_chunk" {
			kind = "thought"
		} else {
			t.message.WriteString(c.Text)
		}
		t.add(event{Kind: kind, Text: c.Text, chunk: true})
	case "tool_call", "tool_call_update":
		kind := "tool_update"
		if u.Kind == "tool_call" {
			kind = "tool_call"
			t.toolCalls[u.ID] = true
		}
		if u.Title != "" {
			t.lastTool = u.Title
		}
		paths := diffPaths(u.Content)
		if u.ToolKnd == "edit" || u.ToolKnd == "delete" || u.ToolKnd == "move" {
			for _, l := range u.Locs {
				paths = append(paths, l.Path)
			}
		}
		for _, p := range paths {
			if p == "" {
				continue
			}
			if t.files[u.ID] == nil {
				t.files[u.ID] = map[string]bool{}
			}
			t.files[u.ID][p] = true
		}
		switch u.Status {
		case "failed":
			t.failed[u.ID] = true // a refused edit sends its diff before the prompt
		case "completed":
			delete(t.failed, u.ID)
		}
		if kind == "tool_update" && u.Title == "" && u.Status == "" {
			return // content only: in the files list, not worth a line
		}
		t.add(event{Kind: kind, Title: u.Title, Status: u.Status, ToolCallID: u.ID})
	case "plan":
		var lines []string
		for _, e := range u.Entries {
			lines = append(lines, fmt.Sprintf("[%s] %s", e.Status, e.Content))
		}
		t.add(event{Kind: "plan", Text: strings.Join(lines, "\n")})
	}
}

// diffPaths returns the paths of diff entries in tool call content.
func diffPaths(raw json.RawMessage) []string {
	var items []struct {
		Type string `json:"type"`
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var paths []string
	for _, it := range items {
		if it.Type == "diff" && it.Path != "" {
			paths = append(paths, it.Path)
		}
	}
	return paths
}

// snapshot is what task_start and task_wait return.
type snapshot struct {
	TaskID     string   `json:"task_id"`
	SessionID  string   `json:"session_id"`
	Agent      string   `json:"agent"`
	Workspace  string   `json:"workspace"`
	State      string   `json:"state"`
	Elapsed    float64  `json:"elapsed_seconds"`
	Progress   string   `json:"progress,omitempty"`
	WaitingFor *pending `json:"waiting_for,omitempty"`
	StopReason string   `json:"stop_reason,omitempty"`
	Message    string   `json:"message,omitempty"`
	Summary    *summary `json:"summary,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type summary struct {
	FilesChanged []string `json:"files_changed"`
	ToolCalls    int      `json:"tool_calls"`
	Duration     float64  `json:"duration_seconds"`
}

func (t *task) snapshot() snapshot {
	s := snapshot{TaskID: t.id, SessionID: t.sess.id, Agent: t.agent, Workspace: t.workspace, State: t.state}
	end := time.Now()
	if !t.ended.IsZero() {
		end = t.ended
	}
	s.Elapsed = round(end.Sub(t.started).Seconds())
	switch t.state {
	case stateRunning:
		s.Progress = fmt.Sprintf("%d tool calls so far", len(t.toolCalls))
		if t.lastTool != "" {
			s.Progress += "; last: " + t.lastTool
		}
	case stateWaiting:
		s.WaitingFor = t.pending
		s.Progress = "waiting for a person to answer: " + t.pending.Title
	default:
		s.StopReason = t.stop
		s.Error = t.err
		msg := t.message.String()
		if len(msg) > maxMessageText {
			msg = "…(cut; the start is in task_transcript)\n" + msg[len(msg)-maxMessageText:]
		}
		s.Message = msg
		seen := map[string]bool{}
		files := []string{}
		for id, paths := range t.files {
			if t.failed[id] {
				continue
			}
			for f := range paths {
				if !seen[f] {
					seen[f] = true
					files = append(files, f)
				}
			}
		}
		sort.Strings(files)
		s.Summary = &summary{FilesChanged: files, ToolCalls: len(t.toolCalls), Duration: s.Elapsed}
	}
	return s
}

func round(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

// detailKinds says which event kinds each task_transcript detail level shows.
var detailKinds = map[string]map[string]bool{
	"messages": {"prompt": true, "message": true},
	"tools":    {"prompt": true, "message": true, "tool_call": true, "tool_update": true, "permission": true},
	"full":     {"prompt": true, "message": true, "thought": true, "tool_call": true, "tool_update": true, "permission": true, "plan": true},
}

// transcript returns a page of events from seq cursor on.
func (t *task) transcript(cursor int, detail string) (events []event, next int, more bool) {
	kinds := detailKinds[detail]
	if cursor < t.dropped {
		cursor = t.dropped
	}
	size := 0
	for i := cursor - t.dropped; i < len(t.events); i++ {
		e := t.events[i]
		next = e.Seq + 1
		if !kinds[e.Kind] {
			continue
		}
		if len(events) == transcriptPage || (len(events) > 0 && size+len(e.Text) > maxPageBytes) {
			return events, e.Seq, true
		}
		events = append(events, e)
		size += len(e.Text) + len(e.Title)
	}
	if next < cursor {
		next = cursor
	}
	// The last message or thought may still grow: read it again next time.
	if n := len(t.events); n > 0 && t.active() && t.events[n-1].chunk && next > t.events[n-1].Seq {
		next = t.events[n-1].Seq
	}
	return events, next, false
}
