package mcp

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fc00::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false,
		"64:ff9b::a00:1": false, "2002:a00:1::": false, "224.0.0.1": false, "255.255.255.255": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestCheckWebhook(t *testing.T) {
	ok := []string{"https://hooks.example.com/x", "https://8.8.8.8/x"}
	bad := []string{"http://hooks.example.com/x", "https://127.0.0.1/", "https://[::1]/", "https://u:p@hooks.example.com/", "not a url", "https:///nohost"}
	for _, u := range ok {
		if err := checkWebhook(u, nil, false); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if err := checkWebhook(u, nil, false); err == nil {
			t.Errorf("%s was accepted", u)
		}
	}
	if err := checkWebhook("https://other.example.com/", []string{"hooks.example.com"}, false); err == nil || !strings.Contains(err.Error(), "webhook_hosts") {
		t.Errorf("host outside the allowlist: %v", err)
	}
	if err := checkWebhook("https://HOOKS.example.com/", []string{"hooks.example.com"}, false); err != nil {
		t.Errorf("allowlist is case-sensitive: %v", err)
	}
}

func TestSign(t *testing.T) {
	got := sign("secret", "1700000000", []byte(`{"event":"done","task_id":"t_1"}`))
	if !strings.HasPrefix(got, "sha256=") || len(got) != len("sha256=")+64 {
		t.Fatalf("sign: %s", got)
	}
	if got == sign("other", "1700000000", []byte(`{"event":"done","task_id":"t_1"}`)) {
		t.Fatal("the secret does not change the signature")
	}
}

func chunk(kind, text string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"sessionUpdate": kind, "content": map[string]any{"type": "text", "text": text}})
	return b
}

func TestTaskUpdatesAndTranscript(t *testing.T) {
	tk := newTask("t_1", &session{id: "s1", agent: "a@r", workspace: "actp://w"}, "do it")
	tk.update(chunk("agent_thought_chunk", "thinking "))
	tk.update(chunk("agent_thought_chunk", "more"))
	tk.update(json.RawMessage(`{"sessionUpdate":"tool_call","toolCallId":"c1","title":"Edit x","kind":"edit","locations":[{"path":"/w/x.go"}]}`))
	tk.update(json.RawMessage(`{"sessionUpdate":"tool_call_update","toolCallId":"c1","content":[{"type":"diff","path":"/w/y.go"}]}`))
	tk.update(json.RawMessage(`{"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed"}`))
	tk.update(json.RawMessage(`{"sessionUpdate":"tool_call","toolCallId":"c2","title":"Edit z","kind":"edit","content":[{"type":"diff","path":"/w/z.go"}]}`))
	tk.update(json.RawMessage(`{"sessionUpdate":"tool_call_update","toolCallId":"c2","status":"failed"}`))
	tk.update(chunk("agent_message_chunk", "Hello "))
	tk.update(chunk("agent_message_chunk", "world"))

	events, next, more := tk.transcript(0, "full")
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind)
	}
	if strings.Join(kinds, ",") != "prompt,thought,tool_call,tool_update,tool_call,tool_update,message" || more {
		t.Fatalf("kinds %v more %v", kinds, more)
	}
	if events[1].Text != "thinking more" || events[6].Text != "Hello world" {
		t.Fatalf("chunks not merged: %+v", events)
	}
	// The running message may still grow, so the cursor stays on it.
	if next != events[6].Seq {
		t.Fatalf("next %d, want %d", next, events[6].Seq)
	}
	tk.update(chunk("agent_message_chunk", "!"))
	again, _, _ := tk.transcript(next, "messages")
	if len(again) != 1 || again[0].Text != "Hello world!" {
		t.Fatalf("re-read: %+v", again)
	}

	tk.stop = "end_turn"
	tk.setState(stateDone)
	snap := tk.snapshot()
	if snap.Message != "Hello world!" || snap.Summary.ToolCalls != 2 || strings.Join(snap.Summary.FilesChanged, ",") != "/w/x.go,/w/y.go" {
		t.Fatalf("snapshot %+v %+v", snap, snap.Summary)
	}
	if _, next, _ := tk.transcript(0, "full"); next != events[6].Seq+1 {
		t.Fatalf("an ended task still re-reads its last event: next %d", next)
	}
}

func TestTranscriptPages(t *testing.T) {
	tk := newTask("t_1", &session{}, "go")
	for i := 0; i < 120; i++ {
		tk.update(json.RawMessage(`{"sessionUpdate":"tool_call","toolCallId":"c` + string(rune('a'+i%26)) + `","title":"step"}`))
	}
	seen, cursor := 0, 0
	for pages := 0; ; pages++ {
		events, next, more := tk.transcript(cursor, "tools")
		seen += len(events)
		cursor = next
		if !more {
			break
		}
		if pages > 5 {
			t.Fatal("paging does not end")
		}
	}
	if seen != 121 {
		t.Fatalf("saw %d events, want 121", seen)
	}
}
