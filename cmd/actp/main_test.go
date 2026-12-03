package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/varops/actp/internal/config"
	"github.com/varops/actp/internal/server"
)

func TestResolveServer(t *testing.T) {
	cfg := &config.Config{Remotes: []config.Remote{{Name: "box", URL: "https://box.example.com"}}}
	cases := map[string]string{
		"box":                        "https://box.example.com",
		"agents.example.com":         "https://agents.example.com",
		"localhost:7860":             "http://localhost:7860",
		"127.0.0.1:7860":             "http://127.0.0.1:7860",
		"[::1]:7860":                 "http://[::1]:7860",
		"http://10.0.0.2:7860/actp":  "http://10.0.0.2:7860/actp",
		"https://agents.example.com": "https://agents.example.com",
	}
	for in, want := range cases {
		if got, _ := resolveServer(cfg, in); got != want {
			t.Errorf("%s → %s, want %s", in, got, want)
		}
	}
}

func TestTokenCreateListRevoke(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "actp.yaml")
	ws := filepath.Join(dir, "site")
	_ = os.MkdirAll(ws, 0o755)
	data := "server:\n  tokens_file: " + filepath.Join(dir, "tokens.yaml") + "\n  workspaces:\n    - name: site\n      path: " + ws + "\n  agents:\n    - id: a\n      command: x\n"
	if err := os.WriteFile(cfgPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"token", "create", "--config", cfgPath, "--name", "bot", "--default-workspace", "site"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"token", "create", "--config", cfgPath, "--name", "bot"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate: %v", err)
	}
	if err := run([]string{"token", "create", "--config", cfgPath, "--name", "x", "--agents", "nope"}); err == nil {
		t.Fatal("unknown agent accepted")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.Tokens) != 1 || cfg.Server.Tokens[0].MCPServers != "remote" {
		t.Fatalf("tokens: %+v", cfg.Server.Tokens)
	}
	info, _ := os.Stat(filepath.Join(dir, "tokens.yaml"))
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("tokens file mode %v", info.Mode())
	}
	if err := run([]string{"token", "revoke", "--config", cfgPath, "bot"}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = config.Load(cfgPath)
	if len(cfg.Server.Tokens) != 0 {
		t.Fatal("token not revoked")
	}
}

func TestCheckListen(t *testing.T) {
	if checkListen(&config.Server{Listen: "127.0.0.1:1"}) != nil {
		t.Error("loopback refused")
	}
	if checkListen(&config.Server{Listen: "0.0.0.0:1"}) == nil {
		t.Error("public plain HTTP accepted")
	}
	if checkListen(&config.Server{Listen: "0.0.0.0:1", InsecureListen: true}) != nil {
		t.Error("insecure_listen ignored")
	}
}

func TestRemoteAddListRemove(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "actp.yaml")
	if err := os.WriteFile(cfgPath, []byte("remotes_file: "+filepath.Join(dir, "remotes.yaml")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"remote", "add", "box", "https://box.example.com/", "--config", cfgPath, "--token-env", "BOX_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"remote", "add", "box", "https://other", "--config", cfgPath}); err == nil {
		t.Fatal("duplicate accepted")
	}
	// Plain HTTP off loopback under the default ACROPOLIS_TLS_KEX=pq-only:
	// refused, naming the setting; on loopback, taken.
	if _, set := os.LookupEnv("ACROPOLIS_TLS_KEX"); !set {
		err := run([]string{"remote", "add", "plain", "http://agents.example.com", "--config", cfgPath, "--token-env", "X"})
		if err == nil || !strings.Contains(err.Error(), "ACROPOLIS_TLS_KEX=pq-only") {
			t.Fatalf("plain http remote: %v", err)
		}
		if err := run([]string{"remote", "add", "local", "http://127.0.0.1:7860", "--config", cfgPath, "--token-env", "X"}); err != nil {
			t.Fatal(err)
		}
		err = run([]string{"agents", "http://agents.example.com", "--config", cfgPath, "--token-env", "X"})
		if err == nil || !strings.Contains(err.Error(), "ACROPOLIS_TLS_KEX=pq-only") {
			t.Fatalf("plain http agents: %v", err)
		}
	}
	if err := run([]string{"remote", "add", "bad", "ftp://x", "--config", cfgPath}); err == nil {
		t.Fatal("bad URL accepted")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Remote("box")
	if r == nil || r.URL != "https://box.example.com" || r.TokenEnv != "BOX_TOKEN" {
		t.Fatalf("remote: %+v", r)
	}
	if got, _ := resolveServer(cfg, "box"); got != "https://box.example.com" {
		t.Fatalf("resolve: %s", got)
	}
	if err := run([]string{"remote", "remove", "box", "--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = config.Load(cfgPath)
	if cfg.Remote("box") != nil {
		t.Fatal("not removed")
	}
}

func TestCheckPublicURL(t *testing.T) {
	old := firstCheckDelay
	firstCheckDelay = 0
	defer func() { firstCheckDelay = old }()
	cfg := &config.Server{StateDir: t.TempDir(), LogDir: t.TempDir()}
	srv, err := server.New(cfg, server.Options{BaseEnv: os.Environ(), ReadOnly: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	good := httptest.NewServer(srv.Handler())
	defer good.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	defer gone.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		url string
		ok  bool
	}{{good.URL, true}, {gone.URL, false}} {
		ctx, cancel := context.WithCancel(context.Background())
		go checkPublicURL(ctx, log, srv, tc.url)
		deadline := time.Now().Add(5 * time.Second)
		for {
			if c, ok := srv.LastPublicCheck(); ok && c.OK == tc.ok && !c.At.IsZero() {
				if !tc.ok && !strings.Contains(c.Detail, "not from actp") {
					t.Fatalf("detail %q", c.Detail)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no check result", tc.url)
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	}
}
