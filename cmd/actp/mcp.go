package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/varops/actp/internal/config"
	"github.com/varops/actp/internal/mcp"
	"github.com/varops/actp/internal/tlspolicy"
)

// cmdMCP is `actp mcp`: an MCP server over stdio for remote agents (docs/mcp.md).
func cmdMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "config file with saved remotes and the mcp section")
	logFile := fs.String("log-file", "", "write logs here (stdout is MCP)")
	name := fs.String("name", "", "client name shown on the server (default: host name)")
	if err := fs.Parse(args); err != nil {
		return exitError(2)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		logger = slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	remotes := mcpRemotes(cfg, logger)
	if len(remotes) == 0 {
		fmt.Fprintln(os.Stderr, "actp: warning: no saved remotes; add one with `actp remote add`")
	}
	if *name == "" {
		host, _ := os.Hostname()
		*name = host + " (actp mcp)"
	}
	if isTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr, "actp: this is an MCP server for an MCP client: it expects JSON-RPC on stdin. Add it to a client, for example: claude mcp add actp -- actp mcp")
	}
	m := cfg.MCP
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mcp.Serve(ctx, mcp.Options{
		Remotes:       remotes,
		Agents:        m.Agents,
		Permissions:   m.Permissions,
		MaxConcurrent: m.MaxConcurrent,
		MaxDepth:      m.MaxDepth,
		Depth:         config.Depth(),
		DefaultWait:   time.Duration(m.DefaultWait),
		KeepFinished:  time.Duration(m.KeepFinished),
		PromptTimeout: time.Duration(m.PromptTimeout),
		Webhooks:      m.Webhooks == nil || *m.Webhooks,
		WebhookHosts:  m.WebhookHosts,
		Version:       version,
		ClientName:    *name,
		Logger:        logger,
	}, newCancelableReader(ctx, os.Stdin), os.Stdout)
}

// mcpRemotes are the saved remotes with their tokens. ACTP_TOKEN only counts
// when there is one remote, so a token never goes to a server it is not for.
func mcpRemotes(cfg *config.Config, log *slog.Logger) []mcp.Remote {
	var out []mcp.Remote
	envToken := strings.TrimSpace(os.Getenv("ACTP_TOKEN"))
	for i := range cfg.Remotes {
		r := &cfg.Remotes[i]
		if _, err := tlspolicy.CheckURL(r.URL); err != nil {
			log.Warn("skipping remote", "remote", r.Name, "err", err)
			continue
		}
		token := ""
		if r.TokenEnv != "" || r.TokenFile != "" || r.TokenKeychain {
			t, err := config.RemoteToken(r)
			if err != nil {
				log.Warn("no token for remote", "remote", r.Name, "err", err)
			}
			token = t
		} else if len(cfg.Remotes) == 1 {
			token = envToken
		}
		out = append(out, mcp.Remote{Name: r.Name, URL: r.URL, Token: token})
	}
	return out
}
