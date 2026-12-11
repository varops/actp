package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/varops/actp/api"
	"github.com/varops/actp/internal/bridge"
	"github.com/varops/actp/internal/tlspolicy"
)

// agentInfo is one entry of agents_list.
type agentInfo struct {
	Agent       string      `json:"agent"` // agent@remote
	Name        string      `json:"name,omitempty"`
	Description string      `json:"description,omitempty"`
	Status      string      `json:"status"`
	AuthHint    string      `json:"auth_hint,omitempty"`
	Error       string      `json:"error,omitempty"`
	Workspaces  []workspace `json:"workspaces"`
}

type workspace struct {
	Name    string `json:"name"` // actp://name
	Default bool   `json:"default,omitempty"`
}

// remoteAgents asks one server which agents this token may use.
func (s *Server) remoteAgents(ctx context.Context, r Remote) ([]agentInfo, error) {
	if r.Token == "" {
		return nil, errors.New("no token saved for this remote")
	}
	client, err := api.NewClientWithResponses(r.URL, api.WithHTTPClient(s.httpClient), api.WithRequestEditorFn(func(ctx context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+r.Token)
		return nil
	}))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := client.ListAgentsWithResponse(ctx)
	if err != nil {
		return nil, tlspolicy.Explain(err)
	}
	if resp.JSON200 == nil {
		if resp.StatusCode() == http.StatusNotFound {
			return nil, errors.New(bridge.NoServerHint(r.URL))
		}
		return nil, fmt.Errorf("server answered HTTP %d: %s", resp.StatusCode(), strings.TrimSpace(string(resp.Body)))
	}
	var out []agentInfo
	for _, a := range resp.JSON200.Agents {
		info := agentInfo{Agent: a.Id + "@" + r.Name, Status: string(a.Status), Workspaces: []workspace{}}
		if a.Name != nil && *a.Name != a.Id {
			info.Name = *a.Name
		}
		if a.Description != nil {
			info.Description = *a.Description
		}
		if a.AuthHint != nil && a.Status == api.AuthRequired {
			info.AuthHint = *a.AuthHint
		}
		if a.Error != nil {
			info.Error = *a.Error
		}
		for _, w := range a.Workspaces {
			info.Workspaces = append(info.Workspaces, workspace{Name: "actp://" + w.Name, Default: w.Default != nil && *w.Default})
		}
		out = append(out, info)
	}
	return out, nil
}

// listAgents returns the agents offered, filtered by mcp.agents, and the
// remotes that could not be asked.
func (s *Server) listAgents(ctx context.Context, only string) ([]agentInfo, []map[string]string) {
	agents := []agentInfo{}
	var errs []map[string]string
	for _, r := range s.opts.Remotes {
		if only != "" && r.Name != only {
			continue
		}
		if !s.remoteOffered(r.Name) {
			continue
		}
		list, err := s.remoteAgents(ctx, r)
		if err != nil {
			errs = append(errs, map[string]string{"remote": r.Name, "error": err.Error()})
			continue
		}
		for _, a := range list {
			if s.agentOffered(a.Agent) {
				agents = append(agents, a)
			}
		}
	}
	return agents, errs
}

// defaultWorkspace is the token's default folder for this agent.
func (s *Server) defaultWorkspace(ctx context.Context, r Remote, agent string) (string, error) {
	list, err := s.remoteAgents(ctx, r)
	if err != nil {
		return "", err
	}
	for _, a := range list {
		if a.Agent != agent+"@"+r.Name {
			continue
		}
		for _, w := range a.Workspaces {
			if w.Default {
				return w.Name, nil
			}
		}
		if len(a.Workspaces) > 0 {
			return a.Workspaces[0].Name, nil
		}
		return "", errors.New("this token may use no workspaces on the server")
	}
	return "", fmt.Errorf("the server offers no agent %q to this token", agent)
}

func (s *Server) remoteOffered(name string) bool {
	if len(s.opts.Agents) == 0 {
		return true
	}
	for _, a := range s.opts.Agents {
		if _, r, _ := strings.Cut(a, "@"); r == name {
			return true
		}
	}
	return false
}

func (s *Server) agentOffered(target string) bool {
	if len(s.opts.Agents) == 0 {
		return true
	}
	for _, a := range s.opts.Agents {
		if a == target {
			return true
		}
	}
	return false
}

func (s *Server) remote(name string) (Remote, bool) {
	for _, r := range s.opts.Remotes {
		if r.Name == name {
			return r, true
		}
	}
	return Remote{}, false
}
