# actp MCP door

Status: phase 1 is built in Go (`actp mcp`, `internal/mcp`). Phase 2 is not built yet. Section 13 lists what phase 1 leaves out.

> This adds an MCP interface to actp, so MCP clients can use remote agents. ACP stays exactly as it is. Bridge clients keep the full ACP stream; the MCP door is a second way in, with less detail.

## 1. Why

Almost every agent is an MCP client: Claude Code, Codex, Grok, Cursor, ChatGPT. Very few are ACP clients. An MCP door turns all of them into actp clients, with nothing to add on their side. A bot can send work to Claude, Claude can hand a task to Codex, and so on.

The hard parts already exist: tokens, workspaces, permission policies, reconnects and audit. The MCP door is one more client in front of the bridge. `cmd/actp/prompt.go` already runs the bridge in-process and talks ACP to it over pipes; the MCP server is the same pattern with MCP tools on the front.

**What MCP loses.** Tool results are flat. Diffs, tool-call cards and live thoughts do not fit into them. For agent-to-agent handoff that is fine. For people, MCP Apps (section 7) bring the rich view back. Nothing is removed from ACP.

## 2. Phases

| Phase | What | For |
| --- | --- | --- |
| 1 | `actp mcp`: a local stdio MCP server next to the caller. Uses saved remotes and tokens, like the bridge. No server changes except the depth variable (section 8). | Claude Code, Codex, Cursor, desktop apps, bots that can start a process. |
| 2 | A `/mcp` endpoint on `actp serve` (Streamable HTTP). Bearer auth with an actp token first, OAuth later. Task state moves to the server. | Hosted callers that cannot start a process: claude.ai connectors, ChatGPT, bots on platforms with no shell. |

Go only. Rust and relay mode come later, like they did for the bridge.

```bash
claude mcp add actp -- actp mcp
```

```json
{ "mcpServers": { "actp": { "command": "/opt/homebrew/bin/actp", "args": ["mcp"] } } }
```

## 3. Tasks are async

An agent turn can take 20 minutes. Many MCP clients give up on a tool call after 1–5 minutes. So work runs as tasks:

- `task_start` returns a `task_id` at once. With `wait_seconds`, it waits that long first, and returns the result inline when the turn ends in time.
- `task_wait` blocks for up to `timeout_seconds` (default `default_wait`) and returns as soon as the state changes: the turn ends, or it starts or stops waiting for a person. Otherwise it returns `running` with a short progress note. `task_start` with `wait_seconds` follows the same rule.
- A caller can also pass a `webhook` and get a ping when the task ends (section 6).
- MCP's task-augmented tool calls are not supported yet (section 13). The start and wait tools work everywhere.

Task states: `running`, `waiting`, `done`, `failed`, `cancelled`.

## 4. Tools

The list is small and generic. There is no tool per agent: that fills the caller's context fast.

| Tool | Input | Output |
| --- | --- | --- |
| `agents_list` | `remote?` | Agents as `codex@workstation`, status (`ready`, `auth_required`, `unavailable`, `unknown`), login hint, workspaces with the default marked. |
| `task_start` | `agent`, `prompt`, `workspace?`, `session_id?`, `mode?`, `model?`, `wait_seconds?`, `webhook?` | `task_id`, `session_id`, `state`, and the result if the turn ended. |
| `task_wait` | `task_id`, `timeout_seconds` | `state`, then the result or a progress note. |
| `task_cancel` | `task_id` | `state`. |
| `task_transcript` | `task_id`, `cursor?`, `detail` (`messages`, `tools`, `full`) | A page of events and the next cursor. |
| `task_reply` | `task_id`, `request_id`, `answer` | Answers a waiting permission prompt or question. App-only: the MCP App calls it, the model never sees it (section 5). |

**Mapping to ACP:**

- `task_start` without `session_id` → `session/new`, then `session/prompt`.
- `task_start` with `session_id` → a new `session/prompt` on that session, for multi-turn work. One turn at a time per session; a second start while a turn runs gets an error.
- A session from an earlier `actp mcp` process → `session/load` first.
- `task_cancel` → `session/cancel`, and a waiting permission prompt is answered with `cancelled`. MCP `notifications/cancelled` for a `task_start` that is still in its `wait_seconds` does the same. For a `task_wait` it only ends the wait.
- `workspace` uses the existing `actp://name` form. Without it, the token's default workspace applies.

**Keep results short.** `task_wait` returns only the final agent message, `stopReason`, and a summary: files changed, number of tool calls, time taken. The full stream is in `task_transcript`, paged.

**Instructions for agents.** `skills/actp/SKILL.md` is an Agent Skill that teaches a calling agent how to use these tools: picking an agent and workspace, writing a prompt that stands alone, polling, follow-ups, `waiting`, and errors. `actp mcp` also sends a short version as the MCP `instructions` field in its `initialize` answer, for hosts that do not load skills. When the tools change, both change with them.

## 5. Permission prompts

If the model that sent a job can approve that job's actions, the approval means nothing. So the calling model never approves.

`mcp.permissions` takes the same values as the server's agent setting, plus `app`. The server's setting applies first, as today; prompts it forwards reach `actp mcp`, which handles them like this:

| Value | What happens |
| --- | --- |
| `auto_deny` (default) | Every prompt is answered with the deny option, or `cancelled` when there is none. |
| `auto_allow` | Every prompt is answered with the allow option (`allow_once`, else `allow_always`). Same risk as on the server: nobody looks. |
| `forward` | The prompt goes to the host's user through MCP elicitation, the closest thing MCP has to an ACP client showing a prompt. Falls back to `auto_deny` when the host does not support elicitation. |
| `app` | The prompt shows as buttons in the MCP App (section 7). A person clicks. Falls back to `forward`, then `auto_deny`, when the host has no app support. |

Every decision shows in the task transcript as a `permission` event, with the mode that made it. While a prompt waits, the task state is `waiting`. A prompt nobody answers within `prompt_timeout` is answered with `cancelled`, so the task does not hang. One prompt waits at a time per session; others queue behind it.

**The agent only asks when its mode asks.** A session can start in a mode that asks for nothing, picked by the agent host's own settings: Claude Code reads `permissions.defaultMode`, and `auto` and `acceptEdits` are in the server's default `allowed_modes`. Then no prompt reaches `actp mcp`, whatever `mcp.permissions` says. To be sure prompts come through, pass `mode: "default"` to `task_start`, or narrow the agent's `allowed_modes` on the server.

In `forward` mode, the elicitation form has one field, `decision`, whose values are the agent's option ids (`enum`, with the option names in `enumNames`). Accept picks that option, decline picks the deny option, and cancel answers `cancelled`.

## 6. Webhooks

Optional. `task_start` takes `webhook: { url, secret? }`. actp POSTs a ping with one of two events:

```json
{ "event": "done", "task_id": "t_3f9a…" }
```

| Event | When |
| --- | --- |
| `done` | The task has ended, whatever the outcome (`done`, `failed` or `cancelled`). Sent once. |
| `waiting` | The task needs input to continue: a permission prompt or question waits for a person (`forward` or `app` mode). Sent each time the task starts waiting. |

That is the whole payload. The caller fetches the state, the result or what the task waits for with `task_wait`. Nothing important leaves in the ping.

- **Who sends it.** Phase 1: `actp mcp`. Phase 2: the server.
- **Who can receive it.** A caller on a laptop usually has no public URL. Webhooks are mainly for hosted callers; polling stays the default.
- **No SSRF.** HTTPS only, no user name or password in the URL. No private, loopback, link-local, CGNAT, NAT64, 6to4, documentation or multicast addresses: checked on the URL, and again on the resolved address of every connection, so DNS cannot point a checked name at a private address. Redirects are not followed, and no HTTP proxy is used (the check would see the proxy's address, not the target's). An optional allowlist of hosts: `mcp.webhook_hosts` in phase 1, per token in phase 2.
- **Signed.** With a `secret` (from `task_start`; on the token too in phase 2), each request carries `X-Actp-Signature: sha256=<hex HMAC-SHA256 of timestamp + "." + body>`. Every request carries `X-Actp-Timestamp` (Unix seconds). Receivers should reject old timestamps.
- **TLS.** The same key exchange policy as the rest of actp (`ACROPOLIS_TLS_KEX`): by default post-quantum only, so the receiver must offer ML-KEM. Set `prefer-pq` for receivers that do not.
- **Retries.** Up to 5, after 10 s, 30 s, 1 min, 3 min and 5 min. Any 2xx answer counts as delivered. A receiver may get the same ping twice. A ping is only a hint to check: the state from `task_wait` is what counts.
- **MCP.** MCP tasks use polling today. If MCP adds push notifications for tasks, actp maps this to them and keeps the webhook for callers that need it.

## 7. MCP Apps

Hosts that support MCP Apps (Claude, ChatGPT and others) can show a live task view inline. This brings the rich stream back for people.

- A host shows its support by sending the `io.modelcontextprotocol/ui` extension in its `initialize` capabilities. Only then do `task_start` and `task_wait` point to the UI resource `ui://actp/task` (`text/html;profile=mcp-app`).
- The app shows the prompt, the agent's messages and tool calls as they arrive, a status bar, and, at the end, the stop reason and the files changed. It reads `task_wait` and `task_transcript` through the host every 2 seconds.
- A waiting permission prompt shows the agent's options as buttons that call `task_reply`. `task_reply` is listed only when `app` mode is active, and it is marked app-only (`visibility: ["app"]`), so the model should never see it. How strictly each host enforces this still needs checking per host.
- A Stop button calls `task_cancel`.
- Hosts without app support get the plain text result from section 4.

The app is one self-contained HTML file, built into the binary, with no outside network access.

## 8. Loops and limits

Claude → Codex → Claude → … is now possible. Guards:

- **Depth.** `actp mcp` refuses to start a task when its `ACTP_DEPTH` is at `max_depth` (default 2). `actp serve` starts its agents with `ACTP_DEPTH` set to its own value plus 1, so an agent that runs `actp mcp` is one step deeper than the server. Through one server the count stops at 1: the server starts every agent at its own depth plus 1, whoever asked. So `max_depth: 1` on a server stops its agents from delegating at all, while the default 2 only bites when servers are themselves started by agents. A real count needs the caller's depth on the wire (section 12).
- **Concurrency.** `max_concurrent` running tasks per `actp mcp` process.
- **Server limits.** The usual per-token `max_links` and token scope (agents, workspaces, `mcp_servers`) apply unchanged. The MCP door gets nothing a bridge client with the same token could not get.

## 9. Lifecycle

- `actp mcp` keeps one bridge link per session, in-process.
- **`actp mcp` exits mid-task:** the server's `on_client_exit` rule applies (default: finish the turn). A new `actp mcp` can continue the session with `session_id`; it loads the session first.
- **Task records** live in memory in phase 1 and stay readable for `keep_finished` after the task ends. In phase 2 they live on the server, so hosted callers can poll across reconnects.
- **Audit.** The server audits each link as for any bridge client, with the token name and the client name (`<host> (actp mcp)`). `actp mcp` logs task starts and ends and webhook failures to `--log-file`.

## 10. Configuration

In `~/.actp/actp.yaml`, next to `remotes`:

```yaml
mcp:
  agents: [claude@workstation, codex@workstation]   # empty: every agent in saved remotes
  permissions: auto_deny     # forward | auto_allow | auto_deny | app
  max_concurrent: 4
  max_depth: 2
  default_wait: 50s          # under common client timeouts
  keep_finished: 1h
  prompt_timeout: 10m        # unanswered permission prompts
  webhooks: true             # false: refuse task_start with a webhook
  webhook_hosts: []         # empty: any public HTTPS host
```

Tokens come from the saved remotes. `ACTP_TOKEN` counts only when there is exactly one saved remote, so a token is never sent to a server it is not for.

Per token, on the server (phase 2):

```yaml
tokens:
  - name: grokbot
    agents: [claude]
    workspaces: [website]
    webhook_hosts: [hooks.example.com]   # empty: any public HTTPS host
```

## 11. Setting it up in the app

The dashboard's **Use remote agents** tab has an **MCP clients** section: copy buttons for Claude Code, Codex and a JSON config (with the full path to `actp`), and a form for `mcp.permissions`, the agents offered, tasks at once, the depth limit and webhooks. It writes the `mcp:` section of the config file and keeps every other key. MCP clients pick up a change when they next start `actp mcp`.

## 12. Open points

- **Depth across servers.** Carry the caller's depth on the wire (a field on link open), so the server can start agents at the caller's depth plus 1, not its own.
- **Progress notifications.** Streaming partial output as MCP progress. Easy to add, but clients handle it unevenly.
- **OAuth** for the phase 2 endpoint, so claude.ai and ChatGPT connectors work without pasting a token.
- **Budgets.** Spending or time caps per task and per token (see "Room for later" in `design.md`).

## 13. What phase 1 leaves out

- MCP task-augmented tool calls. The start and wait tools cover the same need.
- Modes and models in `agents_list`: the server's agent list does not carry them yet. `task_start` still takes `mode` and `model`, and the agent refuses what it does not offer.
- Progress notifications while a tool call waits.
- Phase 2: the `/mcp` endpoint on the server, task state on the server, per-token webhook settings, OAuth.
- The Rust build.
