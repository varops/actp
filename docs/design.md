# actp design

Status: v0.1.0 (2026-11-10). Section 12 lists what the code does today.

`actp` (Agent Client Transport Protocol) is a tool that runs ACP agents on one machine and lets ACP clients use them from another. It is ACP over HTTP, packaged as one Go binary.

ACTP is a **tool, not a protocol standard**. Its promises are its public API (section 2) and its behaviour (section 3). How the bridge and the server talk to each other is described in `docs/wire.md`. Native clients may implement it directly (`docs/native-clients.md`); servers keep accepting `actp.v1` for all of actp 1.x, and newer formats are negotiated next to it.

## 1. Roles

| Role | Command | What it is |
| --- | --- | --- |
| Server | `actp serve` | Runs ACP agents on this machine and serves them over the network. |
| Bridge | `actp <agent>@<server> [options]` | Looks like a local stdio ACP agent to any ACP client. Talks to a server on the other side. |
| Tray | `actp tray` | Desktop menu bar app (macOS, Windows, Linux) for the server, saved remotes and tunnels. |

```
 Any ACP client (app, bot, editor)
      │ spawns: actp claude@https://agents.example.com     ← plain ACP over stdio
      ▼
 actp bridge  ── actp.v1 (WebSocket over TLS) ──►  actp server  (agent machine)
                                                            │ plain ACP over stdio
                                                            ▼
                                                 Claude Code · Codex · Pi · ...
```

Both ends are plain ACP. No client and no agent needs to know actp exists.

### 1.1 Scope of v1: chat-style clients

actp moves the agent to another machine, and **the files move with it**. The agent reads, edits and runs code on the agent host. v1 is built for clients that talk to an agent and show what it does: chat apps, bots, assistants, automations.

Clients that also work on the files themselves (an IDE showing its own file tree, diffs or git status) will see their local disk, not the one the agent works on. Known limits for those clients in v1:

- File paths in tool calls and diffs are paths on the agent host. The client cannot open them locally.
- File links in prompts (`resource_link` with a client path) do not resolve on the agent host. Embedded content (text, images sent inline) works.
- Client features that read the agent's local files, such as session history folders, see nothing.
- "Log in through a terminal" flows offered by an agent would run on the client machine. Logins must be done on the agent host.

Making IDE-style clients work (shared checkouts, path mapping, file access through the link) is out of scope for v1.

## 2. Public API

These are the stable surfaces. Changes here follow semantic versioning: no breaking change without a major version.

### 2.1 ACP on both ends

- To clients, the bridge is an ACP agent over stdio.
- To agents, the server is an ACP client over stdio.
- ACP messages pass through unchanged, except for the rewrites in section 3.3.

### 2.2 Bridge command

```bash
actp claude@https://agents.example.com --token-env ACTP_TOKEN
```

In a client's agent config:

```json
{ "command": "actp", "args": ["claude@https://agents.example.com", "--token-env", "ACTP_TOKEN"] }
```

Server forms:

| Form | Meaning |
| --- | --- |
| `claude@https://agents.example.com` | Agent `claude` at that base URL. |
| `claude@agents.example.com` | Same, `https://` assumed. |
| `claude@localhost:7860` | `http://` assumed, loopback only. |
| `claude@workstation` | `workstation` is a saved remote (config or tray). |

`actp bridge <agent>@<server>` is the long form. The short form is any first argument with `@` that is not a subcommand.

Options:

| Option | Meaning |
| --- | --- |
| `--token-env NAME` | Token from env var `NAME`. |
| `--token-file PATH` | Token from a file. |
| (none) | `ACTP_TOKEN`, then the saved remote's token. |
| `--cwd VALUE` | Replace every `cwd` the client sends, for example `actp://website`. |
| `--map FROM=TO` | Rewrite `cwd` values starting with `FROM`. Repeatable. |
| `--name NAME` | Client name shown on the server. Default: hostname. |
| `--log-file PATH` | Debug log. stdout is ACP, so logs never go there. |
| `-p TEXT`, `--prompt TEXT` | Instead of bridging stdio: send one prompt and print the answer, like `claude -p`. For trying a setup from a terminal; ACP clients never use it. |
| `--yes`, `--no` | With `-p`: allow or deny every permission request instead of asking on the terminal. |

Tokens are never accepted as a plain argument, because command lines are visible to other users.

Exit codes: `0` when the client closed stdin (the link is detached, not stopped; see 3.1), `1` on failure (reason on stderr).

Started by hand in a terminal, the bridge says it expects JSON-RPC on stdin and points to `-p`. A stray argument (a prompt without `-p`) is an error that suggests `-p`.

### 2.3 Other CLI commands

```
actp serve [--dashboard]                 run the server (and print a one-time dashboard link)
actp tray [--no-open]                    server, dashboard and menu bar icon
actp token create --name N [--agents a,b] [--workspaces w] [--default-workspace w]   prints the token once
actp token list | revoke <name>
actp token generate                      print a new token without saving it (for ACTP_TOKEN in Docker)
actp remote add <name> <url> [--token-stdin | --token-env NAME | --token-file PATH]
actp remote list | remove <name>
actp agents <server>                     list agents on a server
actp mcp [--log-file F]                  MCP server over stdio: MCP clients hand tasks to remote agents (docs/mcp.md)
actp tunnel install                      download the pinned cloudflared into ~/.actp/bin
actp doctor                              check agent commands, probe agents, check remotes
actp container                           run in the Docker image, set up from environment variables (docs/docker.md)
actp version
```

### 2.4 Configuration file

YAML at `~/.actp/actp.yaml` (Windows `%APPDATA%\actp\actp.yaml`), or `--config`. Every section is optional. The file has a `version: 1` key; old versions are migrated on load.

```yaml
version: 1

server:
  name: workstation
  listen: 127.0.0.1:7860
  idle_close: 10m                 # close a detached link with nothing running (section 3.1)
  prompt_timeout: 24h             # how long an unanswered prompt waits for a dropped client
  spool_limit: 1GB                # disk space for output kept while detached
  log_dir: ~/.actp/logs
  state_dir: ~/.actp/state        # agent process ids, for cleanup after a crash
  tokens_file: ~/.actp/tokens.yaml  # tokens managed by `actp token`
  shell_env: true                 # start agents with the login shell's environment

  tunnel:
    provider: cloudflare
    mode: off                     # off | quick | named
    token_env: CF_TUNNEL_TOKEN    # named only

  workspaces:
    - name: website
      path: ~/code/website

  agents:
    - id: claude
      preset: claude-code         # fills in command and quirks (section 3.8)
      permissions: forward        # forward | auto_allow | auto_deny
      max_links: 16
      on_client_exit: finish      # finish | cancel (section 3.1)
      max_unattended: 1h          # longest a turn may run after its client left
      keep_session_meta: []       # _meta keys kept in session requests (default: drop all of _meta; never claudeCode)
      allowed_modes: []           # session modes a client may pick (default: the ones that keep prompts, section 3.3)
    - id: codex
      preset: codex
    - id: my-agent
      name: My Agent
      command: my-agent
      args: [--acp]
      env: {}
      env_remove: [ANTHROPIC_API_KEY]   # drop ambient keys so the agent uses its own login

  tokens:                         # hand-written tokens; `actp token` writes to tokens_file instead
    - name: bot-vps
      hash: "sha256:9f2c..."
      agents: [claude, codex]     # "*" for all
      workspaces: [website]       # "*" for all
      default_workspace: website
      cwd_fallback: false         # true: unknown folders silently use default_workspace
      mcp_servers: remote         # none | remote | all
      max_links: 8
      map:
        /srv/bot/repo: website

# Saved remotes, for the bridge short form and the tray
remotes:
  - name: workstation
    url: https://agents.example.com
    token_env: ACTP_WORKSTATION_TOKEN   # or token_file, or keychain (tray)

# The local dashboard
dashboard:
  terminal: false                 # a shell in the browser; on in the Docker image
```

Agents the dashboard installs live in `~/.actp/agents` (an npm prefix). actp adds its `bin` folder to the end of the agents' `PATH`.

### 2.5 Management endpoints

Served by `actp serve`, JSON, versioned by path.

| Endpoint | Auth | Returns |
| --- | --- | --- |
| `GET /health` | no | `{"ok": true}` |
| `GET /api/v1/info` | token | `name`, actp `version`, supported wire versions, `promptTimeoutSeconds` |
| `GET /api/v1/agents` | token | Agents this token may use |

`/api/v1/agents` example:

```json
{
  "agents": [
    {
      "id": "claude",
      "name": "Claude Code",
      "status": "ready",
      "workspaces": [{ "name": "website", "default": true }],
      "agentInfo": { "name": "claude-agent-acp", "version": "0.102.0" },
      "agentCapabilities": { "loadSession": true }
    }
  ]
}
```

`status` is `ready`, `auth_required` (with `authHint` from the agent's `authMethods[].description`, for example "Run `claude /login` on the agent host"), or `unavailable` (with `error`).

Auth: `Authorization: Bearer <token>` on everything except `/health`. There is no exception for local connections: a tunnel or reverse proxy on the same machine makes all internet traffic look local. Fields can be added at any time; clients ignore unknown fields.

## 3. Behaviour

These are promises to users, whatever the wire looks like.

### 3.1 Dropped connections

**Rule: a dropped connection never interrupts the agent.** The server does not cancel a turn because the bridge went away. The agent finishes what it is doing, and the bridge reconnects when it can.

How a drop is noticed:

- **Clean drops** (the bridge process or the tunnel closes the socket) are seen at once.
- **Silent drops** (laptop sleeps, Wi-Fi changes, a NAT forgets the connection) send no signal, and server writes keep succeeding. So the bridge sends a heartbeat (an ack of what it has received) every 10 s. No heartbeat for 25 s → detached. The server also stops sending once too much is unacked (`docs/wire.md` 4.2).
- Either way, the server only marks the link **detached**. It does not touch the agent.

While detached:

- The agent keeps running. Its output is kept in memory and spilled to disk (`spool_limit`, default 1 GB), so long turns do not lose anything.
- A turn that does not need the client runs to the end, as normal.
- A turn that asks the client something (permission prompt, question) waits for the answer, as it would for a slow human.
- The bridge keeps trying to reconnect (backoff 0.5 s up to 30 s, with jitter). When it gets through, it catches up on everything it missed, including open prompts. The client sees a slow agent, nothing more.
- A session has exactly one client. A new connection for the same link replaces the old one.
- If the bridge cannot reach the server for 10 minutes of awake time (sleep does not count), it stops trying: it answers its client's open requests with `-32000 remote session lost: server unreachable`, prints the reason to stderr and exits 1. The client is not left with an endless spinner. Work on the server is not lost; see "Getting a session back".

A link is in one of three states:

| State | Meaning | What the server does |
| --- | --- | --- |
| **Attached** | Bridge connected. | Normal. |
| **Detached** | Connection dropped. The bridge may come back. | Agent keeps running. Output is kept. Prompts wait. |
| **Unattended** | The client has left. Nobody will come back to this link. | Agent finishes its turn. Output is dropped. Prompts are cancelled. Then the link closes. |

When a detached link is closed:

- **Nothing running and nothing waiting** for `idle_close` (default 10 min, counted from when the link became idle, not from the drop) → the server closes the link (3.2). Nothing is lost: the session is in the agent's own store and the client can load it again. Closing early matters, because every open link holds an agent process and counts against `max_links`.
- **A turn waiting on the client** (permission prompt, question) for `prompt_timeout` (default 24 h) → the prompt gets `cancelled` and the link closes.
- **A turn running** → never closed for being detached.
- Also when the spool is full, the agent exits, or an admin ends it.

When the client quits:

A client closes the bridge's stdin both when the user stops an agent and when the app quits, restarts or updates. Many clients also just kill the process. actp cannot tell these apart.

- On a closed stdin or a termination signal, the bridge tells the server the client left, then exits. The link becomes **unattended**.
- By default (`on_client_exit: finish`) the agent finishes its turn. With `on_client_exit: cancel`, the server cancels the turn at once, for users who expect "close" to mean "stop".
- A prompt for the client (permission, question) is answered `cancelled` at once, now and for the rest of the turn. Nobody is there to answer, and waiting would lock the session.
- A turn may run unattended for at most `max_unattended` (default 1 h). Then the server cancels it. An agent nobody is watching does not run forever.
- When the turn ends, the server closes the sessions and stops the agent (3.2). The work is saved in the agent's own session store.
- The tray lists unattended links with an "End" button.
- If the client quits while the bridge is reconnecting, the bridge still tries to say goodbye for a few seconds.
- If the agent exits while the client is away, the link keeps the output the client has not received for 10 minutes. A returning bridge gets all of it, then the reason the link ended.
- If the bridge is killed hard and cannot say goodbye, the link is only detached. The rules above for detached links then apply, and "Getting a session back" covers the rest.

To stop work for certain, the client sends ACP `session/cancel` (stops the turn) or `session/close` (ends the session) before it goes. These pass through as usual.

Getting a session back:

- The client opens a new link and uses ACP `session/load` (or `session/resume`). It gets the session including what the agent did while it was away. This needs an agent that supports loading sessions; all presets do.
- If that session is still live on an older link of the same token, the server marks the old link unattended (the client has clearly moved on), which cancels any waiting prompt. Until the old turn has ended, the new request gets `-32000` with `session still running on the agent host`, and the client retries.
- If a link is gone when a bridge reconnects, the bridge answers every request its client is waiting on with `-32000` and a message starting with `remote session lost:`, prints the reason to stderr, and exits 1.

### 3.2 Ending a link cleanly

When the server ends a link with a live agent process, it settles the agent in this order:

1. Answer pending `session/request_permission` with `cancelled`.
2. Answer other pending agent requests: elicitations with `{"action": "cancel"}`, the rest with a JSON-RPC error.
3. Send `session/cancel` for every session with a running turn.
4. Send `session/close` for every open session, if the agent supports it.
5. Stop the process: SIGTERM, 2 s, SIGKILL. On Windows, kill the process tree.

Errors in steps 3 and 4 are ignored. The agent never waits forever.

This runs only when a link ends (3.1): never just because a connection dropped.

### 3.3 Rewrites on the server

The server reads the ACP traffic and changes only these things.

**Files and terminals stay on the agent host.**

- In `initialize`, the server removes `clientCapabilities.fs` and `clientCapabilities.terminal`. The agent then reads files and runs commands itself, where its working folder is. Clients still see every tool call, command and output through normal `session/update` messages.
- If an agent sends `fs/*` or `terminal/*` anyway, the server answers `methodNotFound` and does not forward it.
- Every other client capability passes through, because they change agent behaviour (some agents only ask structured questions when `elicitation.form` is present).
- This matches where ACP is going: the ACP v2 draft removes the client file and terminal methods completely.

**Working folder (`cwd`).** A client's `cwd` is a path on the client machine and usually means nothing on the server. In `session/new`, `session/load`, `session/resume`, `session/fork`, `session/options` and `session/list` (where it may be omitted), the server resolves it in this order:

1. `actp://<workspace>/<sub/path>` → that workspace's path plus the sub path (which may not leave the workspace).
2. An absolute path inside a workspace the token may use → unchanged.
3. The token's `map` table → mapped.
4. Only if the token has `cwd_fallback: true`: the token's `default_workspace`. Off by default, because a silent fallback can send two different client projects into the same folder.
5. Otherwise → JSON-RPC `invalidParams` with `cwd not allowed: <path>`.

Paths are cleaned and symlinks resolved before the check. Responses carry the client's original `cwd` back.

**Additional folders.** Every entry of `additionalDirectories` in those requests goes through the same rules (without the `cwd_fallback`, so an unknown folder never becomes the default workspace) and is rewritten to the server path. If any entry is not allowed, the whole request gets `invalidParams` with `additional directory not allowed: <path>`.

**Session `_meta`.** Agents read `_meta` in session requests as options (Claude's adapter takes SDK options and extra MCP servers from it), which would get around the checks here. So the server drops `_meta` from the requests above, except for the top-level keys an agent lists in `keep_session_meta`.

**Session modes.** Some agent modes turn permission prompts off (Claude's `bypassPermissions`), which would make the permission policy and the human approval step meaningless. A client may only switch a session to a mode the agent's `allowed_modes` lists; when it lists none, `default`, `plan`, `dontAsk`, `acceptEdits` and `auto`. Unknown mode ids are refused. When the token's effective permissions are `auto_deny`, `acceptEdits`, `auto` and `bypassPermissions` are always refused: they approve what actp would deny. The check covers `session/set_mode`, `session/set_config_option` on a mode option (`mode`, or any option the agent reported with category `mode`), and mode entries in `configOptions` of session setup requests; refusals get `invalidParams` with `mode not allowed: <mode>` and are audited (`mode_refused`). A client's answer to a permission request that picks one of the agent's modes as its option (Claude's plan-mode exit offers "bypass permissions") is replaced with `cancelled` when that mode is not allowed. A session can also *start* in a mode the agent picked itself, for example from project settings in the workspace (Claude Code reads `permissions.defaultMode` from `.claude/settings.json`). So on every `session/new`, `load`, `resume` and `fork` response the server checks `modes.currentModeId` and the mode options' `currentValue` against the same rule. If the mode is not allowed, it sends `session/set_mode` with the agent's `default` mode (or the first allowed mode the agent offers) before the client sees the response, shows that mode in the response, and audits `mode_reset`. If the agent offers no allowed mode, refuses the switch, or does not answer it within 10 s, the server closes the session and answers the client with `-32000` (`session refused: ...`), audited as `mode_reset_failed`. From a `session/load` or `session/resume` request until its answer is through this check, the client's other messages for that session wait in order; on a refusal, waiting requests get the same error. At most 256 messages or 8 MB wait per session; beyond that, requests get `-32000` (`session busy: ...`) and notifications are dropped (audited `held_overflow`). A load or resume the agent does not answer within 60 s is answered with `-32000` (`session refused: the agent did not answer in time`), like everything waiting behind it, and the session is closed (audited `load_timed_out`). `keep_session_meta` cannot keep `claudeCode`: Claude's adapter reads agent options and MCP servers from it, which would get around these checks.

**Unknown session methods.** A `session/*` method actp does not know is forwarded only when it carries none of `cwd`, `additionalDirectories`, `mcpServers` and `_meta`; otherwise a request gets `-32600` and a notification is dropped (default deny). Known methods without folders (`session/prompt`, `session/cancel`, `session/close`, `session/set_mode`, `session/set_model`, `session/set_config_option`, `session/status`, `session/set_title`, `session/delete`, `session/archive`, `session/unarchive`) pass through.

**MCP servers.** A `stdio` entry in `mcpServers` would run a command on the server machine. Per token: `none`, `remote` (default: keep `http` and `sse`, drop `stdio`), or `all`. Entries whose URL points at `localhost` or a loopback address are dropped as well: they meant the client's machine, not the agent host. Dropped entries are logged.

**Permissions.** Per agent, overridable per token: `forward` (default), `auto_allow` (first `allow_once` option, else forward), `auto_deny` (first `reject_once`, else `cancelled`). Forwarded requests never time out while a client is attached; `prompt_timeout` and the unattended rules end them (3.1).

**Login hints.** In the `initialize` response, the server removes terminal-login metadata from `authMethods` (for example `_meta.terminal-auth`), because the client would run that login on its own machine. Descriptions stay, so the user still sees what to do on the agent host.

**Ambiguous envelopes.** Before any rewrite or policy, in both directions, the server refuses a message with a key that differs from `jsonrpc`, `id`, `method`, `params`, `result` or `error` only in case, or with one of them twice: the server and the peer could read it differently. A request with a usable id gets `-32600`; anything else is dropped and logged (`message_refused` in the audit log). A message with an `id` key and a `method` counts as a request even when the id is `null`. Requests the server has checked go on re-encoded, not as the original bytes.

**Requests the server sends itself** (for example `session/close` when a link ends) use ids in their own namespace (`actp-<n>-<random>`), and client requests whose id is a string starting with `actp-` are refused with `-32600` (audited `id_refused`), so they cannot clash. Their replies are not forwarded.

Everything else passes through untouched: ids, unknown methods and fields, extension methods (`elicitation/create`, `_x.ai/*`), and request cancellation in both directions. Message order is kept.

### 3.4 Probing

At start and on demand (`actp doctor`, tray), the server runs `initialize` without a session against each agent, with a 10 s timeout, then stops it. The result feeds `/api/v1/agents`. An "authentication required" error (code -32000 or matching message) sets `auth_required` with the agent's own hint.

The probe is only a first guess. Most agents pass `initialize` and report a missing login on the first `session/new` or `session/prompt`. So the server also watches real traffic: an authentication error on a link sets `auth_required`, and a successful session sets `ready`.

### 3.5 Limits

Per agent and per token `max_links`. Over the limit, the bridge gets an error it prints as "server busy, try later".

### 3.6 Prompts during a turn

actp does not queue or reorder prompts. A `session/prompt` sent while a turn is running goes straight to the agent, and the agent decides what to do with it.

- **ACP v1:** one turn per session. Most agents reject a second prompt while one runs, so clients queue on their side.
- **ACP v2 (draft):** clients may send a prompt at any time. The agent either inserts it at once or holds it and inserts held prompts in order. Whether that **steers** the current turn or **queues** the next one is up to the agent. Explicit queue and steer capabilities are planned for a later ACP change.

Because actp passes prompts, cancellations and `$/cancel_request` through unchanged and in order, both styles work as soon as the agent supports them. When ACP adds explicit queue and steer options, they pass through too.

Some agents already queue on their own: Claude's adapter advertises `_meta.claudeCode.promptQueueing: true`. actp passes that through like any other capability.

Clients can already offer both on ACP v1, on their own side, with plain ACP calls:

- **Queue** – hold the prompt and send it when the current `session/prompt` returns. Pause the queue if a turn fails or the user stops it.
- **Steer** ("send now") – send `session/cancel`, wait for the running prompt to return with `stopReason: cancelled`, then send the new prompt as the very next message.

Both work through actp unchanged: actp keeps message order on a link, and each link has one client, so nothing can slip in between the cancel and the new prompt. actp does not need its own queue.

### 3.7 Knowing when a turn is running

The rules in 3.1 need to know whether a session has a turn running. The server works this out from the traffic, and how depends on the ACP version agreed in `initialize`:

- **ACP v1:** a turn runs from a `session/prompt` request until its response.
- **ACP v2 (draft):** the prompt response only confirms the message was accepted. The server follows the session status updates instead.
- **Unknown version:** the server assumes a turn is running whenever it has seen agent output in the last few minutes, and never cancels on a guess.

### 3.8 Agent presets and quirks

Each agent runs as a child process with its own login on the server machine. `preset` in the config fills in the command and known quirks. The list of presets and everything known about how real agents behave over ACP lives in `docs/agents.md`, so it can grow on its own.

## 4. Server internals

- One agent process per link.
- Keep the last 8 KB of each agent's stderr for error messages.
- Tokens: `actp_` + 32 random bytes in base32, stored as SHA-256 hashes, compared in constant time, shown once. `actp token` keeps its tokens in a separate `tokens_file` (mode 0600), so it never rewrites the hand-edited config. Both sources are loaded.
- Audit log (JSON lines): link opened, resumed, ended (with reason), session created, permission answered (by client or policy), cwd rejected. Prompts only with `audit.log_prompts: true`.
- **Environment.** Desktop apps and system services start with a minimal PATH, so agent commands are often not found. At start the server reads the user's login-shell environment (as editors do) and uses it for agents. `actp doctor` shows the PATH agents will get.
- **Process groups.** Each agent runs in its own process group (Windows: job object), so stopping it stops its children. The server records agent process ids, and on start it stops any left over from a crash.
- **Spool files** hold agent output, which can include code and secrets. They are readable only by the server's user, deleted when the link ends, and purged at start.
- Plain HTTP on loopback by default. A non-loopback `listen` needs `tls_cert` and `tls_key`, or `insecure_listen: true` behind a TLS proxy.
- Config reload on `SIGHUP` or from the tray. New links use the new config.
- **Restart and upgrade.** Agents are child processes of `actp serve`, so stopping the server stops them. A restart that actp starts itself (tray menu, upgrade) is refused while any turn is running, unless forced. On a stop signal from the system, the server waits up to 30 s for turns, then settles the links (3.2). After a restart, clients get `remote session lost` and reload with ACP `session/load`.

## 5. Tray

One app with a server section and a remotes section.

- **Server:** status and tunnel URL; agents with status dots and "Probe again"; active links (agent, client name, age, connected or "detached, 7 min left", "End"); tunnel off / quick / named, "Copy URL"; "Add client…" (creates a token and shows URL and token once).
- **Remotes:** saved remotes with status dots; "Add remote…" (URL and token, stored in the OS keychain); "Copy bridge command" for each agent.
- **Shared:** open config, open logs, start at login, quit.

`fyne.io/systray` for the menu. The tray needs native code on macOS, so desktop builds are made per platform, and the tray sits behind a build tag: server and CI builds stay pure Go. On Linux desktops without a tray area (stock GNOME), `actp tray` opens the same local page instead. Input dialogs are small pages on loopback with a one-time token, so there is no native GUI toolkit to maintain.

### 5.1 Cloudflare tunnel

- `cloudflared` runs as a child process pointed at `listen`.
- `quick`: `cloudflared tunnel --url http://<listen>`. URL read from its output. Changes on restart. No account needed.
- `named`: `cloudflared tunnel run --token <token>`. Stable hostname, needs a Cloudflare account.
- Found on PATH or in `~/.actp/bin`. If missing, the tray offers to download one fixed `cloudflared` version. Its SHA-256 is built into the actp release, not fetched with the download.
- Restarted with backoff if it exits.

## 6. Security

- Agents run with the rights of the server's OS user. A token for an agent lets its holder make that agent do anything that user can. Workspaces set the starting point, not a sandbox.
- **v1 is for trusted clients only.** All tokens share the same OS user, the same agent logins, and the same files outside the workspaces. Give tokens only to clients you would give a shell on that machine. The docs and the tray's "Add client" dialog say this plainly.
- A token is always required. There is no "local connections are trusted" rule, because tunnels and proxies make remote traffic look local.
- TLS off loopback. Tokens hashed at rest, shown once, never on a command line.
- The tray's local pages check the `Host` header and a one-time token, so other websites cannot drive them.
- In Docker the dashboard is reached over the network, so it uses a password instead: a login form, a session cookie (`SameSite=Strict`, `Secure` behind HTTPS), five wrong passwords a minute at most, and the same `Origin` and custom-header checks on writes. It is never served through the tunnel.
- The dashboard terminal is a shell as the agents' user. It is off on desktops (`dashboard.terminal`) and on in Docker, behind the password. The log records when a terminal opens and closes, not what is typed.
- File, terminal and `stdio` MCP rewrites stop clients from using ACP itself as a remote shell. They do not limit the agent.
- **ACTP's checks are defence in depth, not a sandbox.** Agents read project configuration from the workspace they start in. For Claude Code that is `.claude/` settings: the permission mode, permission rules, and hooks, which run shell commands. Whoever can write to a workspace (a committed file, or the agent itself in an earlier turn) can change how the agent behaves there. Treat workspace contents as trusted inputs. The starting-mode check (3.3) acts on what the agent reports in its session response, after the agent has read those settings, so it is defence in depth like the rest. Operators who need a hard boundary must lock the agent down with its own managed settings (for Claude Code, managed policy settings that projects cannot override) and with OS permissions: a separate user, read-only folders, a container.
- Link ids are secrets tied to a token. Resume checks both.

## 7. Room for later

- **MCP door, phase 2:** an `/mcp` endpoint on the server for hosted MCP clients (`docs/mcp.md`). Phase 1, `actp mcp`, is built.
- **Official ACP web transport** as an extra door on the server, so third-party clients connect without the bridge. Possibly also as the internal wire, once stable.
- **Go client package** for apps that want actp in-process instead of spawning the bridge. Public only once its API is settled.
- **Load balancing and failover** in the bridge: a saved remote can list several servers.
- **Server-to-server session sync**, so `session/load` works on another server.
- **Live reattach after a client restart**, so a returning client takes over a session that is still running instead of waiting for it to finish.
- **Agent host process** separate from `actp serve`, so agents survive a server upgrade.
- **IDE-style clients** (1.1): path mapping, file access through the link, client-side MCP servers reachable from the agent.
- **Seamless recovery in the bridge**: when a link was closed while the client slept, reopen and reload the session without the client noticing.
- **Stable public address.** Quick tunnels change URL on every restart; named tunnels need a Cloudflare account. A hosted relay with stable names could fix this.
- **Per-client isolation**: a separate OS user or container per token, for shared family or business setups.
- **Per-client limits** beyond agents and workspaces: forced modes, allowed models, spending caps.

## 8. Code layout

Module `github.com/varops/actp`, Go 1.27+. Libraries: `github.com/coder/websocket`, `github.com/goccy/go-yaml`, `fyne.io/systray`, `github.com/creack/pty`. The dashboard terminal embeds xterm.js (MIT). No ACP SDK: messages stay `json.RawMessage`, and only routed or rewritten fields are parsed, so unknown fields survive.

```
api/                 openapi.yaml and the code generated from it (go generate ./api/)
cmd/actp/            CLI: serve, bridge, token, agents, doctor, version
cmd/actp-testagent/  scripted ACP agent for tests
internal/config/     YAML config, presets, tokens
internal/jsonrpc/    ndjson framing, peek/patch helpers
internal/wire/       envelope, seq/ack, heartbeat, send window, replay
internal/server/     HTTP API, auth, links and their states, rewrites, probing, audit
internal/bridge/     stdio ↔ link, reconnect, bye, lost-session handling
internal/agentproc/  spawn, environment, stderr tail, process groups (POSIX + Windows)
internal/testagent/  the scripted agent's logic
internal/e2e/        end-to-end tests: stdio client → bridge → server → scripted agent
internal/tunnel/     cloudflared manager
internal/dashboard/  local dashboard page behind the tray (and the Docker dashboard)
internal/installer/  installs agents with npm into ~/.actp/agents
internal/terminal/   the dashboard's shell over a WebSocket (pty on Unix)
cmd/actp/tray*.go    tray icon (build tag `tray`) and the page-only fallback
```

The OpenAPI file is the source of truth for the HTTP API. CI fails if the generated code is stale.

Everything is `internal/` until a public Go API is worth promising.

## 9. Testing

- **Scripted ACP agent** with scenarios `stream`, `permission`, `ask-user`, `cancel`, `resume`, `auth-required`, `needs-fs`, `crash`, `slow-start`, `late-commands`.
- **End to end:** a stdio ACP test client → bridge → server → scripted agent, on Linux, macOS and Windows in CI. These tests check the public API and the behaviour in section 3, not the wire.
- **Client quit tests:** client closes stdin mid-turn → turn finishes, session closes, `session/load` on a new link shows the finished turn. Load while still running → `session still running`. Permission asked while unattended → cancelled at once. `on_client_exit: cancel` and `max_unattended` → turn cancelled. Bridge killed hard, then a new link loads the session → old link becomes unattended.
- **Auth tests:** every endpoint except `/health` rejects a missing token, also from loopback.
- **Disconnect tests:** drop during a permission request, resume, answer, turn completes. Drop during a long turn: the turn finishes while detached and the bridge receives all of it on resume. Detached with nothing running past `idle_close` → link closed, later `session/load` works. Prompt unanswered past `prompt_timeout` → cancelled.
- **Mixed versions:** current bridge against previous server and the other way round.
- **Real agents:** `claude-agent-acp` and `codex-acp` smoke tests behind a build tag.

## 10. Milestones

0. **M0 – Spike (about a day).** Check the riskiest assumptions with real agents before building: WebSockets and large messages through a quick tunnel; whether agents exit when stdin closes; whether `session/load` returns a turn that finished with nobody connected; what each agent does when a permission is cancelled.
1. **M1 – Relay.** Server with tokens, workspaces and rewrites; bridge with the URL form; management endpoints. A stdio client can use a remote Claude Code.
2. **M2 – Durable links.** Resume, disk spool, link states and timers (3.1), turn tracking (3.7), lost-session handling, disconnect and client-quit tests.
3. **M3 – Polish the CLI.** Saved remotes, `actp doctor`, `actp agents`, mixed-version tests.
4. **M4 – Tray and tunnel.** Tray, keychain, cloudflared.
5. **M5 – Release.** Signed builds, installers, docs site.

## 11. Open points

1. **Pi** – preset uses the community `pi-acp` adapter. Verify it over a live handshake before release.
2. **ACP v2** – when v2 ships, check that the rewrites in 3.3 and the settle order in 3.2 still match (for example, held prompts are answered with `-32800` on cancel).

## 12. Implementation status

What v0.1.0 does:

- **Server and bridge:** token auth with no local exception, management endpoints, and the wire format with acks, heartbeats, send window, resume and `bye`. Link states (attached, detached, unattended) with `idle_close`, `prompt_timeout`, `max_unattended` and `on_client_exit`, the settle order on link end, and output for a client that comes back after the agent exited. Rewrites: file and terminal stripping, cwd resolution (`actp://`, workspace paths, `map`, opt-in fallback), MCP filtering, permission policies, terminal-auth hints. Session takeover on `session/load`. Replay buffer spilled to a private spool file. Probing and login status from traffic. Audit log. Agent process groups and cleanup after a crash. Login-shell environment for agents. Config reload on `SIGHUP`.
- **CLI:** `serve`, the bridge with `-p` for one-shot prompts, `token`, `remote`, `agents`, `tunnel install`, `doctor`, `tray`, `version`. Remote tokens in the OS keychain, with a private file as fallback.
- **Tunnel:** quick and named Cloudflare tunnels supervised by `actp serve`. `cloudflared` runs with its own empty config, so a `~/.cloudflared/config.yml` cannot take the tunnel over. `cloudflared` can be downloaded with a checksum pinned in actp. The server checks its own public URL (resolving through 1.1.1.1, after a short wait) and reports whether it is reachable. `cloudflared`'s output is kept in `~/.actp/logs/cloudflared.log`.
- **Desktop:** a local dashboard with a server tab (setup from scratch, agents, folders, client tokens with revoke, connections, tunnel status) and a bridge tab (remotes with edit, the agents each offers, commands to copy, installing the `actp` command). It listens on loopback only and needs a one-time link, a session cookie, the right `Host` and a custom header on writes. A menu bar app (`actp.app` on macOS, tray builds for Linux and Windows) with start at login. The app logs to `~/.actp/logs/actp.log`.
- **Docker (after v0.1.0):** an image with actp, Node.js and `cloudflared`, but no agents. `actp container` sets it up from environment variables and installs the agents named in `ACTP_AGENTS`. The dashboard there has a password, an agent installer and a terminal. See `docs/docker.md`.
- **MCP door (after v0.1.1):** `actp mcp`, a stdio MCP server with async tasks, follow-ups, permission modes (`auto_deny`, `auto_allow`, `forward` through elicitation, `app`), signed webhooks, an MCP App task view and a depth limit, plus an MCP clients section in the dashboard. `actp serve` starts agents with `ACTP_DEPTH` one higher than its own. See `docs/mcp.md` and the Agent Skill in `skills/actp`.
- **Release:** CI on Linux, macOS and Windows, including building `actp.app` on a Mac runner. Tagging `v*` builds every platform into a draft GitHub release.
- **Checked with real agents:** a full prompt with Droid through a quick tunnel, from one Mac to another (thinking, answer, stop reason). Handshakes and sessions with the Claude, OpenCode and Grok adapters (`docs/agents.md`).

Since v0.1.1, in the Rust build only (`rust/`):

- **Relay mode and the relay** (`docs/relay.md`): machines connect out to one relay with their device certificates; callers reach them through it with caller certificates, over TLS end to end to the machine's device certificate, so the relay carries bytes it cannot read. The relay routes, tracks who is online, holds the org-wide stop and writes its half of the audit. The Go server has no relay mode.
- **Org mode** (`docs/relay.md`): callers present signed papers instead of actp tokens. A verifier supplied by the embedding program checks them against their issuer; the machine then checks that they name it and carry the required grant.

Not yet:

- Signed and notarized builds. Releases carry Sigstore build provenance, but the macOS app is ad-hoc signed (fine on your own Mac, Gatekeeper warns elsewhere) and Windows builds have no Authenticode signature. Both need certificates bought from Apple and a Windows code-signing CA.
- Named tunnels set up locally with `cloudflared tunnel create` (credentials file and `config.yml`). Named mode takes a dashboard token today.
- Turn tracking for ACP v2 beyond the "recent output" rule.
- Tray icon on real Linux and Windows desktops (built and tested in CI, not tried by hand).
- Not yet checked with real agents: a network drop mid-turn, `session/load` after an unattended turn, cancelled permissions.
