---
name: actp
description: Hand work to a coding agent on another machine (Claude Code, Codex, Droid, Gemini, Grok, Pi and others) through the actp MCP server. Use when the user asks to send, delegate or dispatch a task to another agent or machine ("ask Codex to…", "have Claude on the workstation…", "run this on my server"), when a task needs files, tools or logins that live on another machine, or when work can run in parallel on another agent. Needs the actp MCP server (`actp mcp`) to be connected.
---

# Using remote agents through actp

The actp MCP server lets you send a task to a coding agent that runs on another machine. That agent works on its own machine, with its own files, tools and logins. You get back its final answer and a short summary of what it did.

Matches `actp mcp` as built (phase 1 of `docs/mcp.md`).

## The tools

| Tool | Use it to |
| --- | --- |
| `agents_list` | See which agents you can use, whether they are ready, and which workspaces (folders) they may work in. |
| `task_start` | Start a task. Returns a `task_id` and a `session_id`. |
| `task_wait` | Wait for a task, or check on it. Returns the state, and the result once the task has ended. |
| `task_cancel` | Stop a task. |
| `task_transcript` | Read the full record of what the agent did, page by page. Only when you need detail. |

## How to run a task

1. **Pick the agent.** Call `agents_list` once per conversation. Agents are named `agent@remote`, for example `codex@workstation`. Use one whose status is `ready`. If the user named an agent or machine, use that one.
2. **Pick the workspace.** Workspaces are named `actp://name`. Use the one the user means. If you are not sure, ask; do not guess between two repos.
3. **Write a prompt that stands alone.** The remote agent has none of your context. It has not seen this conversation, your files or the user's goal. See "Writing the prompt" below.
4. **Start it.** Call `task_start` with `agent`, `workspace` and `prompt`. Set `wait_seconds` (up to about 50) for quick tasks, so the result can come back in the same call.
5. **Wait for it.** While the state is `running`, call `task_wait` with `timeout_seconds` of about 50. It returns early when the state changes. Repeat. Long tasks take 10–30 minutes; that is normal. Between waits, tell the user briefly that the task is still running, or do other useful work.
6. **Use the result.** Read the final message and the summary (files changed, tool calls, time). Check it against what the user asked for. Report back in your own words, and say which agent and machine did the work.

## Writing the prompt

Write it like a brief for a capable colleague who just walked in:

- **The goal**, and why it matters, in one or two sentences.
- **Where:** the files, folders or branch involved, as paths in the workspace.
- **What you already know:** errors, findings, decisions the user made. Paste short error text instead of describing it.
- **What done looks like:** tests pass, a file exists, a question is answered.
- **Limits:** what not to touch, and whether it may commit or push. Say "do not push" unless the user asked for a push.
- **What to send back:** for example "reply with the root cause and the diff summary".

Never put secrets, tokens or passwords in a prompt.

## Follow-ups

To continue the same conversation with the remote agent, call `task_start` again with the same `session_id`. The agent remembers the earlier turns. Only one turn runs per session at a time: wait for the current one to end first.

Start a new session (no `session_id`) for an unrelated task.

## Modes

Some agents start in a mode that asks for nothing (Claude Code in `auto` or `acceptEdits`). When the user wants to approve edits or commands, pass `mode: "default"` to `task_start`, so the agent asks and the prompts reach the user.

## When a task is `waiting`

`waiting` means the remote agent needs a person to answer a question or approve an action. You cannot answer it. Depending on the setup, the person sees an Approve and Deny prompt in this app, or a question from the host.

- Tell the user what the task is waiting for (from `task_wait`) and that they need to answer it.
- Keep calling `task_wait`. The task goes on once they answer.
- If nobody answers in time, the request is cancelled and the agent carries on without it, or stops.

If a task fails because an action was denied, do not try to get around the denial with a reworded prompt. Tell the user what was denied.

## Stopping

Call `task_cancel` when the user asks to stop, or when the task is clearly going the wrong way (for example, it works in the wrong repo). Say that you cancelled it and why.

## The transcript

`task_transcript` can be long. Use it only when the final message is not enough, for example to see why a task failed or which commands ran. Start with `detail: "messages"`, and use `tools` or `full` only when needed. Read a page at a time.

## Webhooks

Only for callers with a public HTTPS address, such as a hosted bot. Pass `webhook: { url, secret }` to `task_start`. actp sends a ping with `"event": "done"` when the task ends, or `"event": "waiting"` when it needs a person. The ping carries only the `task_id`: call `task_wait` to get the state and result. If you run on a laptop or in a terminal, skip webhooks and poll.

## Running several tasks

You can run tasks on several agents at once, for example one agent reviewing while another writes tests. Start them all, then wait on each. Stay within the limit; if `task_start` says too many tasks are running, wait for one to end. Do not start the same task on two agents unless the user asked for a comparison.

## Errors

| Error or state | What to do |
| --- | --- |
| Agent status `auth_required` | The agent is not logged in on its machine. Tell the user to log it in there (for example `claude /login`). You cannot fix this. |
| Workspace not allowed | The token may not use that folder. Pick another from `agents_list`, or tell the user. |
| Server busy | Too many open links. Wait and try again later, or tell the user. |
| Depth limit reached | You are already a delegated agent, and the chain is as deep as allowed. Do the work yourself or report back. Do not try to get around it. |
| `failed` | Read the final message, then the transcript if needed. Retry once only when the cause is clear and fixable. |
| `cancelled` | Someone stopped it. Do not restart it unless the user asks. |

## Do not

- Do not send work to a remote agent that you can do well yourself in a few steps.
- Do not delegate a task back to the agent that sent it to you.
- Do not claim the remote agent did something its result does not show.
