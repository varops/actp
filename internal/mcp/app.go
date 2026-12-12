package mcp

import _ "embed"

// appHTML is the MCP App at ui://actp/task: a live view of one task, with
// buttons for permission prompts (docs/mcp.md section 7). It is one file
// with no outside resources.
//
//go:embed app.html
var appHTML string
