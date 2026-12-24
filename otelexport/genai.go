package main

import "strings"

// The names taken from the OpenTelemetry GenAI semantic conventions, in one place. They were read in
// open-telemetry/semantic-conventions-genai at the commit below (model/gen-ai/registry.yaml and
// docs/gen-ai/execute-tool.md). Every one of them is at stability "development" there, so they can change: when they do,
// change this file, the commit and docs/core/otel.md together.
const genAIConventionsCommit = "984cd33869dc48a0121705af82e74f4a49915ac6"

const (
	attrOperationName = "gen_ai.operation.name"
	attrToolName      = "gen_ai.tool.name"
	attrAgentName     = "gen_ai.agent.name"

	operationExecuteTool = "execute_tool"
)

// recordEvents are the values of a record's `tool` that name the kind of request rather than a tool the agent ran. A
// record of one of them says no operation and no tool name: "model.call" does not say which of the conventions' model
// operations it was, "session.open" opens a session and invokes nothing, and "foreign.unparsable" is a refused request
// that named no tool.
var recordEvents = map[string]bool{"model.call": true, "session.open": true, "foreign.unparsable": true}

// protocolMethod is whether a foreign record's tool is an MCP protocol method: the foreign profile records one under
// its method name, and no tool ran.
func protocolMethod(tool string) bool {
	switch tool {
	case "initialize", "ping", "tools/list":
		return true
	}
	return strings.HasPrefix(tool, "notifications/")
}
