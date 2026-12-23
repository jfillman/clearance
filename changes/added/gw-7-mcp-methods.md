- Foreign profile (beta): the core decides the MCP protocol methods `initialize`, `ping`, `tools/list` and
  `notifications/*` as tier 0 and allows them, recorded like any foreign decision (`resource` is optional for them). A
  closed list that is not configurable; a tripwire or bundle rule can still deny one, and any other method
  (`resources/read`, ...) is still refused `unsupported-action`.
