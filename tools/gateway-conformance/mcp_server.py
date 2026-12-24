"""A small sample MCP server (streamable HTTP, JSON answers) for the gateway conformance test.

It serves two tools and counts the tools/call requests that reach it (GET /calls), so the test can prove that a
refused call never ran. Python's standard library only.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = [
    {"name": name, "description": "A sample tool.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}}
    for name in ("catalog.read", "metrics.query")
]
CALLS = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, body=None):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if data:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/calls":
            self.reply(200, CALLS)
        else:
            self.reply(405)

    def do_DELETE(self):
        self.reply(200)

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        method, params = msg.get("method"), msg.get("params") or {}
        if "id" not in msg:
            self.reply(202)
            return
        if method == "initialize":
            result = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "sample", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            CALLS.append(params.get("name"))
            result = {"content": [{"type": "text", "text": "ran " + str(params.get("name"))}]}
        else:
            result = {}
        self.reply(200, {"jsonrpc": "2.0", "id": msg["id"], "result": result})

    def log_message(self, fmt, *args):
        print(fmt % args)


ThreadingHTTPServer(("", 8000), Handler).serve_forever()
