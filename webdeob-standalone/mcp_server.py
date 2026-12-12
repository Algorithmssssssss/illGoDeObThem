import os

from mcp.server.mcpserver import MCPServer

from webdeob_tools import register_webdeob_tools

server = MCPServer(
    "webdeob",
    instructions="Read saved WebDeOb captures and summarize passive endpoint, runtime, and environment findings.",
)
register_webdeob_tools(server, os.environ.get("WEBDEOB_API_BASE", "http://localhost:8080/api"))

if __name__ == "__main__":
    server.run()
