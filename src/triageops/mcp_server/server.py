"""MCP server exposing the investigation tools over streamable HTTP.

Run: python -m triageops.mcp_server.server   (listens on 0.0.0.0:8001, path /mcp)
"""

from typing import Any

from mcp.server.fastmcp import FastMCP

from triageops.mcp_server import tools

mcp = FastMCP("triageops-tools", host="0.0.0.0", port=8001)


@mcp.tool()
async def query_siem(host: str, end_time: str, minutes: int = 15) -> dict[str, Any]:
    """Return Wazuh alerts on `host` in the `minutes` before `end_time` (ISO 8601)."""
    return await tools.query_siem(host, end_time, minutes)


@mcp.tool()
async def lookup_ip(ip: str) -> dict[str, Any]:
    """Return the AbuseIPDB reputation of a public IP address."""
    return await tools.lookup_ip(ip)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
