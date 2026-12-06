"""HAMIRDA MCP bridge for OpenCode (stdio transport)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from tools.dnsinfo import lookup
from tools.ports import COMMON_PORTS, scan_ports

mcp = FastMCP("hamirda")
HISTORY = Path.home() / ".local" / "share" / "hamirda" / "scope_history.json"


@mcp.tool()
def list_scope_history() -> dict:
    """Return local HAMIRDA Watchtower snapshots (domains and discovered hosts)."""
    if not HISTORY.exists():
        return {"status": "empty", "scopes": {}}
    try:
        data = json.loads(HISTORY.read_text(encoding="utf-8"))
        return {"status": "ok", "scopes": data}
    except (OSError, ValueError) as exc:
        return {"status": "error", "message": str(exc)}


@mcp.tool()
async def dns_intelligence(domain: str) -> dict:
    """Query DNS records for a domain the user is authorized to assess."""
    info = await lookup(domain)
    return {
        "domain": info.domain,
        "sections": [
            {"type": section.kind, "title": section.title,
             "values": list(section.values), "fields": list(section.fields),
             "records": list(section.records)}
            for section in info.sections
        ],
    }


@mcp.tool()
async def inspect_common_ports(host: str) -> dict:
    """Check HAMIRDA's curated common TCP ports on an authorized host."""
    hits = await scan_ports(host, ports=COMMON_PORTS, timeout=1.2, concurrency=120)
    return {
        "host": host,
        "checked_ports": len(COMMON_PORTS),
        "open": [
            {"port": hit.port, "ip": hit.ip, "service": hit.service,
             "banner": hit.banner[:240]}
            for hit in hits
        ],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
