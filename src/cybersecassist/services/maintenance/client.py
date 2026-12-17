import asyncio
import json
import sys
import os
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from maintidoc.paths import PROJECT_ROOT


async def _call(path, actor, name, arguments):
    env = {"MAINTIDOC_SESSION": actor, "MAINTIDOC_DB": str(Path(path).resolve())}
    for variable in ("MAINTIDOC_DATA_KEY", "MAINTIDOC_DOMAIN"):
        if os.getenv(variable):
            env[variable] = os.environ[variable]
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "maintidoc.maintenance_server"],
                                   cwd=str(PROJECT_ROOT),
                                   env=env)
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            result = await session.call_tool(name, arguments)
            if result.isError:
                raise RuntimeError(" | ".join(item.text for item in result.content if item.type == "text"))
            if result.structuredContent is not None:
                return result.structuredContent
            for item in result.content:
                if item.type == "text":
                    decoded = json.loads(item.text)
                    if isinstance(decoded, dict):
                        return decoded
            raise ValueError("Réponse MCP sans objet JSON.")


def call_tool(path, actor, name, arguments):
    return asyncio.run(_call(path, actor, name, arguments))
