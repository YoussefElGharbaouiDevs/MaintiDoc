import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from cybersecassist.settings import PROJECT_ROOT, env


async def _call(path, actor, name, arguments):
    variables = {"CYBERSEC_SESSION": actor, "CYBERSEC_DB": str(Path(path).resolve())}
    for variable in ("DATA_KEY", "DOMAIN"):
        if env(variable):
            variables[f"CYBERSEC_{variable}"] = env(variable)
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "cybersecassist.services.maintenance.server"],
                                   cwd=str(PROJECT_ROOT),
                                   env=variables)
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
