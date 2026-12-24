"""Client MCP stdio commun : une session, un sous-processus, plusieurs lectures."""
import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from cybersecassist.settings import PROJECT_ROOT, env

INCIDENTS = "cybersecassist.services.incidents.server"


def _decode(result):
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


async def _call(module, path, actor, calls, keep_errors):
    variables = {"CYBERSEC_SESSION": actor, "CYBERSEC_DB": str(Path(path).resolve())}
    for variable in ("DATA_KEY", "DOMAIN", "DATA_DIR"):
        if env(variable):
            variables[f"CYBERSEC_{variable}"] = env(variable)
    params = StdioServerParameters(command=sys.executable, args=["-m", module], cwd=str(PROJECT_ROOT), env=variables)
    results = []
    async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as session:
        await session.initialize()
        for name, arguments in calls:
            try:
                results.append(_decode(await session.call_tool(name, arguments)))
            except RuntimeError as exc:
                if not keep_errors:
                    raise
                results.append({"error": str(exc)[:300]})
    return results


def call_tools(module, path, actor, calls, keep_errors=False):
    """calls : [(outil, arguments)]. keep_errors : un refus devient un résultat, les autres lectures continuent."""
    return asyncio.run(_call(module, path, actor, calls, keep_errors)) if calls else []
