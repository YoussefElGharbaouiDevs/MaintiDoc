"""Client du service de démonstration SAN."""
from cybersecassist.services.mcp import call_tools

MODULE = "cybersecassist.services.maintenance.server"


def call_tool(path, actor, name, arguments):
    return call_tools(MODULE, path, actor, [(name, arguments)])[0]
