"""Serveur MCP stdio. L'identité de démonstration est fournie par le processus parent."""
import os

from mcp.server.fastmcp import FastMCP

from cybersecassist.services.maintenance import store as maintenance

server = FastMCP("CyberSecAssist maintenance (SAN demo)")


@server.tool()
def get_equipment_history(equipment_id: str) -> dict:
    """Lire les interventions fictives de la baie."""
    return maintenance.history(os.environ["CYBERSEC_DB"], os.environ["CYBERSEC_SESSION"], equipment_id)


@server.tool()
def get_open_tickets(equipment_id: str) -> dict:
    """Lire les tickets ouverts sur la baie."""
    return maintenance.open_tickets(os.environ["CYBERSEC_DB"], os.environ["CYBERSEC_SESSION"], equipment_id)


@server.tool()
def create_ticket(equipment_id: str, title: str, description: str, approval_token: str) -> dict:
    """Créer le ticket exact approuvé dans l'interface, une seule fois par approbation."""
    return maintenance.create(os.environ["CYBERSEC_DB"], os.environ["CYBERSEC_SESSION"],
                              equipment_id, title, description, approval_token)


if __name__ == "__main__":
    server.run(transport="stdio")
