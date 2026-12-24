"""Serveur MCP des incidents et données de menace. Les droits sont relus à chaque appel, à partir du secret de session."""
import os

from mcp.server.fastmcp import FastMCP

from cybersecassist.analysis.urls import check_urls
from cybersecassist.security.accounts import authorize
from cybersecassist.services.incidents import store
from cybersecassist.threat import snapshots

server = FastMCP("CyberSecAssist incidents")


def _context():
    return os.environ["CYBERSEC_DB"], os.environ["CYBERSEC_SESSION"]


@server.tool()
def lookup_cve(cve_ids: list[str]) -> dict:
    """Fiches NVD de la copie locale : description, score CVSS, produits touchés."""
    authorize(*_context(), "threat.lookup")
    return snapshots.lookup_cve(cve_ids)


@server.tool()
def check_kev(cve_ids: list[str]) -> dict:
    """Indique si des CVE figurent au catalogue CISA des vulnérabilités exploitées (copie locale)."""
    authorize(*_context(), "threat.lookup")
    return snapshots.check_kev(cve_ids)


@server.tool()
def get_epss(cve_ids: list[str]) -> dict:
    """Probabilité d’exploitation EPSS à 30 jours (copie locale)."""
    authorize(*_context(), "threat.lookup")
    return snapshots.get_epss(cve_ids)


@server.tool()
def check_url(urls: list[str]) -> dict:
    """Contrôles statiques et recherche dans la copie locale d’OpenPhish. N’ouvre jamais l’adresse."""
    authorize(*_context(), "threat.lookup")
    return check_urls(urls)


@server.tool()
def check_asset_exposure(asset_id: str) -> dict:
    """Vulnérabilités exploitées pouvant toucher un équipement de l’inventaire fictif."""
    return store.asset_exposure(*_context(), asset_id)


@server.tool()
def get_incident_history(category: str | None = None, limit: int = 5) -> dict:
    """Incidents visibles par la personne : les siens, ceux de son groupe ou tous selon ses droits."""
    return {"incidents": store.incidents(*_context(), category=category, limit=min(limit, 10))}


@server.tool()
def get_open_tickets(limit: int = 10) -> dict:
    """Tickets non clos, pour un analyste."""
    return {"tickets": store.incidents(*_context(), open_only=True, limit=min(limit, 20), action="incident.tickets")}


@server.tool()
def create_incident_ticket(draft_id: str, title: str, description: str, category: str, severity: str, evidence: list[str],
                           approval_token: str) -> dict:
    """Crée le ticket exact approuvé par un analyste, une seule fois."""
    return store.create(*_context(), draft_id, title, description, category, severity, evidence, approval_token)


if __name__ == "__main__":
    server.run(transport="stdio")
