"""Graphe d’approbation : il s’arrête sur le brouillon et ne reprend qu’avec la décision d’un analyste.

L’état persistant ne contient que l’identifiant et l’empreinte du brouillon. Le contenu reste chiffré dans le registre
et le jeton d’approbation n’est jamais écrit dans les points de reprise.
"""
import sqlite3
from contextlib import contextmanager
from typing import TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from cybersecassist.services.incidents import store
from cybersecassist.services.mcp import INCIDENTS, call_tools


class TicketState(TypedDict, total=False):
    draft_id: str
    decision: str
    ticket: dict


@contextmanager
def _graph(path, create=None):
    def approval(state):
        return {"decision": interrupt({"draft_id": state["draft_id"]})}

    graph = StateGraph(TicketState)
    graph.add_node("approval", approval)
    graph.add_node("create", lambda state: {"ticket": create(state["draft_id"])})
    graph.add_edge(START, "approval")
    graph.add_conditional_edges("approval", lambda s: "create" if s["decision"] == "approved" else END, ["create", END])
    graph.add_edge("create", END)
    connection = sqlite3.connect(path.with_name("checkpoints.sqlite"), timeout=15, check_same_thread=False)
    try:
        yield graph.compile(checkpointer=SqliteSaver(connection))
    finally:
        connection.close()


def _config(draft_id):
    return {"configurable": {"thread_id": draft_id}}


def open_ticket(path, actor, values, channel="web"):
    """Enregistre le brouillon puis met le graphe en attente d’un analyste."""
    draft_id = store.submit(path, actor, values, channel)
    with _graph(path) as graph:
        graph.invoke({"draft_id": draft_id}, _config(draft_id))
    return draft_id


def approve_ticket(path, actor, draft_id, digest):
    """L’analyste approuve l’empreinte affichée ; le ticket est créé par l’outil MCP avec un jeton à usage unique."""
    token = store.approve(path, actor, draft_id, digest)
    draft = store.draft(path, actor, draft_id)

    def create(identifier):
        arguments = {k: draft[k] for k in store.FIELDS}
        return call_tools(INCIDENTS, path, actor, [("create_incident_ticket", {"draft_id": identifier, **arguments, "approval_token": token})])[0]

    with _graph(path, create) as graph:
        state = graph.get_state(_config(draft_id))
        if not state.next:  # Point de reprise perdu : le brouillon reste valable, le graphe repart de l’attente.
            graph.invoke({"draft_id": draft_id}, _config(draft_id))
        elif state.next == ("create",):  # Création interrompue après la décision : on la termine.
            return graph.invoke(None, _config(draft_id))["ticket"]
        return graph.invoke(Command(resume="approved"), _config(draft_id))["ticket"]


def reject_ticket(path, actor, draft_id, reason):
    store.reject(path, actor, draft_id, reason)
    with _graph(path) as graph:
        if graph.get_state(_config(draft_id)).next == ("approval",):
            graph.invoke(Command(resume="rejected"), _config(draft_id))
