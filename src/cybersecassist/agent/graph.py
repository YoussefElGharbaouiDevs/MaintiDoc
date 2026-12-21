"""Graphe borné de recherche, consultation MCP, vérification et approbation."""
import json
import re

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import ValidationError

from cybersecassist.agent.model import sources
from cybersecassist.agent.schemas import Answer, Plan, State
from cybersecassist.domain import load_domain


def citation_issue(answer, evidence):
    allowed = {r["id"] for r in evidence}
    if answer["status"] == "answered" and not answer["citations"]:
        return "Aucune citation pour la réponse."
    if set(answer["citations"]) - allowed:
        return "Référence absente des preuves transmises."
    return ""


def clarify(reason):
    return {"status": "needs_clarification", "answer": load_domain().ui.clarification,
            "citations": [], "uncertainties": [reason]}


def table_definition(question, evidence, document_context=""):
    """Lookup for one explicitly named table key in the active manual."""
    match = re.fullmatch(
        r"(?:que signifie|quelle est la signification du)\s+(?:(?:le )?code\s+)?"
        r"([a-z]+(?:-[a-z0-9]+)+)(?:\s+(?:sur|pour)\s+(?:le |la )?([\w -]+))?\s*\??",
        question.strip(), flags=re.IGNORECASE)
    if not match:
        return None
    if match[2] and match[2].strip().casefold() not in " ".join(document_context.casefold().split()):
        return None
    key = match[1].casefold()
    rows = [r for r in evidence if r.get("type") == "tableau" and
            r["text"].split(" | ", 1)[0].partition(":")[2].strip().casefold() == key]
    if len(rows) != 1:
        return None
    row = rows[0]
    return {"status": "answered", "answer": row["text"], "citations": [row["id"]], "uncertainties": []}


def build_graph(search, model, tool, *, allow_reads=True, allow_ticket=True):
    service, detects_incidents = load_domain().service, bool(load_domain().prompts.intent)

    def intent(state):
        if not detects_incidents:
            return {"incident": False}
        try:
            return {"incident": model.intent(state["question"]).incident}
        except ValidationError:
            return {"incident": False}

    def plan(state):
        if not service:  # Ni outil ni ticket dans ce domaine : pas d’appel au modèle.
            return {"reads": [], "want_ticket": False, "versions": getattr(model, "versions", {})}
        try:
            decision = model.plan(state["question"])
        except ValidationError:
            decision = Plan(reads=[], want_ticket=False)
        planned = [name for name in decision.reads if name in service.reads]
        return {"reads": list(dict.fromkeys([*state.get("reads", []), *planned])) if allow_reads else [],
                "want_ticket": allow_ticket and (state.get("want_ticket", False) or decision.want_ticket),
                "versions": getattr(model, "versions", {})}

    def read(state):
        records = []
        for name in dict.fromkeys(state.get("reads", [])):
            if name not in service.reads:
                raise ValueError("Consultation inconnue.")
            result = tool(name, service.arguments)
            records.append({"id": f"MCP-{name}", "type": "mcp", "text": json.dumps(result, ensure_ascii=False)})
        return {"records": records}

    def retrieve(state):
        attempt = state.get("attempt", 0) + 1
        options = {"incident": True} if state.get("incident") else {}
        return {"attempt": attempt, "search": search(state["question"], attempt, **options)}

    def generate(state):
        if not sources(state):
            return {"answer": clarify("Aucune preuve disponible.")}
        if not state.get("has_photo"):
            definition = table_definition(state["question"], sources(state), state.get("document_context", ""))
            if definition:
                return {"answer": definition}
        try:
            return {"answer": Answer.model_validate(model.answer(state)).model_dump()}
        except ValidationError:
            return {"answer": clarify("La sortie structurée du modèle est invalide.")}

    def verify(state):
        answer = state["answer"]
        issue = citation_issue(answer, sources(state))
        if issue or answer["status"] != "answered":
            return {"supported": False, "reason": issue or "Précision demandée par le modèle."}
        if not state.get("has_photo") and answer == table_definition(
                state["question"], sources(state), state.get("document_context", "")):
            return {"supported": True, "reason": "Définition reproduite à l’identique depuis la ligne de tableau citée."}
        try:
            verdict = model.verify(state)
        except ValidationError:
            return {"supported": False, "reason": "La vérification du modèle est inexploitable."}
        kept = [ref for ref in dict.fromkeys(answer["citations"]) if ref in verdict.supporting_citations]
        return {"supported": verdict.supported and bool(kept), "reason": verdict.reason,
                "answer": {**answer, "citations": kept}}

    def route(state):
        if state["supported"]:
            return "draft" if state.get("want_ticket") else END
        if state["answer"]["status"] == "needs_clarification" and not citation_issue(state["answer"], sources(state)):
            return END
        return "retrieve" if state["attempt"] < 2 else "clarification"

    def draft(state):
        answer = state["answer"]
        refs = [f"{r.get('document', 'MCP')} · {r['id']}" +
                (f" · p. {r['page']}" if r.get('page') else "")
                for r in sources(state) if r["id"] in answer["citations"]]
        return {"draft": {**service.arguments, "title": state["question"][:120],
                          "description": answer["answer"] + "\nSources : " + ", ".join(refs)}}

    def approval(state):
        token = interrupt(state["draft"])
        if not token:
            return {"ticket": {"status": "cancelled"}}
        return {"ticket": tool(service.create, {**state["draft"], "approval_token": token})}

    graph = StateGraph(State)
    for name, node in [("intent", intent), ("plan", plan), ("read", read), ("retrieve", retrieve), ("generate", generate), ("verify", verify),
                       ("draft", draft), ("approval", approval),
                       ("clarification", lambda s: {"answer": clarify(s["reason"])})]:
        graph.add_node(name, node)
    for start, end in [(START, "intent"), ("intent", "plan"), ("plan", "read"), ("read", "retrieve"), ("retrieve", "generate"), ("generate", "verify"),
                       ("draft", "approval"), ("approval", END), ("clarification", END)]:
        graph.add_edge(start, end)
    graph.add_conditional_edges("verify", route, ["retrieve", "draft", "clarification", END])
    return graph.compile(checkpointer=InMemorySaver())

