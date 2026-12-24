"""Traitement complet d’une demande : analyse statique, tri, lectures MCP, recherche, réponse vérifiée et gravité."""
import re
import time

from langsmith import tracing_context

from cybersecassist.agent.graph import UNKNOWN, build_graph
from cybersecassist.agent.model import ApiModel, sources
from cybersecassist.analysis import submission
from cybersecassist.analysis.email import analyze_capture
from cybersecassist.analysis.severity import CATEGORIES, propose
from cybersecassist.security.accounts import ANALYST, authorize
from cybersecassist.services.mcp import INCIDENTS, call_tools

STAGES = {"observe": "Tri de la demande", "intent": "Consultation des outils", "read": "Recherche dans les guides",
          "retrieve": "Rédaction de la réponse", "generate": "Vérification des sources"}
PASSAGES = 5


def _source(record, number=None):
    kind = {"mcp": "tool", "observation": "submission", "image": "figure"}.get(record["type"], "passage")
    return {"number": number, "id": record["id"], "kind": kind, "title": record.get("title", ""), "section": record.get("section", ""),
            "page": record.get("page"), "url": record.get("attack_url") or record.get("source_url"),
            "attribution": record.get("attribution"), "excerpt": record.get("text", "")[:1600]}


def _tidy(answer, citations):
    """Retire les identifiants que le modèle recopie parfois dans le texte, ainsi que les listes vides."""
    for identifier in citations:
        answer = answer.replace(f"[{identifier}]", "").replace(f"({identifier})", "")
    return re.sub(r"[ \t]+([.,;])", r"\1", re.sub(r"\[\s*\]\s*:?", "", answer)).strip()


class Assistant:
    """search(question, groups, **options) : recherche du corpus. model : fabrique compatible avec ApiModel."""

    def __init__(self, path, search, model=None, tools=call_tools):
        self.path, self.search, self.model, self.tools = path, search, model, tools

    def answer(self, actor, question, email=None, photo=None, on_stage=lambda stage: None):
        started = time.monotonic()
        user = authorize(self.path, actor, "generation")

        def check():
            return authorize(self.path, actor, "document.search")

        model = (self.model or ApiModel)(photo, check)  # Une clé absente arrête la demande avant la recherche.
        on_stage("Lecture de la capture" if photo else "Analyse de la demande")
        analysis = submission.analyze(question, email)
        planned = submission.plan_reads(analysis, user.role == ANALYST)

        def search(query, attempt, **options):
            return self.search(query, [check().group], limit=PASSAGES, attempt=attempt, image_limit=1, photo=photo, **options)

        facts = {}

        def reader(calls):
            results = self.tools(INCIDENTS, self.path, actor, calls, keep_errors=True)
            facts.update({name: result for (name, _), result in zip(calls, results)})
            return results

        graph = build_graph(search, model, None, reader=reader, planned=planned, triage=True, context=submission.summary(analysis))
        state = {"question": analysis["asked"], "has_photo": bool(photo)}
        evidence = submission.record(analysis)
        if evidence:
            state["submission"] = evidence
        with tracing_context(enabled=False):
            for update in graph.stream(state, {"configurable": {"thread_id": "demande"}}, stream_mode="updates"):
                for node, values in update.items():
                    state.update(values or {})
                    if node in STAGES:
                        on_stage(STAGES[node])
        return self._result(state, analysis, facts, model, time.monotonic() - started)

    def _result(self, state, analysis, facts, model, seconds):
        triage = {**UNKNOWN, **(state.get("triage") or {})}
        email = analysis["email"]
        if (email or {}).get("indicators") and triage["category"] == "other_unclear":
            triage["category"] = "phishing"
        listed = any(r.get("listed") for r in facts.get("check_kev", {}).get("results", [])) or bool(facts.get("check_asset_exposure", {}).get("exposures"))
        severity = None
        if state["incident"] or email:
            severity = propose(triage["category"], triage["impact"], triage["scope"], kev_listed=listed,
                               internet_facing=facts.get("check_asset_exposure", {}).get("internet_facing", False),
                               exfiltration=triage["category"] == "data_leak" and triage["impact"] == "significant")
        capture = analyze_capture(state["observation"].get("visible_text")) if state.get("capture") else None
        answer, available = state["answer"], sources(state)
        cited = [r for ref in answer["citations"] for r in available if r["id"] == ref]
        indicators = [i["text"] for found in (email, capture) if found for i in found["indicators"]]
        text = _tidy(answer["answer"], [r["id"] for r in available])
        subject = (email or {}).get("headers", {}).get("subject") or state["question"]
        return {
            "status": answer["status"], "answer": text, "uncertainties": answer["uncertainties"], "supported": state["supported"],
            "check": state["reason"], "attempts": state["attempt"], "incident": bool(state["incident"] or email),
            "category": triage["category"], "category_label": CATEGORIES[triage["category"]], "severity": severity,
            "sources": [_source(r, n) for n, r in enumerate(cited, 1)],
            "consulted": [_source(r) for r in available if r["id"] not in answer["citations"]],
            "figures": [{"id": r["id"], "source_id": r.get("source_id"), "image": r.get("image"), "caption": r.get("text", "")[:200],
                         "page": r.get("page"), "title": r.get("title", "")} for r in state["search"]["images"]],
            "email": email, "capture": capture, "tools": [{"name": n, "result": r} for n, r in facts.items()], "observation": state.get("observation") or None,
            "versions": getattr(model, "versions", {}), "seconds": round(seconds, 1),
            "draft": {"title": f"{CATEGORIES[triage['category']]} : {' '.join(subject.split())}"[:160], "category": triage["category"],
                      "severity": severity["level"] if severity else "low",
                      "description": f"Demande : {state['question'][:1500]}\n\nRéponse de l’assistant ({'vérifiée' if state['supported'] else 'non vérifiée'}) :\n{text}",
                      "evidence": indicators[:8] + [f"Source : {r.get('title', '')} › {r.get('section', '')}"[:300] for r in cited if r["type"] not in ("mcp", "observation")]},
        }
