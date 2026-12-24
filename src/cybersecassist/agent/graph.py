"""Graphe borné de recherche, consultation MCP, vérification et approbation."""
import json
import re

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import ValidationError

from cybersecassist.agent.model import in_english, sources, wrong_language
from cybersecassist.agent.schemas import Answer, Plan, State
from cybersecassist.analysis.submission import capture_record, reassures
from cybersecassist.domain import load_domain


# Termes anglais ajoutés à la recherche : les guides sont en anglais et la question peut être très courte.
CATEGORY_TERMS = {
    "phishing": "phishing email reporting and response", "account_compromise": "compromised account credentials",
    "malware": "malware infection", "ransomware": "ransomware response", "suspicious_login": "suspicious login valid accounts",
    "vulnerability_exposure": "vulnerability response patching", "data_leak": "data exfiltration breach",
    "denial_of_service": "denial of service", "policy_violation": "security policy", "other_unclear": ""}
UNKNOWN = {"incident": False, "category": "other_unclear", "impact": "none_observed", "scope": "one_user"}
REASSURANCE = "La réponse présente le message comme sûr, ce que rien ne peut prouver. Décris les indices et leurs limites."
LANGUAGE = "The question is in English but the answer was in French. Write it in English."
OUT_OF_TIME = "Temps de calcul épuisé pendant le second essai."


def search_text(state, context=""):
    """Question, complétée par la lecture de la capture : sans elle, « est-ce du phishing ? » ne cherche rien d’utile.
    Une question écrite par la personne est cherchée seule : les termes anglais éloignaient des fiches françaises."""
    observation = state.get("observation") or {}
    parts = [state["question"], observation.get("summary", ""), observation.get("visible_text", "")[:400], context,
             CATEGORY_TERMS.get((state.get("triage") or {}).get("category"), "") if context or state.get("capture") else ""]
    return "\n".join(part for part in parts if part.strip())


def citation_issue(answer, evidence):
    allowed = {r["id"] for r in evidence}
    if answer["status"] == "answered" and not answer["citations"]:
        return "Aucune citation pour la réponse."
    if set(answer["citations"]) - allowed:
        return "Référence absente des preuves transmises."
    return ""


def clarify(reason, question=""):
    ui = load_domain().ui
    return {"status": "needs_clarification", "answer": in_english(question) and ui.clarification_en or ui.clarification,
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


def build_graph(search, model, tool, *, allow_reads=True, allow_ticket=True, reader=None, planned=(), triage=False, context=""):
    """reader et planned : lectures MCP déjà choisies par règles, exécutées en une session (service d’incidents).
    triage : catégorie, impact et étendue en plus de la détection d’incident. context : résumé de l’envoi analysé."""
    service, prompts = load_domain().service, load_domain().prompts

    def observe(state):
        if not prompts.visual_analysis or not state.get("has_photo"):
            return {"observation": {}}
        try:
            observation = model.observe().model_dump()
            return {"observation": observation, "capture": capture_record(observation)}
        except ValidationError:
            return {"observation": {}}

    def intent(state):
        if triage and prompts.triage:
            seen = state["observation"]
            described = [state["question"], context, seen.get("summary", ""), seen.get("visible_text", "")[:600]]
            try:
                result = model.triage("\n".join(filter(None, described))).model_dump()
            except ValidationError:
                result = dict(UNKNOWN)
            return {"incident": result["incident"], "triage": result}
        if not prompts.intent:
            return {"incident": False}
        if "incident" in state:  # Déjà reconnu par l’aperçu.
            return {"incident": state["incident"]}
        summary = state["observation"].get("summary")
        try:
            return {"incident": model.intent(state["question"] + (f"\nCapture jointe : {summary}" if summary else "")).incident}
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
        for (name, arguments), result in zip(planned, reader(list(planned)) if planned else []):
            records.append({"id": f"OUTIL-{name}", "type": "mcp", "title": name, "section": json.dumps(arguments, ensure_ascii=False),
                            "text": json.dumps(result, ensure_ascii=False)[:6000]})
        if records:
            return {"records": records}
        for name in dict.fromkeys(state.get("reads", [])):
            if name not in service.reads:
                raise ValueError("Consultation inconnue.")
            result = tool(name, service.arguments)
            records.append({"id": f"MCP-{name}", "type": "mcp", "text": json.dumps(result, ensure_ascii=False)})
        return {"records": records}

    def retrieve(state):
        attempt = state.get("attempt", 0) + 1
        options = {}
        if state.get("incident"):
            options["incident"] = True
            triaged = state.get("triage") or {}
            submitted = context or state.get("capture")
            if submitted and triaged.get("category") == "phishing" and triaged.get("impact") == "none_observed":
                options["focus"] = "received"
            elif submitted and triaged.get("category") == "ransomware":
                options["focus"] = "ransomware"
        if state.get("excluded"):
            options["exclude"] = state["excluded"]
        return {"attempt": attempt, "search": search(search_text(state, context), attempt, **options)}

    def generate(state):
        if not sources(state):
            return {"answer": clarify("Aucune preuve disponible.", state["question"]), "invalid": False}
        if not state.get("has_photo"):
            definition = table_definition(state["question"], sources(state), state.get("document_context", ""))
            if definition:
                return {"answer": definition, "invalid": False}
        try:
            return {"answer": Answer.model_validate(model.answer(state)).model_dump(), "invalid": False}
        except ValidationError:
            reason = "La sortie structurée du modèle est invalide."
            return {"answer": clarify(reason, state["question"]), "invalid": True, "feedback": reason + " Réponds plus brièvement."}
        except TimeoutError:
            if state["attempt"] < 2:
                raise
            return {"answer": clarify(OUT_OF_TIME, state["question"]), "invalid": False}

    def verify(state):
        answer = state["answer"]
        issue = citation_issue(answer, sources(state))
        # Un seul nouvel essai : au second, une réponse juste dans la mauvaise langue vaut mieux qu’aucune réponse.
        if not issue and not state.get("invalid") and state["attempt"] < 2 and wrong_language(state["question"], answer["answer"]):
            return {"supported": False, "reason": LANGUAGE, "feedback": LANGUAGE, "excluded": []}
        if issue or answer["status"] != "answered":
            reason = issue or "Précision demandée par le modèle."
            if state.get("invalid"):
                reason = "La sortie structurée du modèle est invalide."
            return {"supported": False, "reason": reason, **({"feedback": issue} if issue else {})}
        if not state.get("has_photo") and answer == table_definition(
                state["question"], sources(state), state.get("document_context", "")):
            return {"supported": True, "reason": "Définition reproduite à l’identique depuis la ligne de tableau citée."}
        if (state.get("submission") or state.get("capture")) and reassures(answer["answer"]):
            return {"supported": False, "reason": REASSURANCE, "feedback": REASSURANCE}
        try:
            verdict = model.verify(state)
        except ValidationError:
            reason = "La vérification du modèle est inexploitable."
            return {"supported": False, "reason": reason, "feedback": reason}
        except TimeoutError:
            if state["attempt"] < 2:
                raise
            return {"supported": False, "reason": OUT_OF_TIME}
        kept = [ref for ref in dict.fromkeys(answer["citations"]) if ref in verdict.supporting_citations]
        supported = verdict.supported and bool(kept)
        # Le passage le mieux classé reste disponible : un refus porte souvent sur la rédaction, pas sur ce passage.
        best = {r["id"] for r in state["search"]["evidence"][:1]}
        return {"supported": supported, "reason": verdict.reason, "answer": {**answer, "citations": kept},
                **({} if supported else {"feedback": verdict.reason,
                                         "excluded": [ref for ref in answer["citations"] if ref not in kept and ref not in best]})}

    def route(state):
        if state["supported"]:
            return "draft" if state.get("want_ticket") else END
        if state.get("invalid") and state["attempt"] < 2:
            return "retrieve"
        if state["reason"] == LANGUAGE:  # Posé au premier essai seulement.
            return "retrieve"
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
    for name, node in [("observe", observe), ("intent", intent), ("plan", plan), ("read", read), ("retrieve", retrieve), ("generate", generate),
                       ("verify", lambda s: {**verify(s), "versions": getattr(model, "versions", {})}),  # Modèles réellement utilisés.
                       ("draft", draft), ("approval", approval),
                       ("clarification", lambda s: {"answer": clarify(s["reason"], s["question"])})]:
        graph.add_node(name, node)
    for start, end in [(START, "observe"), ("observe", "intent"), ("intent", "plan"), ("plan", "read"), ("read", "retrieve"), ("retrieve", "generate"), ("generate", "verify"),
                       ("draft", "approval"), ("approval", END), ("clarification", END)]:
        graph.add_edge(start, end)
    graph.add_conditional_edges("verify", route, ["retrieve", "draft", "clarification", END])
    return graph.compile(checkpointer=InMemorySaver())

