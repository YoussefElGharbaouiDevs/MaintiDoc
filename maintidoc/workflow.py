"""Graphe borné de recherche, consultation MCP, vérification et approbation."""
import json
import io
import re
import time
from typing import Literal, TypedDict

from langchain_core.prompts import PromptTemplate
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from ollama import Client
from PIL import Image
from pydantic import BaseModel, Field, ValidationError

from maintidoc.domain import load_domain
from maintidoc.prompts import load_prompt


class Answer(BaseModel):
    status: Literal["answered", "needs_clarification"]
    answer: str = Field(min_length=1, max_length=1200)
    citations: list[str] = Field(max_length=4)
    uncertainties: list[str] = Field(max_length=3)


class Verdict(BaseModel):
    supported: bool
    supporting_citations: list[str] = Field(max_length=4)
    reason: str = Field(max_length=600)


class Plan(BaseModel):
    # Les noms autorisés viennent du domaine actif ; le graphe écarte tout autre nom.
    reads: list[str] = Field(max_length=2)
    want_ticket: bool


class State(TypedDict, total=False):
    question: str
    has_photo: bool
    document_context: str
    versions: dict
    reads: list[str]
    want_ticket: bool
    attempt: int
    search: dict
    records: list[dict]
    answer: dict
    supported: bool
    reason: str
    draft: dict
    ticket: dict


def sources(state):
    return state["search"]["evidence"] + state.get("records", [])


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


def inference_image(content):
    with Image.open(io.BytesIO(content)) as source:
        if max(source.size) <= 896:
            return content
        image = source.convert("RGB")
        image.thumbnail((896, 896), Image.Resampling.LANCZOS)
        buffer = io.BytesIO()
        image.save(buffer, "PNG")
        return buffer.getvalue()


class LocalModel:
    def __init__(self, model, context, photo=None, check_session=lambda: None):
        self.check_session = check_session
        self.deadline = time.monotonic() + 360
        self.calls = 0
        self.model = model
        self.context = context
        self.photo = photo
        prompts = load_domain().prompts
        self.prompts = {name: load_prompt(getattr(prompts, name))
                        for name in ("plan", "answer", "evidence_check", "boundary")}
        self.versions = {"model": model, **{name: p.id for name, p in self.prompts.items()}}

    def chat(self, **kwargs):
        self.check_session()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.calls >= 6:
            raise TimeoutError("Budget de génération atteint.")
        self.calls += 1
        return Client(host="http://127.0.0.1:11434", timeout=remaining).chat(**kwargs)

    def plan(self, question):
        schema = Plan.model_json_schema()
        schema["properties"]["reads"]["items"]["enum"] = list(load_domain().service.reads)
        result = self.chat(model=self.model, format=schema, messages=[
            {"role": "system", "content": self.prompts["plan"].system},
            {"role": "user", "content": question}
        ], options={"temperature": 0, "num_ctx": self.context, "num_predict": 300})
        return Plan.model_validate_json(result.message.content)

    def _request(self, state, prompt, schema, extra="", cited_only=False):
        evidence = sources(state)
        images = state["search"]["images"]
        if cited_only:
            cited = set(state["answer"]["citations"])
            evidence = [r for r in evidence if r["id"] in cited]
            images = [r for r in images if r["id"] in cited]
        catalog = [{k: r[k] for k in ("id", "page", "document", "type", "text") if k in r} for r in evidence]
        photo_label = f"{load_domain().ui.photo_label} (observation à confirmer)"
        labels = ([photo_label] if self.photo else []) + [r["id"] for r in images]
        content = PromptTemplate.from_template(prompt.user).format(
            question=state["question"], catalog=json.dumps(catalog, ensure_ascii=False), labels=labels, extra=extra)
        attachments = ([self.photo] if self.photo else []) + [r["bytes"] for r in images]
        message = {"role": "user", "content": content, "images": [inference_image(im) for im in attachments]}
        output_schema = schema.model_json_schema()
        if schema is Answer and evidence:
            output_schema["properties"]["citations"]["items"]["enum"] = [r["id"] for r in evidence]
        if schema is Verdict and evidence:
            output_schema["properties"]["supporting_citations"]["items"]["enum"] = [r["id"] for r in evidence]
        system = f"{prompt.system} {self.prompts['boundary'].system}"
        result = self.chat(model=self.model, format=output_schema,
                           messages=[{"role": "system", "content": system}, message],
                           options={"temperature": 0, "num_ctx": self.context, "num_predict": 900})
        return schema.model_validate_json(result.message.content)

    def answer(self, state):
        return self._request(state, self.prompts["answer"], Answer).model_dump()

    def verify(self, state):
        return self._request(state, self.prompts["evidence_check"], Verdict,
                             json.dumps(state["answer"], ensure_ascii=False), cited_only=True)


def build_graph(search, model, tool, *, allow_reads=True, allow_ticket=True):
    service = load_domain().service

    def plan(state):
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
        return {"attempt": attempt, "search": search(state["question"], attempt)}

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
                (f" · p. {r['page']}" if 'page' in r else "")
                for r in sources(state) if r["id"] in answer["citations"]]
        return {"draft": {**service.arguments, "title": state["question"][:120],
                          "description": answer["answer"] + "\nSources : " + ", ".join(refs)}}

    def approval(state):
        token = interrupt(state["draft"])
        if not token:
            return {"ticket": {"status": "cancelled"}}
        return {"ticket": tool(service.create, {**state["draft"], "approval_token": token})}

    graph = StateGraph(State)
    for name, node in [("plan", plan), ("read", read), ("retrieve", retrieve), ("generate", generate), ("verify", verify),
                       ("draft", draft), ("approval", approval),
                       ("clarification", lambda s: {"answer": clarify(s["reason"])})]:
        graph.add_node(name, node)
    for start, end in [(START, "plan"), ("plan", "read"), ("read", "retrieve"), ("retrieve", "generate"), ("generate", "verify"),
                       ("draft", "approval"), ("approval", END), ("clarification", END)]:
        graph.add_edge(start, end)
    graph.add_conditional_edges("verify", route, ["retrieve", "draft", "clarification", END])
    return graph.compile(checkpointer=InMemorySaver())
