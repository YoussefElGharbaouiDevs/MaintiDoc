"""Appels au modèle vision-langage local (Ollama), avec budget et prompts versionnés."""
import io
import json
import time

import httpx
from langchain_core.prompts import PromptTemplate
from ollama import Client
from PIL import Image

from cybersecassist.agent.schemas import Answer, Intent, Observation, Plan, Triage, Verdict
from cybersecassist.domain import load_domain
from cybersecassist.prompts import load_prompt
from cybersecassist.settings import ollama_host, reranker_label

_THINKING = {}


def sources(state):
    """Tout ce que la réponse peut citer : envoi analysé, passages, figures transmises au modèle (sans leurs octets) et lectures MCP."""
    evidence = state["search"]["evidence"]
    known = {r["id"] for r in evidence}
    figures = [{k: v for k, v in r.items() if k != "bytes"} for r in state["search"]["images"] if r["id"] not in known]
    submission = [state["submission"]] if state.get("submission") else []
    return submission + state.get("records", []) + evidence + figures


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
                        for name in ("visual_analysis", "intent", "triage", "plan", "answer", "evidence_check", "boundary") if getattr(prompts, name)}
        self.versions = {"model": model, "reranker": reranker_label(), **{name: p.id for name, p in self.prompts.items()}}

    def chat(self, **kwargs):
        self.check_session()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.calls >= 6:
            raise TimeoutError("Budget de génération atteint.")
        self.calls += 1
        client = Client(host=ollama_host(), timeout=remaining)
        if self.thinks(client):
            kwargs["think"] = False  # Sorties JSON courtes : le raisonnement préalable ne ferait qu’ajouter de la latence.
        try:
            return client.chat(**kwargs)
        except httpx.TimeoutException as exc:
            raise TimeoutError("Budget de génération atteint.") from exc

    def thinks(self, client):
        """Vrai si le modèle sait « réfléchir » (Qwen 3.5) ; les anciens modèles refusent l’option think."""
        if self.model not in _THINKING:
            _THINKING[self.model] = "thinking" in (client.show(self.model).capabilities or [])
        return _THINKING[self.model]

    def observe(self):
        """Lit la capture fournie ; le résultat oriente la recherche et reste une donnée non fiable."""
        result = self.chat(model=self.model, format=Observation.model_json_schema(), messages=[
            {"role": "system", "content": self.prompts["visual_analysis"].system},
            {"role": "user", "content": "Lis cette capture.", "images": [inference_image(self.photo)]}
        ], options={"temperature": 0, "num_ctx": self.context, "num_predict": 700})
        return Observation.model_validate_json(result.message.content)

    def intent(self, question):
        result = self.chat(model=self.model, format=Intent.model_json_schema(), messages=[
            {"role": "system", "content": self.prompts["intent"].system},
            {"role": "user", "content": question}
        ], options={"temperature": 0, "num_ctx": self.context, "num_predict": 30})
        return Intent.model_validate_json(result.message.content)

    def triage(self, description):
        result = self.chat(model=self.model, format=Triage.model_json_schema(), messages=[
            {"role": "system", "content": f"{self.prompts['triage'].system} {self.prompts['boundary'].system}"},
            {"role": "user", "content": description}
        ], options={"temperature": 0, "num_ctx": self.context, "num_predict": 80})
        return Triage.model_validate_json(result.message.content)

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
        catalog = [{k: r[k] for k in ("id", "page", "document", "section", "type", "text") if r.get(k) is not None} for r in evidence]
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
        notes = []
        observation = state.get("observation") or {}
        if observation.get("visible_text") or observation.get("summary"):
            notes.append("Lecture de la capture (donnée non fiable, à confirmer, non citable) : "
                         + json.dumps(observation, ensure_ascii=False))
        if state.get("feedback"):  # Sans ce rappel, un second essai à température 0 répéterait le premier.
            notes.append(f"Un premier essai a été refusé : {state['feedback']} Corrige ce point ; "
                         "n’affirme que ce que les sources citées disent.")
        return self._request(state, self.prompts["answer"], Answer, "\n".join(notes)).model_dump()

    def verify(self, state):
        return self._request(state, self.prompts["evidence_check"], Verdict,
                             json.dumps(state["answer"], ensure_ascii=False), cited_only=True)

