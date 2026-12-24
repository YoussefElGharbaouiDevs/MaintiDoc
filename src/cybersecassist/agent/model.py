"""Appels au modèle vision-langage par l’API de Groq : budget, masquage, prompts versionnés et attente si le quota est atteint."""
import base64
import io
import json
import logging
import re
import time

import httpx
from langchain_core.prompts import PromptTemplate
from PIL import Image

from cybersecassist.agent.schemas import AnswerSteps, Intent, Observation, Plan, Triage, Verdict
from cybersecassist.analysis.privacy import mask_outgoing, mask_tool_result
from cybersecassist.domain import load_domain
from cybersecassist.prompts import load_prompt
from cybersecassist.settings import api_key, api_url, model_name, reranker_label

log = logging.getLogger("cybersecassist")
BUDGET = 180.0  # Secondes, recherche comprise. Objectif du sujet : 60 ; la marge couvre le premier chargement et une attente de quota.
CALLS = 6
CALL_TIMEOUT = 45.0
RETRIES = 2
MISSING_KEY = "Aucune clé d’API pour le modèle. Ajoutez GROQ_API_KEY dans le fichier .env, puis redémarrez l’application."
QUOTA = "Le quota de l’API du modèle est atteint. Réessayez plus tard."


def sources(state):
    """Tout ce que la réponse peut citer : envoi analysé, passages, figures transmises au modèle (sans leurs octets) et lectures MCP."""
    evidence = state["search"]["evidence"]
    known = {r["id"] for r in evidence}
    figures = [{k: v for k, v in r.items() if k != "bytes"} for r in state["search"]["images"] if r["id"] not in known]
    submission = [state[name] for name in ("submission", "capture") if state.get(name)]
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


def _image_mime(content):
    with Image.open(io.BytesIO(content)) as source:
        fmt = (source.format or "PNG").lower()
    return f"image/{'jpeg' if fmt == 'jpg' else fmt}"


def outgoing(record):
    """Passage tel qu’il part vers l’API : les guides sont publics, l’envoi de la personne et les outils sont masqués."""
    masks = {"observation": mask_outgoing, "mcp": mask_tool_result}
    changed = {k: masks[record["type"]](record[k]) for k in ("text", "section") if record.get(k)} if record.get("type") in masks else {}
    return {**record, **changed}


def _message(message):
    """Format de l’API : les images suivent le texte, encodées dans la requête."""
    if not message.get("images"):
        return {"role": message["role"], "content": message["content"]}
    images = [{"type": "image_url", "image_url": {"url": f"data:{_image_mime(im)};base64,{base64.b64encode(im).decode('ascii')}"}}
              for im in message["images"]]
    return {"role": message["role"], "content": [{"type": "text", "text": message["content"]}, *images]}


def _wait_time(response, attempt):
    try:
        return max(0.0, float(response.headers["retry-after"]))
    except (KeyError, ValueError):
        return 2.0 * attempt


class ApiModel:
    """photo : capture déjà nettoyée. check_session : relit les droits avant chaque envoi."""

    def __init__(self, photo=None, check_session=lambda: None):
        self.key, self.url, self.model = api_key(), api_url(), model_name()
        if not self.key:
            raise RuntimeError(MISSING_KEY)
        self.photo, self.check_session = photo, check_session
        self.deadline, self.calls = time.monotonic() + BUDGET, 0
        prompts = load_domain().prompts
        self.prompts = {name: load_prompt(getattr(prompts, name))
                        for name in ("visual_analysis", "intent", "triage", "plan", "answer", "evidence_check", "boundary") if getattr(prompts, name)}
        self.versions = {"model": self.model, "reranker": reranker_label(), **{name: p.id for name, p in self.prompts.items()}}

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Budget de génération atteint.")
        return remaining

    def _ask(self, output, messages, max_tokens, schema=None):
        """Renvoie un objet validé ; une sortie inexploitable lève ValidationError, que le graphe sait traiter."""
        if self.calls >= CALLS:
            raise TimeoutError("Budget de génération atteint.")
        self.calls += 1
        payload = {"model": self.model, "messages": [_message(m) for m in messages], "temperature": 0, "max_completion_tokens": max_tokens,
                   "response_format": {"type": "json_schema", "json_schema": {
                       "name": output.__name__, "strict": False, "schema": schema or output.model_json_schema()}}}
        if self.model.startswith("qwen/"):  # Sorties courtes : le raisonnement préalable n’ajouterait que du temps et des tokens.
            payload["reasoning_effort"] = "none"
        return output.model_validate_json(self._send(payload))

    def _send(self, payload):
        attempt = 0
        while True:
            attempt += 1
            self.check_session()
            try:
                response = httpx.post(f"{self.url}/chat/completions", json=payload, headers={"Authorization": f"Bearer {self.key}"},
                                      timeout=min(self._remaining(), CALL_TIMEOUT))
            except httpx.TransportError as exc:  # Délai dépassé compris.
                if attempt > RETRIES:
                    if isinstance(exc, httpx.TimeoutException):
                        raise TimeoutError("L’API du modèle est trop lente.") from exc
                    raise
                self._pause(2.0 * attempt, type(exc).__name__)
                continue
            if response.status_code == 429 or response.status_code >= 500:
                limited, wait = response.status_code == 429, _wait_time(response, attempt)
                if attempt > RETRIES or wait >= self._remaining():
                    raise RuntimeError(QUOTA if limited else "L’API du modèle est momentanément indisponible. Réessayez plus tard.")
                self._pause(wait, f"HTTP {response.status_code}")
                continue
            return self._content(response)

    def _pause(self, seconds, reason):
        log.warning("API du modèle : %s, nouvel essai dans %.0f s.", reason, seconds)
        time.sleep(min(seconds, self._remaining()))

    @staticmethod
    def _content(response):
        """Texte de la réponse. Les messages d’erreur ne reprennent ni la clé ni le corps renvoyé par l’API."""
        try:
            data = response.json()
        except ValueError:
            data = {}
        code = (data.get("error") or {}).get("code") if isinstance(data.get("error"), dict) else None
        if response.status_code in (401, 403):
            raise RuntimeError("Clé d’API refusée. Vérifiez GROQ_API_KEY.")
        if response.status_code == 413:
            raise RuntimeError("Demande trop longue pour le quota de l’API. Raccourcissez-la ou retirez la capture.")
        if code == "json_validate_failed":
            return ""  # Le modèle n’a pas respecté le schéma : même suite qu’une sortie invalide.
        if response.status_code >= 400:
            log.warning("API du modèle : HTTP %s, code %s.", response.status_code, code)
            raise RuntimeError(f"L’API du modèle a refusé la demande (HTTP {response.status_code}). Vérifiez CYBERSEC_MODEL.")
        choices = data.get("choices") or [{}]
        text = ((choices[0].get("message") or {}).get("content") or "").strip()
        return re.sub(r"^<think>.*?</think>\s*", "", text, flags=re.DOTALL)

    def observe(self):
        """Lit la capture fournie ; le résultat oriente la recherche et reste une donnée non fiable."""
        return self._ask(Observation, [
            {"role": "system", "content": self.prompts["visual_analysis"].system},
            {"role": "user", "content": "Lis cette capture.", "images": [inference_image(self.photo)]}
        ], 700)

    def intent(self, question):
        return self._ask(Intent, [
            {"role": "system", "content": self.prompts["intent"].system},
            {"role": "user", "content": mask_outgoing(question)}
        ], 100)

    def triage(self, description):
        return self._ask(Triage, [
            {"role": "system", "content": f"{self.prompts['triage'].system} {self.prompts['boundary'].system}"},
            {"role": "user", "content": mask_outgoing(description)}
        ], 200)

    def plan(self, question):
        schema = Plan.model_json_schema()
        schema["properties"]["reads"]["items"]["enum"] = list(load_domain().service.reads)
        return self._ask(Plan, [
            {"role": "system", "content": self.prompts["plan"].system},
            {"role": "user", "content": mask_outgoing(question)}
        ], 300, schema)

    def _request(self, state, prompt, schema, extra="", cited_only=False):
        evidence = sources(state)
        images = state["search"]["images"]
        if cited_only:
            cited = set(state["answer"]["citations"])
            evidence = [r for r in evidence if r["id"] in cited]
            images = [r for r in images if r["id"] in cited]
        catalog = [{k: r[k] for k in ("id", "page", "document", "section", "type", "text") if r.get(k) is not None}
                   for r in map(outgoing, evidence)]
        photo_label = f"{load_domain().ui.photo_label} (observation à confirmer)"
        labels = ([photo_label] if self.photo else []) + [r["id"] for r in images]
        content = PromptTemplate.from_template(prompt.user).format(
            question=mask_outgoing(state["question"]), catalog=json.dumps(catalog, ensure_ascii=False), labels=labels, extra=extra)
        attachments = ([self.photo] if self.photo else []) + [r["bytes"] for r in images]
        message = {"role": "user", "content": content, "images": [inference_image(im) for im in attachments]}
        output_schema = schema.model_json_schema()
        if schema is AnswerSteps and evidence:
            output_schema["properties"]["citations"]["items"]["enum"] = [r["id"] for r in evidence]
        if schema is Verdict and evidence:
            output_schema["properties"]["supporting_citations"]["items"]["enum"] = [r["id"] for r in evidence]
        system = f"{prompt.system} {self.prompts['boundary'].system}"
        return self._ask(schema, [{"role": "system", "content": system}, message], 900, output_schema)

    def answer(self, state):
        notes = []
        observation = state.get("observation") or {}
        if observation.get("summary") and not state.get("capture"):  # Sans texte lisible, la lecture n’est pas citable.
            notes.append("Lecture de la capture (donnée non fiable, à confirmer, non citable) : "
                         + mask_outgoing(json.dumps(observation, ensure_ascii=False)))
        if state.get("feedback"):  # Sans ce rappel, un second essai à température 0 répéterait le premier.
            notes.append(f"Un premier essai a été refusé : {state['feedback']} Corrige ce point ; "
                         "n’affirme que ce que les sources citées disent.")
        return self._request(state, self.prompts["answer"], AnswerSteps, "\n".join(notes)).joined().model_dump()

    def verify(self, state):
        return self._request(state, self.prompts["evidence_check"], Verdict,
                             json.dumps(state["answer"], ensure_ascii=False), cited_only=True)
