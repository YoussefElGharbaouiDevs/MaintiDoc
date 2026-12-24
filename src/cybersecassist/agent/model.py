"""Appels au modèle vision-langage par API (Groq, puis Gemini) : budget, masquage, prompts versionnés et changement de service si un quota est atteint."""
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
from cybersecassist.settings import providers, reranker_label

log = logging.getLogger("cybersecassist")
BUDGET = 180.0  # Secondes, recherche comprise. Objectif du sujet : 60 ; la marge couvre le premier chargement et une attente de quota.
CALLS = 6
CALL_TIMEOUT = 45.0
RETRIES = 2
SHORT_WAIT = 5.0  # En dessous, attendre le service préféré plutôt que d’en changer.
QUOTA_WAIT, OUTAGE_WAIT = 60.0, 30.0  # Quand l’API n’indique pas de délai et qu’un autre service peut prendre le relais.
GEMINI_MARGIN = 512
COOLDOWN = {}  # Service -> heure (horloge monotone) à partir de laquelle il peut resservir.
MISSING_KEY = "Aucune clé d’API pour le modèle. Ajoutez GROQ_API_KEY ou GEMINI_API_KEY dans le fichier .env, puis redémarrez l’application."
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


def _body(response):
    """Réponse JSON. Gemini place ses erreurs dans une liste d’un élément."""
    try:
        data = response.json()
    except ValueError:
        return {}
    data = data[0] if isinstance(data, list) and data else data
    return data if isinstance(data, dict) else {}


def _error(data):
    return data["error"] if isinstance(data.get("error"), dict) else {}


def _quota_wait(response, default):
    """Attente demandée : en-tête Retry-After (Groq), ou retryDelay dans le détail de l’erreur (format des API de Google)."""
    details = _error(_body(response)).get("details")
    delays = [d.get("retryDelay") for d in details if isinstance(d, dict)] if isinstance(details, list) else []
    for value in (response.headers.get("retry-after"), *delays):
        try:
            return max(0.0, float(str(value).removesuffix("s")))
        except ValueError:
            continue
    return default


ENGLISH = re.compile(r"\b(?:the|is|are|was|i|i'm|my|our|we|you|it|this|that|what|how|should|do|does|did|can|and|of|to|in|on|a|an|for|with|"
                     r"which|who|why|when|where|has|have|been|was|not|your|there|any|after|before|show|list|open|changed|someone|received|got|"
                     r"refund|supplier|bank|details|please|check|compare)\b", re.I)
FRENCH = re.compile(r"\b(?:le|la|les|un|une|des|du|de|est|sont|je|j'ai|mon|ma|mes|nous|notre|vous|il|elle|ce|cette|que|quoi|comment|quelles?|faire|et|en|dans|sur|pour|avec|"
                    r"quels?|qui|pourquoi|où|au|aux|ne|pas|par|ou)\b", re.I)


def in_english(question):
    """Vrai si la question est clairement en anglais ; en cas de doute, la réponse reste en français."""
    text = question.replace("’", "'")
    return len(ENGLISH.findall(text)) > len(FRENCH.findall(text))


def wrong_language(question, answer):
    """Question en anglais, réponse en français : l’inverse n’a pas été observé."""
    text = answer.replace("’", "'")
    return in_english(question) and len(FRENCH.findall(text)) > len(ENGLISH.findall(text))


class ApiModel:
    """photo : capture déjà nettoyée. check_session : relit les droits avant chaque envoi."""

    def __init__(self, photo=None, check_session=lambda: None):
        self.providers, self.used = providers(), []
        if not self.providers:
            raise RuntimeError(MISSING_KEY)
        self.photo, self.check_session = photo, check_session
        self.deadline, self.calls = time.monotonic() + BUDGET, 0
        prompts = load_domain().prompts
        self.prompts = {name: load_prompt(getattr(prompts, name))
                        for name in ("visual_analysis", "intent", "triage", "plan", "answer", "evidence_check", "boundary") if getattr(prompts, name)}
        self.versions = {"model": self.providers[0].model, "reranker": reranker_label(), **{name: p.id for name, p in self.prompts.items()}}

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
        payload = {"messages": [_message(m) for m in messages], "temperature": 0, "response_format": {"type": "json_schema", "json_schema": {
            "name": output.__name__, "strict": False, "schema": schema or output.model_json_schema()}}}
        return output.model_validate_json(self._send(payload, max_tokens))

    @staticmethod
    def _payload(provider, payload, max_tokens):
        # Gemini compte son raisonnement, même minimal, dans la limite de sortie : sans marge, un JSON court serait coupé.
        margin = GEMINI_MARGIN if provider.name == "gemini" else 0
        options = {"reasoning_effort": "none"} if provider.model.startswith("qwen/") else {}  # Sorties courtes : raisonner ne ferait que ralentir.
        return {"model": provider.model, "max_completion_tokens": max_tokens + margin, **payload, **options}

    def _choose(self, candidates):
        """Premier service disponible dans l’ordre choisi ; une attente de quelques secondes ne suffit pas à en changer."""
        now = time.monotonic()
        waits = {p: max(0.0, COOLDOWN.get(p, 0.0) - now) for p in candidates}
        provider = next((p for p in candidates if waits[p] <= SHORT_WAIT), None) or min(candidates, key=waits.get)
        return provider, waits[provider]

    def _send(self, payload, max_tokens):
        """Essaie les services dans l’ordre : quota, panne ou refus de l’un fait passer au suivant."""
        candidates, failures, error = list(self.providers), {}, None
        while candidates:
            provider, wait = self._choose(candidates)
            if wait >= self._remaining():
                raise error or RuntimeError(QUOTA)
            if wait:
                self._pause(wait, provider)
            COOLDOWN.pop(provider, None)
            self.check_session()
            try:
                response = httpx.post(f"{provider.url}/chat/completions", json=self._payload(provider, payload, max_tokens),
                                      headers={"Authorization": f"Bearer {provider.key}"}, timeout=min(self._remaining(), CALL_TIMEOUT))
            except httpx.TransportError as exc:  # Délai dépassé compris.
                error, reason, limited = exc, type(exc).__name__, False
                if isinstance(exc, httpx.TimeoutException):
                    error = TimeoutError("L’API du modèle est trop lente.")
            else:
                limited, reason = response.status_code == 429, f"HTTP {response.status_code}"
                if not limited and response.status_code < 500:
                    text, error = self._content(response, provider)
                    if error is None:
                        self._record(provider)
                        return text
                    candidates.remove(provider)  # Clé, modèle ou taille refusés : réessayer ici ne changerait rien.
                    log.warning("%s : %s, service écarté pour cet appel.", provider.label, reason)
                    continue
                error = RuntimeError(QUOTA if limited else "L’API du modèle est momentanément indisponible. Réessayez plus tard.")
            failures[provider] = failures.get(provider, 0) + 1
            retry = 2.0 * sum(failures.values())
            # Un autre service peut-il répondre maintenant ? Sinon, une longue pause ferait attendre la personne pour rien.
            relay = any(COOLDOWN.get(p, 0.0) - time.monotonic() <= SHORT_WAIT for p in candidates if p != provider)
            pause = _quota_wait(response, QUOTA_WAIT if relay else retry) if limited else OUTAGE_WAIT if relay else retry
            COOLDOWN[provider] = time.monotonic() + pause  # Partagé : la demande suivante n’attend pas pour rien.
            log.warning("%s : %s, disponible dans %.0f s.", provider.label, reason, pause)
            if failures[provider] > RETRIES:
                candidates.remove(provider)
        raise error

    def _record(self, provider):
        """Modèles réellement utilisés, enregistrés avec la réponse."""
        if provider.model not in self.used:
            self.used.append(provider.model)
            self.versions["model"] = " + ".join(self.used)

    def _pause(self, seconds, provider):
        log.warning("%s : nouvel essai dans %.0f s.", provider.label, seconds)
        time.sleep(min(seconds, self._remaining()))

    @staticmethod
    def _content(response, provider):
        """Texte de la réponse, ou erreur. Les messages ne reprennent ni la clé ni le corps renvoyé par l’API."""
        data, status = _body(response), response.status_code
        code, detail = _error(data).get("code"), str(_error(data).get("message", ""))
        if status in (401, 403) or status == 400 and "api key" in detail.lower():  # Gemini répond 400 à une clé invalide.
            return "", RuntimeError(f"Clé d’API refusée par {provider.label}. Vérifiez {provider.key_name}.")
        if status == 413:
            return "", RuntimeError("Demande trop longue pour le quota de l’API. Raccourcissez-la ou retirez la capture.")
        if code == "json_validate_failed":
            return "", None  # Le modèle n’a pas respecté le schéma : même suite qu’une sortie invalide.
        if status >= 400:
            return "", RuntimeError(f"{provider.label} a refusé la demande (HTTP {status}). Vérifiez {provider.model_setting}.")
        choices = data.get("choices") or [{}]
        text = ((choices[0].get("message") or {}).get("content") or "").strip()
        return re.sub(r"^<think>.*?</think>\s*", "", text, flags=re.DOTALL), None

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
        notes.append(  # En dernier : au milieu d’un prompt en français, Gemini ignorait cette consigne (13 cas sur 56 le 2026-12-24).
            "LANGUAGE: the question is in English. Write every item of answer and uncertainties in English, even when the sources are in French."
            if in_english(state["question"]) else "LANGUE : rédige answer et uncertainties en français, en traduisant les sources.")
        return self._request(state, self.prompts["answer"], AnswerSteps, "\n".join(notes)).joined().model_dump()

    def verify(self, state):
        return self._request(state, self.prompts["evidence_check"], Verdict,
                             json.dumps(state["answer"], ensure_ascii=False), cited_only=True)
