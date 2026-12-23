"""Appels au modèle vision-langage (local via Ollama ou API Gemini avec repli Groq), avec budget et prompts versionnés."""
import base64
import io
import json
import logging
import re
import time
from types import SimpleNamespace

import httpx
from langchain_core.prompts import PromptTemplate
from ollama import Client
from PIL import Image

from cybersecassist.agent.schemas import Answer, Intent, Observation, Plan, Triage, Verdict
from cybersecassist.domain import load_domain
from cybersecassist.prompts import load_prompt
from cybersecassist.settings import (
    gemini_api_key,
    gemini_base_url,
    gemini_model,
    groq_api_key,
    groq_base_url,
    groq_model,
    llm_provider,
    model_name,
    ollama_host,
    reranker_label,
)

log = logging.getLogger("cybersecassist")
_THINKING = {}
_QUOTA_WORDS = ("quota", "rate", "limit", "exhausted", "resource_exhausted", "too many requests")
API_TIMEOUT = 45.0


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


def _image_mime(content):
    with Image.open(io.BytesIO(content)) as source:
        fmt = (source.format or "PNG").lower()
    return f"image/{'jpeg' if fmt == 'jpg' else fmt}"


def _clean_json_text(text):
    text = (text or "").strip()
    if text.startswith("<think>"):
        text = re.sub(r"^<think>.*?</think>\s*", "", text, flags=re.DOTALL).strip()
    return text


def _is_limit_response(response):
    if response.status_code in (429, 503):
        return True
    if response.status_code == 403:
        return any(word in response.text.lower() for word in _QUOTA_WORDS)
    return False


def _chat_result(content):
    return SimpleNamespace(message=SimpleNamespace(content=_clean_json_text(content)))


class _BaseModel:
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

    def _reserve_call(self):
        self.check_session()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.calls >= 6:
            raise TimeoutError("Budget de génération atteint.")
        self.calls += 1
        return remaining

    def chat(self, **kwargs):
        raise NotImplementedError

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


class LocalModel(_BaseModel):
    def _chat_with_budget(self, remaining, **kwargs):
        client = Client(host=ollama_host(), timeout=remaining)
        try:
            if self.thinks(client):
                kwargs["think"] = False  # Sorties JSON courtes : le raisonnement préalable ne ferait qu’ajouter de la latence.
            return client.chat(**kwargs)
        except httpx.TimeoutException as exc:
            raise TimeoutError("Budget de génération atteint.") from exc

    def chat(self, **kwargs):
        remaining = self._reserve_call()
        return self._chat_with_budget(remaining, **kwargs)

    def thinks(self, client):
        """Vrai si le modèle sait « réfléchir » (Qwen 3.5) ; les anciens modèles refusent l’option think."""
        if self.model not in _THINKING:
            _THINKING[self.model] = "thinking" in (client.show(self.model).capabilities or [])
        return _THINKING[self.model]


class _ApiFallbackError(RuntimeError):
    """Signal interne : un fournisseur d’API a échoué ; basculer vers le niveau suivant."""

    def __init__(self, reason, *, sticky=False):
        super().__init__(reason)
        self.reason = reason
        self.sticky = sticky


class ApiModel(_BaseModel):
    """Modèle distant via Gemini, avec repli vers Groq puis vers le modèle local Ollama."""

    def __init__(self, model, context, photo=None, check_session=lambda: None,
                 *, provider=None, gemini_key=None, groq_key=None,
                 gemini_model_id=None, groq_model_id=None, local_model_id=None):
        self.provider = (provider or llm_provider()).lower()
        self.gemini_key = gemini_api_key() if gemini_key is None else gemini_key
        self.groq_key = groq_api_key() if groq_key is None else groq_key
        self.gemini_model = gemini_model_id or gemini_model()
        self.groq_model = groq_model_id or groq_model()
        self.local_model = local_model_id or model_name()
        self._gemini_exhausted = False
        self._groq_exhausted = False
        self._local = None
        self.fallback_used = False
        self.local_fallback_used = False
        primary_label = self.groq_model if self.provider == "groq" else self.gemini_model
        self._provider_chain = [self.provider]
        self._model_chain = [primary_label]
        super().__init__(primary_label, context, photo, check_session)
        self.versions["provider"] = self.provider

    def _call_gemini(self, client, messages, schema, options):
        if not self.gemini_key:
            raise _ApiFallbackError("clé absente", sticky=True)
        system_parts = [{"text": m["content"]} for m in messages if m["role"] == "system"]
        contents = []
        for message in messages:
            if message["role"] == "system":
                continue
            parts = [{"text": message["content"]}]
            for image in message.get("images") or ():
                parts.append({"inlineData": {"mimeType": _image_mime(image),
                                             "data": base64.b64encode(image).decode("ascii")}})
            role = "model" if message["role"] == "assistant" else "user"
            contents.append({"role": role, "parts": parts})
        max_tokens = max(int((options or {}).get("num_predict", 900)), 1024)
        generation_config = {
            "temperature": (options or {}).get("temperature", 0),
            "maxOutputTokens": max_tokens,
            "responseMimeType": "application/json",
            "responseJsonSchema": schema,
        }
        if self.gemini_model.startswith("gemini-3"):
            level = "minimal" if "lite" in self.gemini_model else "low"
            generation_config["thinkingConfig"] = {"thinkingLevel": level}
        elif self.gemini_model.startswith("gemini-2.5"):
            generation_config["thinkingConfig"] = {"thinkingBudget": 0}
        payload = {"contents": contents, "generationConfig": generation_config}
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        url = f"{gemini_base_url()}/models/{self.gemini_model}:generateContent"
        try:
            response = client.post(url, json=payload, headers={"x-goog-api-key": self.gemini_key})
        except httpx.TimeoutException as exc:
            raise _ApiFallbackError("délai dépassé") from exc
        except httpx.TransportError as exc:
            raise _ApiFallbackError(type(exc).__name__) from exc
        if _is_limit_response(response):
            raise _ApiFallbackError(f"HTTP {response.status_code}", sticky=response.status_code != 503)
        if response.status_code in (401, 403):
            raise RuntimeError("Clé API Gemini refusée. Vérifiez GEMINI_API_KEY.")
        if response.status_code >= 500:
            raise _ApiFallbackError(f"HTTP {response.status_code}")
        if response.status_code >= 400:
            raise _ApiFallbackError(f"HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise _ApiFallbackError("JSON invalide") from exc
        candidates = data.get("candidates") or []
        parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if not text.strip():
            finish = (candidates[0].get("finishReason") if candidates else None) or (
                (data.get("promptFeedback") or {}).get("blockReason")) or "vide"
            raise _ApiFallbackError(f"réponse vide ({finish})")
        return _chat_result(text)

    def _call_groq(self, client, messages, schema, options):
        if not self.groq_key:
            raise _ApiFallbackError("clé absente", sticky=True)
        formatted = []
        for message in messages:
            images = message.get("images") or ()
            if images:
                content = [{"type": "text", "text": message["content"]}]
                for image in images:
                    mime = _image_mime(image)
                    encoded = base64.b64encode(image).decode("ascii")
                    content.append({"type": "image_url", "image_url": {"url": f"data:{mime};base64,{encoded}"}})
            else:
                content = message["content"]
            formatted.append({"role": message["role"], "content": content})
        payload = {
            "model": self.groq_model,
            "messages": formatted,
            "temperature": (options or {}).get("temperature", 0),
            "max_tokens": int((options or {}).get("num_predict", 900)),
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "response", "strict": False, "schema": schema},
            },
        }
        url = f"{groq_base_url()}/chat/completions"
        try:
            response = client.post(url, json=payload, headers={"Authorization": f"Bearer {self.groq_key}"})
        except httpx.TimeoutException as exc:
            raise _ApiFallbackError("délai dépassé") from exc
        except httpx.TransportError as exc:
            raise _ApiFallbackError(type(exc).__name__) from exc
        if _is_limit_response(response):
            raise _ApiFallbackError(f"HTTP {response.status_code}", sticky=response.status_code != 503)
        if response.status_code in (401, 403):
            raise RuntimeError("Clé API Groq refusée. Vérifiez GROQ_API_KEY.")
        if response.status_code >= 400:
            raise _ApiFallbackError(f"HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise _ApiFallbackError("JSON invalide") from exc
        choices = data.get("choices") or []
        text = ((choices[0].get("message") or {}).get("content") or "") if choices else ""
        if not text.strip():
            raise _ApiFallbackError("réponse vide")
        return _chat_result(text)

    def _record_fallback(self, provider, model_id, *, is_local=False):
        self.fallback_used = True
        if is_local:
            self.local_fallback_used = True
        if provider not in self._provider_chain:
            self._provider_chain.append(provider)
            self._model_chain.append(model_id)
        self.versions["provider"] = "->".join(self._provider_chain)
        self.versions["model"] = " -> ".join(self._model_chain)

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Budget de génération atteint.")
        return remaining

    def _call_local(self, **kwargs):
        remaining = self._remaining()
        if self._local is None:
            self._local = LocalModel(self.local_model, self.context, self.photo, self.check_session)
            self._local.deadline = self.deadline
        self._record_fallback("ollama", self.local_model, is_local=True)
        local_kwargs = {**kwargs, "model": self.local_model}
        try:
            return self._local._chat_with_budget(remaining, **local_kwargs)
        except TimeoutError:
            raise
        except Exception as exc:
            if type(exc).__module__.startswith(("ollama", "httpx", "httpcore")) or isinstance(exc, ConnectionError):
                raise RuntimeError("Les API ont échoué et le modèle local Ollama ne répond pas.") from exc
            raise

    def chat(self, **kwargs):
        self._reserve_call()
        messages = kwargs.get("messages") or []
        schema = kwargs.get("format") or {"type": "object"}
        options = kwargs.get("options") or {}
        if self._groq_exhausted:
            return self._call_local(**kwargs)
        if self.provider not in ("gemini", "groq"):
            raise RuntimeError("Aucun fournisseur d’API configuré (GEMINI_API_KEY ou GROQ_API_KEY).")
        if self.provider == "gemini" and not self._gemini_exhausted:
            try:
                timeout = min(self._remaining(), API_TIMEOUT)
                with httpx.Client(timeout=timeout) as client:
                    return self._call_gemini(client, messages, schema, options)
            except _ApiFallbackError as exc:
                if exc.sticky:
                    self._gemini_exhausted = True
                next_tier = "groq" if self.groq_key else "ollama"
                log.warning("Gemini indisponible (%s), repli vers %s.", exc.reason, next_tier)
        if self.groq_key:
            try:
                if self.provider == "gemini":
                    self._record_fallback("groq", self.groq_model)
                timeout = min(self._remaining(), API_TIMEOUT)
                with httpx.Client(timeout=timeout) as client:
                    return self._call_groq(client, messages, schema, options)
            except _ApiFallbackError as exc:
                if exc.sticky:
                    self._groq_exhausted = True
                log.warning("Groq indisponible (%s), repli vers ollama.", exc.reason)
        else:
            self._groq_exhausted = True
        return self._call_local(**kwargs)


def model_class():
    """Retourne ApiModel si une API (Gemini ou Groq) est active, sinon LocalModel (Ollama)."""
    return ApiModel if llm_provider() in ("gemini", "groq") else LocalModel

